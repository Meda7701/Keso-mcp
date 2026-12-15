import type { IncomingMessage } from "node:http";
import { createPublicKey, verify } from "node:crypto";
import { parseAdminEmailsEnv } from "./admin-emails.js";
import type { AuthenticatedUser, DashboardAuthenticator } from "./types.js";

/** Durée maximale de conservation locale des clés publiques Cloudflare Access. */
export const JWKS_CACHE_TTL_MS = 5 * 60 * 1000;

export interface CloudflareAccessConfig {
  allowedEmails: ReadonlySet<string>;
  /** E-mails du JWT validé recevant le rôle `admin` ; liste vide = aucun admin. */
  adminEmails: ReadonlySet<string>;
  audience: string;
  issuer: string;
  jwksUrl: string;
}

interface Jwk {
  alg?: unknown;
  e?: unknown;
  kid?: unknown;
  kty?: unknown;
  n?: unknown;
}

interface JwksResponse {
  keys?: unknown;
}

type FetchLike = (input: string) => Promise<{ ok: boolean; json(): Promise<unknown> }>;

function decodeBase64UrlJson(value: string): unknown {
  try {
    return JSON.parse(Buffer.from(value, "base64url").toString("utf8")) as unknown;
  } catch {
    return null;
  }
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isAudienceAccepted(audience: unknown, expected: string): boolean {
  return audience === expected || (Array.isArray(audience) && audience.includes(expected));
}

function normalizeEmail(value: unknown): string | null {
  if (typeof value !== "string") {
    return null;
  }
  const normalized = value.trim().toLowerCase();
  return normalized === "" ? null : normalized;
}

function headerValue(request: IncomingMessage, name: string): string | undefined {
  const value = request.headers[name];
  return typeof value === "string" ? value : undefined;
}

/**
 * Validateur de JWT Cloudflare Access. Le cache est volontairement borné : les
 * clés sont revalidées périodiquement et un `kid` inconnu déclenche une
 * récupération immédiate afin de couvrir les rotations de clé.
 */
export class CloudflareAccessAuthenticator implements DashboardAuthenticator {
  private keys = new Map<string, Jwk>();
  private checkedAt = 0;

  constructor(
    private readonly config: CloudflareAccessConfig,
    private readonly fetchJwks: FetchLike = (url) => fetch(url),
    private readonly now: () => number = () => Date.now(),
    private readonly cacheTtlMs: number = JWKS_CACHE_TTL_MS,
  ) {}

  public async authenticate(request: IncomingMessage): Promise<AuthenticatedUser | null> {
    const jwt = headerValue(request, "cf-access-jwt-assertion");
    const normalizedEmail = normalizeEmail(headerValue(request, "cf-access-authenticated-user-email"));
    if (jwt === undefined || normalizedEmail === null || !this.config.allowedEmails.has(normalizedEmail)) {
      return null;
    }
    const parts = jwt.split(".");
    if (parts.length !== 3) {
      return null;
    }
    const [encodedHeader, encodedPayload, encodedSignature] = parts;
    if (encodedHeader === undefined || encodedPayload === undefined || encodedSignature === undefined) {
      return null;
    }
    const header = decodeBase64UrlJson(encodedHeader);
    const payload = decodeBase64UrlJson(encodedPayload);
    if (!isRecord(header) || !isRecord(payload) || header.alg !== "RS256" || typeof header.kid !== "string") {
      return null;
    }
    if (
      payload.iss !== this.config.issuer ||
      !isAudienceAccepted(payload.aud, this.config.audience) ||
      typeof payload.exp !== "number" ||
      !Number.isFinite(payload.exp) ||
      payload.exp * 1000 <= this.now() ||
      typeof payload.nbf !== "number" ||
      !Number.isFinite(payload.nbf) ||
      payload.nbf * 1000 > this.now() ||
      normalizeEmail(payload.email) !== normalizedEmail
    ) {
      return null;
    }
    const key = await this.getKey(header.kid);
    if (key === null) {
      return null;
    }
    try {
      const publicKey = createPublicKey({ key: { kty: "RSA", n: key.n as string, e: key.e as string }, format: "jwk" });
      if (!verify(
        "RSA-SHA256",
        Buffer.from(`${encodedHeader}.${encodedPayload}`, "ascii"),
        publicKey,
        Buffer.from(encodedSignature, "base64url"),
      )) {
        return null;
      }
      // Le rôle admin exige que l'e-mail validé figure dans la liste admin.
      const roles = this.config.adminEmails.has(normalizedEmail) ? ["admin"] : [];
      return { name: normalizedEmail, email: normalizedEmail, provider: "cloudflare-access", roles };
    } catch {
      return null;
    }
  }

  private async getKey(kid: string): Promise<Jwk | null> {
    if (this.now() - this.checkedAt >= this.cacheTtlMs || this.keys.size === 0) {
      if (!(await this.refresh())) {
        return null;
      }
    }
    let key = this.keys.get(kid);
    if (key === undefined) {
      if (!(await this.refresh())) {
        return null;
      }
      key = this.keys.get(kid);
    }
    return key ?? null;
  }

  private async refresh(): Promise<boolean> {
    try {
      const response = await this.fetchJwks(this.config.jwksUrl);
      if (!response.ok) {
        return false;
      }
      const body = await response.json() as JwksResponse;
      if (!Array.isArray(body.keys)) {
        return false;
      }
      const next = new Map<string, Jwk>();
      for (const candidate of body.keys) {
        if (
          isRecord(candidate) &&
          typeof candidate.kid === "string" &&
          candidate.kty === "RSA" &&
          typeof candidate.n === "string" &&
          typeof candidate.e === "string" &&
          (candidate.alg === undefined || candidate.alg === "RS256")
        ) {
          next.set(candidate.kid, candidate);
        }
      }
      this.keys = next;
      this.checkedAt = this.now();
      return true;
    } catch {
      // Après l'expiration du cache, un échec de revalidation refuse l'accès.
      return false;
    }
  }
}

function requiredEnv(env: NodeJS.ProcessEnv, name: string): string {
  const value = env[name]?.trim();
  if (value === undefined || value === "") {
    throw new Error(`${name} is required for the dashboard`);
  }
  return value;
}

/** Charge et valide la configuration Cloudflare Access requise par le dashboard. */
export function loadCloudflareAccessConfig(env: NodeJS.ProcessEnv = process.env): CloudflareAccessConfig {
  const teamDomainRaw = requiredEnv(env, "KESO_CF_ACCESS_TEAM_DOMAIN").toLowerCase();
  const teamDomain = teamDomainRaw.endsWith(".cloudflareaccess.com")
    ? teamDomainRaw.slice(0, -".cloudflareaccess.com".length)
    : teamDomainRaw;
  if (!/^[a-z0-9-]+$/.test(teamDomain)) {
    throw new Error("KESO_CF_ACCESS_TEAM_DOMAIN is invalid");
  }
  const allowedEmails = new Set(
    requiredEnv(env, "KESO_CF_ALLOWED_EMAILS")
      .split(",")
      .map((email) => email.trim().toLowerCase())
      .filter((email) => email !== ""),
  );
  if (allowedEmails.size === 0) {
    throw new Error("KESO_CF_ALLOWED_EMAILS must contain at least one email");
  }
  const base = `https://${teamDomain}.cloudflareaccess.com`;
  return {
    allowedEmails,
    adminEmails: parseAdminEmailsEnv(env.KESO_DASHBOARD_ADMIN_EMAILS),
    audience: requiredEnv(env, "KESO_CF_ACCESS_AUD"),
    issuer: base,
    jwksUrl: `${base}/cdn-cgi/access/certs`,
  };
}
