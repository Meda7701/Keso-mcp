import type { IncomingMessage } from "node:http";
import { BlockList, isIP, type IPVersion } from "node:net";
import { timingSafeEqual } from "node:crypto";
import { parseAdminEmailsEnv } from "./admin-emails.js";
import type { AuthenticatedUser, DashboardAuthenticator } from "./types.js";

export const PROXY_SHARED_SECRET_MIN_LENGTH = 32;

export interface ProxyTrustConfig {
  sharedSecret: string;
  trustedIps: readonly string[];
  /** Identités (valeur exacte de `Remote-User`/`X-Forwarded-User`, ou e-mail) recevant le rôle `admin` ; liste vide = aucun admin. */
  adminEmails: ReadonlySet<string>;
}

function parseTrustedEntry(entry: string): { address: string; family: IPVersion; prefix?: number } | null {
  const separator = entry.indexOf("/");
  const address = separator === -1 ? entry : entry.slice(0, separator);
  const familyNumber = isIP(address);
  if (familyNumber === 0) {
    return null;
  }
  const family: IPVersion = familyNumber === 4 ? "ipv4" : "ipv6";
  if (separator === -1) {
    return { address, family };
  }
  if (entry.indexOf("/", separator + 1) !== -1) {
    return null;
  }
  const rawPrefix = entry.slice(separator + 1);
  if (!/^\d+$/.test(rawPrefix)) {
    return null;
  }
  const prefix = Number(rawPrefix);
  const maximum = familyNumber === 4 ? 32 : 128;
  return prefix <= maximum ? { address, family, prefix } : null;
}

function buildBlockList(entries: readonly string[]): BlockList {
  const blockList = new BlockList();
  for (const entry of entries) {
    const parsed = parseTrustedEntry(entry);
    if (parsed === null) {
      throw new Error("KESO_PROXY_TRUST_IPS contains an invalid IP or CIDR");
    }
    if (parsed.prefix === undefined) {
      blockList.addAddress(parsed.address, parsed.family);
    } else {
      blockList.addSubnet(parsed.address, parsed.prefix, parsed.family);
    }
  }
  return blockList;
}

function normalizeRemoteAddress(address: string | undefined): string | null {
  if (address === undefined) {
    return null;
  }
  const mappedIpv4 = /^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/i.exec(address)?.[1];
  return mappedIpv4 !== undefined && isIP(mappedIpv4) === 4 ? mappedIpv4 : address;
}

function headerValue(request: IncomingMessage, name: string): string | null {
  const value = request.headers[name];
  return typeof value === "string" ? value : null;
}

function normalizeIdentity(value: string | null): string | null {
  const normalized = value?.trim();
  return normalized === undefined || normalized === "" ? null : normalized;
}

/** Compare toujours des buffers de la longueur du secret attendu. */
function secretMatches(expected: Buffer, presentedValue: string | null): boolean {
  if (presentedValue === null) {
    return false;
  }
  const presented = Buffer.from(presentedValue, "utf8");
  const comparable = Buffer.alloc(expected.length);
  presented.copy(comparable, 0, 0, expected.length);
  return timingSafeEqual(expected, comparable) && presented.length === expected.length;
}

/**
 * Authentifie uniquement les requêtes injectées par un reverse proxy connu :
 * adresse source autorisée, secret partagé exact et identité Authelia présente.
 */
export class ProxyTrustAuthenticator implements DashboardAuthenticator {
  private readonly trustedIps: BlockList;
  private readonly sharedSecret: Buffer;
  private readonly adminEmails: ReadonlySet<string>;

  constructor(config: ProxyTrustConfig) {
    if (config.sharedSecret.length < PROXY_SHARED_SECRET_MIN_LENGTH || config.trustedIps.length === 0) {
      throw new Error("invalid proxy-trust dashboard authentication configuration");
    }
    this.sharedSecret = Buffer.from(config.sharedSecret, "utf8");
    this.trustedIps = buildBlockList(config.trustedIps);
    this.adminEmails = config.adminEmails;
  }

  public authenticate(request: IncomingMessage): Promise<AuthenticatedUser | null> {
    const remoteAddress = normalizeRemoteAddress(request.socket.remoteAddress);
    const familyNumber = remoteAddress === null ? 0 : isIP(remoteAddress);
    if (
      remoteAddress === null ||
      familyNumber === 0 ||
      !this.isTrustedProxy(request) ||
      !secretMatches(this.sharedSecret, headerValue(request, "x-keso-proxy-secret"))
    ) {
      return Promise.resolve(null);
    }
    const name = normalizeIdentity(headerValue(request, "remote-user"))
      ?? normalizeIdentity(headerValue(request, "x-forwarded-user"));
    if (name === null) {
      return Promise.resolve(null);
    }
    // Le rôle admin exige que l'identité transmise (valeur exacte de Remote-User,
    // ex. le nom d'utilisateur Authelia) figure dans la liste admin.
    const roles = this.adminEmails.has(name.toLowerCase()) ? ["admin"] : [];
    return Promise.resolve({ name, provider: "proxy-trust", roles });
  }

  /** Autorise l'interprétation des en-têtes Forwarded uniquement depuis le proxy configuré. */
  public isTrustedProxy(request: IncomingMessage): boolean {
    const remoteAddress = normalizeRemoteAddress(request.socket.remoteAddress);
    const familyNumber = remoteAddress === null ? 0 : isIP(remoteAddress);
    return remoteAddress !== null
      && familyNumber !== 0
      && this.trustedIps.check(remoteAddress, familyNumber === 4 ? "ipv4" : "ipv6");
  }
}

/** Charge la configuration du reverse proxy privé, sans jamais inclure le secret dans une erreur. */
export function loadProxyTrustConfig(env: NodeJS.ProcessEnv = process.env): ProxyTrustConfig {
  const rawIps = env.KESO_PROXY_TRUST_IPS;
  const trustedIps = rawIps === undefined
    ? []
    : rawIps.split(",").map((entry) => entry.trim()).filter((entry) => entry !== "");
  if (trustedIps.length === 0) {
    throw new Error("KESO_PROXY_TRUST_IPS must contain at least one IP or CIDR");
  }
  for (const entry of trustedIps) {
    if (parseTrustedEntry(entry) === null) {
      throw new Error("KESO_PROXY_TRUST_IPS contains an invalid IP or CIDR");
    }
  }
  const sharedSecret = env.KESO_PROXY_SHARED_SECRET;
  if (sharedSecret === undefined || sharedSecret.length < PROXY_SHARED_SECRET_MIN_LENGTH) {
    throw new Error(`KESO_PROXY_SHARED_SECRET must contain at least ${PROXY_SHARED_SECRET_MIN_LENGTH} characters`);
  }
  return { sharedSecret, trustedIps, adminEmails: parseAdminEmailsEnv(env.KESO_DASHBOARD_ADMIN_EMAILS) };
}
