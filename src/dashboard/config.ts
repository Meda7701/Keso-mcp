import type { Db } from "../db/client.js";
import { operationsSchema } from "../mcp/operations.js";
import {
  validateConnector,
  type ConnectorAuthType,
  type ConnectorConfig,
  type ProxyScheme,
} from "../proxy/allowlist.js";
import { listToolCatalog } from "../mcp/registry.js";
import { appendWithClient } from "../security/audit.js";
import { validateProfiles, type ScopeProfile } from "../security/profiles.js";
import { connectorSecretContext, decryptSecret, encryptSecret } from "../security/crypto.js";
import { LEGACY_DB_KEYS, legacyConnector } from "./legacy-gitea.js";
import { parseAdminEmailsEnv, validateAdminEmails } from "./auth/admin-emails.js";
import { loadDashboardAuth } from "./auth/index.js";
import { loadCloudflareAccessConfig } from "./auth/cloudflare-access.js";
import { loadProxyTrustConfig, PROXY_SHARED_SECRET_MIN_LENGTH } from "./auth/proxy-trust.js";
import type { DashboardAuthenticator } from "./auth/types.js";

export const CONFIG_UPDATE_ACTION = "config.update";
export const CONFIG_WRITE_SCOPE = "config:write";
export const MASKED_SECRET = "********";

export interface RateLimitPolicy {
  limit: number;
  windowMs: number;
}

export interface DynamicConfigSnapshot {
  dashboardAuthProvider: "deny" | "proxy-trust" | "cloudflare-access";
  proxyTrustIps: string[];
  proxySharedSecret: string | null;
  cloudflareTeamDomain: string | null;
  cloudflareAudience: string | null;
  cloudflareAllowedEmails: string[];
  dashboardAdminEmails: string[];
  corsAllowedOrigin: string | null;
  connectors: ConnectorConfig[];
  profiles: ScopeProfile[];
  mcpRateLimit: number;
  mcpRateWindowMs: number;
  apiRateLimit: number;
  apiRateWindowMs: number;
  dashboardAuth: DashboardAuthenticator;
}

/** Authentification publique : le secret n'est jamais renvoyé, seulement masqué. */
export type PublicConnectorAuth =
  | { type: "bearer"; secret: string | null }
  | { type: "basic"; username: string; secret: string | null };

export interface PublicConnectorConfig extends Omit<ConnectorConfig, "secret" | "authType" | "username"> {
  auth: PublicConnectorAuth;
}

export interface PublicDynamicConfig {
  dashboardAuthProvider: DynamicConfigSnapshot["dashboardAuthProvider"];
  proxyTrustIps: string[];
  proxySharedSecret: string | null;
  cloudflareTeamDomain: string | null;
  cloudflareAudience: string | null;
  cloudflareAllowedEmails: string[];
  dashboardAdminEmails: string[];
  corsAllowedOrigin: string | null;
  connectors: PublicConnectorConfig[];
  profiles: ScopeProfile[];
  mcpRateLimit: number;
  mcpRateWindowMs: number;
  apiRateLimit: number;
  apiRateWindowMs: number;
}

export interface DynamicConfigUpdateResult {
  config: PublicDynamicConfig;
  changedKeys: string[];
}

export interface DynamicConfigCacheOptions {
  db: Db;
  masterKey: Buffer;
  env?: NodeJS.ProcessEnv;
  initialDashboardAuth: DashboardAuthenticator;
}

interface ConfigRow {
  key: string;
  value: unknown;
}

const DB_KEYS = {
  dashboardAuthProvider: "dashboard_auth_provider",
  proxyTrustIps: "proxy_trust_ips",
  proxySharedSecret: "proxy_shared_secret",
  cloudflareTeamDomain: "cloudflare_team_domain",
  cloudflareAudience: "cloudflare_audience",
  cloudflareAllowedEmails: "cloudflare_allowed_emails",
  dashboardAdminEmails: "dashboard_admin_emails",
  corsAllowedOrigin: "cors_allowed_origin",
  connectors: "connectors",
  profiles: "scope_profiles",
  mcpRateLimit: "mcp_rate_limit",
  mcpRateWindowMs: "mcp_rate_window_ms",
  apiRateLimit: "api_rate_limit",
  apiRateWindowMs: "api_rate_window_ms",
} as const;

const ALL_DB_KEYS: string[] = [...Object.values(DB_KEYS), ...LEGACY_DB_KEYS];
const INPUT_KEYS = new Set(Object.keys(DB_KEYS));
const LEGACY_KEYS = new Set<string>(LEGACY_DB_KEYS);

function authNeedsRebuild(keys: Iterable<string>, currentProvider: DynamicConfigSnapshot["dashboardAuthProvider"]): boolean {
  const changed = new Set(keys);
  if (changed.has(DB_KEYS.dashboardAuthProvider) || changed.has(DB_KEYS.dashboardAdminEmails)) {
    return true;
  }
  if (currentProvider === "proxy-trust") {
    return changed.has(DB_KEYS.proxyTrustIps) || changed.has(DB_KEYS.proxySharedSecret);
  }
  if (currentProvider === "cloudflare-access") {
    return changed.has(DB_KEYS.cloudflareTeamDomain)
      || changed.has(DB_KEYS.cloudflareAudience)
      || changed.has(DB_KEYS.cloudflareAllowedEmails);
  }
  return false;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function stringArray(value: unknown, key: string, allowEmpty = false): string[] {
  if (!Array.isArray(value) || (!allowEmpty && value.length === 0) || value.some((item) => typeof item !== "string" || item.trim() === "")) {
    throw new Error(`${key} must be ${allowEmpty ? "a" : "a non-empty"} string array`);
  }
  return value.map((item) => (item as string).trim());
}

function integer(value: unknown, key: string): number {
  if (typeof value !== "number" || !Number.isInteger(value)) {
    throw new Error(`${key} must be an integer`);
  }
  return value;
}

function parseIntegerEnv(raw: string | undefined, fallback: number, min: number, max: number, key: string): number {
  if (raw === undefined || raw === "") {
    return fallback;
  }
  if (!/^\d+$/.test(raw)) {
    throw new Error(`${key} must be an integer between ${min} and ${max}`);
  }
  const value = Number(raw);
  if (!Number.isInteger(value) || value < min || value > max) {
    throw new Error(`${key} must be an integer between ${min} and ${max}`);
  }
  return value;
}

export function validateCorsOrigin(value: string | null): void {
  if (value === null) {
    return;
  }
  if (value.includes("*")) {
    throw new Error("corsAllowedOrigin must not contain a wildcard");
  }
  let parsed: URL;
  try {
    parsed = new URL(value);
  } catch {
    throw new Error("corsAllowedOrigin must be an exact HTTPS origin");
  }
  if (
    parsed.protocol !== "https:" ||
    parsed.origin !== value ||
    parsed.username !== "" ||
    parsed.password !== "" ||
    parsed.pathname !== "/" ||
    parsed.search !== "" ||
    parsed.hash !== ""
  ) {
    throw new Error("corsAllowedOrigin must be an exact HTTPS origin");
  }
}

function validateRatePolicy(limit: number, windowMs: number, prefix: string): void {
  if (!Number.isInteger(limit) || limit < 1 || limit > 100_000) {
    throw new Error(`${prefix}RateLimit must be an integer between 1 and 100000`);
  }
  if (!Number.isInteger(windowMs) || windowMs < 1_000 || windowMs > 3_600_000) {
    throw new Error(`${prefix}RateWindowMs must be an integer between 1000 and 3600000`);
  }
}

function provider(value: unknown): DynamicConfigSnapshot["dashboardAuthProvider"] {
  if (value !== "deny" && value !== "proxy-trust" && value !== "cloudflare-access") {
    throw new Error("dashboardAuthProvider must be deny, proxy-trust or cloudflare-access");
  }
  return value;
}

function optionalString(value: unknown, key: string): string | null {
  if (value === null) {
    return null;
  }
  if (typeof value !== "string" || value.trim() === "") {
    throw new Error(`${key} must be a non-empty string or null`);
  }
  return value.trim();
}

function encryptedValue(value: unknown): string {
  if (!isRecord(value) || typeof value.encrypted !== "string" || value.encrypted === "") {
    throw new Error("stored secret is invalid");
  }
  return value.encrypted;
}

function cloneConnector(connector: ConnectorConfig): ConnectorConfig {
  return { ...connector, pathPatterns: [...connector.pathPatterns],
    ...(connector.operations !== undefined ? { operations: operationsSchema.parse(connector.operations) } : {}) };
}

function validateConnectors(connectors: readonly ConnectorConfig[]): ConnectorConfig[] {
  const ids = new Set<string>();
  const validated = connectors.map((connector) => {
    const result = validateConnector(connector);
    if (result.operations !== undefined) result.operations = operationsSchema.parse(result.operations);
    if (ids.has(result.id)) throw new Error("connector ids must be unique");
    ids.add(result.id);
    return result;
  });
  return validated;
}

function cloneProfiles(profiles: readonly ScopeProfile[]): ScopeProfile[] {
  return profiles.map((profile) => ({ ...profile, scopes: [...profile.scopes] }));
}

/** Scopes du catalogue courant : un profil saisi ne peut viser qu'eux. */
function catalogScopes(connectors: readonly ConnectorConfig[]): Set<string> {
  return new Set(listToolCatalog(connectors).map((tool) => tool.requiredScope));
}

function cloneSnapshot(snapshot: DynamicConfigSnapshot): DynamicConfigSnapshot {
  return {
    ...snapshot,
    proxyTrustIps: [...snapshot.proxyTrustIps],
    cloudflareAllowedEmails: [...snapshot.cloudflareAllowedEmails],
    dashboardAdminEmails: [...snapshot.dashboardAdminEmails],
    connectors: snapshot.connectors.map(cloneConnector),
    profiles: cloneProfiles(snapshot.profiles),
  };
}

function publicConnector(connector: ConnectorConfig): PublicConnectorConfig {
  const secret = connector.secret === null ? null : MASKED_SECRET;
  return {
    ...(connector.operations !== undefined ? { operations: operationsSchema.parse(connector.operations) } : {}),
    id: connector.id,
    scheme: connector.scheme,
    host: connector.host,
    port: connector.port,
    pathPatterns: [...connector.pathPatterns],
    timeoutMs: connector.timeoutMs,
    maxBodyBytes: connector.maxBodyBytes,
    auth: connector.authType === "basic"
      ? { type: "basic", username: connector.username ?? "", secret }
      : { type: "bearer", secret },
  };
}

function publicConfig(snapshot: DynamicConfigSnapshot): PublicDynamicConfig {
  return {
    dashboardAuthProvider: snapshot.dashboardAuthProvider,
    proxyTrustIps: [...snapshot.proxyTrustIps],
    proxySharedSecret: snapshot.proxySharedSecret === null ? null : MASKED_SECRET,
    cloudflareTeamDomain: snapshot.cloudflareTeamDomain,
    cloudflareAudience: snapshot.cloudflareAudience,
    cloudflareAllowedEmails: [...snapshot.cloudflareAllowedEmails],
    dashboardAdminEmails: [...snapshot.dashboardAdminEmails],
    corsAllowedOrigin: snapshot.corsAllowedOrigin,
    connectors: snapshot.connectors.map(publicConnector),
    profiles: cloneProfiles(snapshot.profiles),
    mcpRateLimit: snapshot.mcpRateLimit,
    mcpRateWindowMs: snapshot.mcpRateWindowMs,
    apiRateLimit: snapshot.apiRateLimit,
    apiRateWindowMs: snapshot.apiRateWindowMs,
  };
}

function authEnv(snapshot: DynamicConfigSnapshot): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = { KESO_DASHBOARD_AUTH: snapshot.dashboardAuthProvider };
  if (snapshot.proxyTrustIps.length > 0) {
    env.KESO_PROXY_TRUST_IPS = snapshot.proxyTrustIps.join(",");
  }
  if (snapshot.proxySharedSecret !== null) {
    env.KESO_PROXY_SHARED_SECRET = snapshot.proxySharedSecret;
  }
  if (snapshot.cloudflareTeamDomain !== null) {
    env.KESO_CF_ACCESS_TEAM_DOMAIN = snapshot.cloudflareTeamDomain;
  }
  if (snapshot.cloudflareAudience !== null) {
    env.KESO_CF_ACCESS_AUD = snapshot.cloudflareAudience;
  }
  if (snapshot.cloudflareAllowedEmails.length > 0) {
    env.KESO_CF_ALLOWED_EMAILS = snapshot.cloudflareAllowedEmails.join(",");
  }
  if (snapshot.dashboardAdminEmails.length > 0) {
    env.KESO_DASHBOARD_ADMIN_EMAILS = snapshot.dashboardAdminEmails.join(",");
  }
  return env;
}

function validateAndHydrate(snapshot: DynamicConfigSnapshot, initialDashboardAuth: DashboardAuthenticator, useInitialDashboardAuth: boolean): DynamicConfigSnapshot {
  snapshot.dashboardAdminEmails = validateAdminEmails(snapshot.dashboardAdminEmails);
  validateCorsOrigin(snapshot.corsAllowedOrigin);
  validateRatePolicy(snapshot.mcpRateLimit, snapshot.mcpRateWindowMs, "mcp");
  validateRatePolicy(snapshot.apiRateLimit, snapshot.apiRateWindowMs, "api");
  snapshot.connectors = validateConnectors(snapshot.connectors);
  if (snapshot.proxyTrustIps.length > 0) {
    loadProxyTrustConfig({
      KESO_PROXY_TRUST_IPS: snapshot.proxyTrustIps.join(","),
      KESO_PROXY_SHARED_SECRET: snapshot.proxySharedSecret ?? "x".repeat(PROXY_SHARED_SECRET_MIN_LENGTH),
    });
  }
  const env = authEnv(snapshot);
  if (snapshot.dashboardAuthProvider === "proxy-trust") loadProxyTrustConfig(env);
  else if (snapshot.dashboardAuthProvider === "cloudflare-access") loadCloudflareAccessConfig(env);
  return {
    ...snapshot,
    dashboardAuth: useInitialDashboardAuth ? initialDashboardAuth : loadDashboardAuth(env),
  };
}

function baseline(options: DynamicConfigCacheOptions): DynamicConfigSnapshot {
  const env = options.env ?? process.env;
  const authProvider = provider(env.KESO_DASHBOARD_AUTH ?? "deny");
  const proxyTrustIps = env.KESO_PROXY_TRUST_IPS === undefined ? [] : env.KESO_PROXY_TRUST_IPS.split(",").map((entry) => entry.trim()).filter((entry) => entry !== "");
  const cloudflareAllowedEmails = env.KESO_CF_ALLOWED_EMAILS === undefined ? [] : env.KESO_CF_ALLOWED_EMAILS.split(",").map((entry) => entry.trim().toLowerCase()).filter((entry) => entry !== "");
  const dashboardAdminEmails = [...parseAdminEmailsEnv(env.KESO_DASHBOARD_ADMIN_EMAILS)];
  const corsAllowedOrigin = env.KESO_CORS_ALLOWED_ORIGIN ?? null;
  validateCorsOrigin(corsAllowedOrigin);
  const legacy = legacyConnector(env, new Map(), options.masterKey);
  const snapshot: DynamicConfigSnapshot = {
    dashboardAuthProvider: authProvider,
    proxyTrustIps,
    proxySharedSecret: env.KESO_PROXY_SHARED_SECRET ?? null,
    cloudflareTeamDomain: env.KESO_CF_ACCESS_TEAM_DOMAIN ?? null,
    cloudflareAudience: env.KESO_CF_ACCESS_AUD ?? null,
    cloudflareAllowedEmails,
    dashboardAdminEmails,
    corsAllowedOrigin,
    connectors: legacy === null ? [] : [legacy],
    profiles: [],
    mcpRateLimit: parseIntegerEnv(env.KESO_MCP_RATE_LIMIT, 60, 1, 100_000, "KESO_MCP_RATE_LIMIT"),
    mcpRateWindowMs: parseIntegerEnv(env.KESO_MCP_RATE_WINDOW_MS, 60_000, 1_000, 3_600_000, "KESO_MCP_RATE_WINDOW_MS"),
    apiRateLimit: parseIntegerEnv(env.KESO_API_RATE_LIMIT, 120, 1, 100_000, "KESO_API_RATE_LIMIT"),
    apiRateWindowMs: parseIntegerEnv(env.KESO_API_RATE_WINDOW_MS, 60_000, 1_000, 3_600_000, "KESO_API_RATE_WINDOW_MS"),
    dashboardAuth: options.initialDashboardAuth,
  };
  return validateAndHydrate(snapshot, options.initialDashboardAuth, true);
}

interface ConnectorAuthInput {
  authType: ConnectorAuthType;
  username: string | null;
  secret: unknown;
}

/** Forme `auth: {type, username?, secret}` (UI) ou `secret` historique (bearer). */
function connectorAuthFromInput(value: Record<string, unknown>): ConnectorAuthInput {
  if ("auth" in value && "secret" in value) throw new Error("connector must define either auth or secret");
  if (!("auth" in value)) return { authType: "bearer", username: null, secret: value.secret };
  const auth = value.auth;
  if (!isRecord(auth)) throw new Error("connector auth must be an object");
  if (auth.type === "bearer") {
    if (Object.keys(auth).some((key) => key !== "type" && key !== "secret")) throw new Error("connector auth contains an unknown field");
    return { authType: "bearer", username: null, secret: auth.secret };
  }
  if (auth.type === "basic") {
    if (Object.keys(auth).some((key) => key !== "type" && key !== "username" && key !== "secret")) throw new Error("connector auth contains an unknown field");
    if (typeof auth.username !== "string") throw new Error("connector auth username must be a string");
    return { authType: "basic", username: auth.username.trim(), secret: auth.secret };
  }
  throw new Error("connector auth type must be bearer or basic");
}

function connectorFromInput(value: unknown, current: ReadonlyMap<string, ConnectorConfig>): ConnectorConfig {
  if (!isRecord(value) || typeof value.id !== "string") throw new Error("connector must be an object with an id");
  const allowed = new Set(["id", "scheme", "host", "port", "pathPatterns", "timeoutMs", "maxBodyBytes", "secret", "auth", "operations"]);
  if (Object.keys(value).some((key) => !allowed.has(key))) throw new Error("connector contains an unknown field");
  const auth = connectorAuthFromInput(value);
  let secret: string | null;
  if (auth.secret === MASKED_SECRET) {
    // Le masque ne conserve que le secret du même connecteur, dans le même mode.
    const existing = current.get(value.id);
    if (existing?.secret === null || existing === undefined) throw new Error("masked secret has no existing value");
    if ((existing.authType ?? "bearer") !== auth.authType) throw new Error("masked secret cannot be reused for another auth type");
    secret = existing.secret;
  } else if (auth.secret === null) secret = null;
  else if (typeof auth.secret === "string") secret = auth.secret;
  else throw new Error("connector secret must be a string or null");
  return validateConnector({
    ...("operations" in value ? { operations: operationsSchema.parse(value.operations) }
      : current.get(value.id)?.operations !== undefined ? { operations: operationsSchema.parse(current.get(value.id)?.operations) } : {}),
    id: value.id,
    scheme: value.scheme as ProxyScheme,
    host: typeof value.host === "string" ? value.host : "",
    port: integer(value.port, "connector.port"),
    pathPatterns: stringArray(value.pathPatterns, "connector.pathPatterns"),
    timeoutMs: integer(value.timeoutMs, "connector.timeoutMs"),
    maxBodyBytes: integer(value.maxBodyBytes, "connector.maxBodyBytes"),
    secret,
    authType: auth.authType,
    username: auth.username,
  });
}

function connectorsFromInput(value: unknown, current: readonly ConnectorConfig[]): ConnectorConfig[] {
  if (!Array.isArray(value)) throw new Error("connectors must be an array");
  const currentById = new Map(current.map((connector) => [connector.id, connector]));
  return validateConnectors(value.map((connector) => connectorFromInput(connector, currentById)));
}

interface StoredConnector extends Omit<ConnectorConfig, "secret" | "authType" | "username"> {
  /** Mode et login en clair ; seul le secret est chiffré. */
  authType: ConnectorAuthType;
  username: string | null;
  secret: null | { encrypted: string };
}

function serializeConnectors(connectors: readonly ConnectorConfig[], masterKey: Buffer): StoredConnector[] {
  return connectors.map((connector) => ({
    ...(connector.operations !== undefined ? { operations: operationsSchema.parse(connector.operations) } : {}),
    id: connector.id,
    scheme: connector.scheme,
    host: connector.host,
    port: connector.port,
    pathPatterns: [...connector.pathPatterns],
    timeoutMs: connector.timeoutMs,
    maxBodyBytes: connector.maxBodyBytes,
    authType: connector.authType ?? "bearer",
    username: connector.username ?? null,
    secret: connector.secret === null ? null : { encrypted: encryptSecret(connector.secret, masterKey, connectorSecretContext(connector.id)) },
  }));
}

function parseStoredConnectors(value: unknown, masterKey: Buffer): ConnectorConfig[] {
  if (!Array.isArray(value)) throw new Error("stored connectors are invalid");
  const valid = new Map<string, ConnectorConfig>();
  const duplicates = new Set<string>();
  for (const item of value) {
    try {
      if (!isRecord(item) || typeof item.id !== "string") throw new Error("invalid connector");
      const secret = item.secret === null ? null : decryptSecret(encryptedValue(item.secret), masterKey, connectorSecretContext(item.id));
      const connector = validateConnector({
        ...("operations" in item ? { operations: operationsSchema.parse(item.operations) } : {}),
        id: item.id,
        scheme: item.scheme as ProxyScheme,
        host: typeof item.host === "string" ? item.host : "",
        port: integer(item.port, "connector.port"),
        pathPatterns: stringArray(item.pathPatterns, "connector.pathPatterns"),
        timeoutMs: integer(item.timeoutMs, "connector.timeoutMs"),
        maxBodyBytes: integer(item.maxBodyBytes, "connector.maxBodyBytes"),
        secret,
        // Lignes antérieures au mode d'authentification : bearer implicite.
        authType: item.authType === undefined ? "bearer" : item.authType as ConnectorAuthType,
        username: typeof item.username === "string" ? item.username : null,
      });
      if (valid.has(connector.id) || duplicates.has(connector.id)) {
        valid.delete(connector.id);
        duplicates.add(connector.id);
      } else {
        valid.set(connector.id, connector);
      }
    } catch {
      // Connecteur invalide ignoré : il ne peut jamais devenir une sortie réseau.
    }
  }
  return validateConnectors([...valid.values()]);
}

export class DynamicConfigCache {
  private cached: DynamicConfigSnapshot | null = null;
  private readonly initial: DynamicConfigSnapshot;
  private readonly db: Db;
  private readonly masterKey: Buffer;
  private readonly initialDashboardAuth: DashboardAuthenticator;
  private readonly env: NodeJS.ProcessEnv;

  constructor(options: DynamicConfigCacheOptions) {
    this.db = options.db;
    this.masterKey = options.masterKey;
    this.env = options.env ?? process.env;
    this.initialDashboardAuth = options.initialDashboardAuth;
    this.initial = baseline(options);
  }

  public invalidate(): void { this.cached = null; }

  public async get(): Promise<DynamicConfigSnapshot> {
    if (this.cached !== null) return this.cached;
    const rows = await this.db.query<ConfigRow>("SELECT key, value FROM config WHERE key = ANY($1::text[])", [ALL_DB_KEYS]);
    const next = cloneSnapshot(this.initial);
    const canonical = rows.find((row) => row.key === DB_KEYS.connectors);
    for (const row of rows) {
      if (row.key === DB_KEYS.connectors || LEGACY_KEYS.has(row.key)) continue;
      this.applyStoredValue(next, row);
    }
    if (canonical !== undefined) {
      next.connectors = parseStoredConnectors(canonical.value, this.masterKey);
    } else {
      const legacy = legacyConnector(this.env, new Map(rows.map((row) => [row.key, row.value])), this.masterKey);
      next.connectors = legacy === null ? [] : [legacy];
    }
    const authOverridden = authNeedsRebuild(rows.map((row) => row.key), next.dashboardAuthProvider);
    this.cached = validateAndHydrate(next, this.initialDashboardAuth, !authOverridden);
    return this.cached;
  }

  public async getPublic(): Promise<PublicDynamicConfig> { return publicConfig(await this.get()); }

  public async update(body: unknown, actor: string): Promise<DynamicConfigUpdateResult> {
    if (!isRecord(body) || Object.keys(body).length === 0 || Object.keys(body).some((key) => !INPUT_KEYS.has(key))) throw new Error("invalid config request");
    const current = await this.get();
    const candidate = cloneSnapshot(current);
    const persisted = new Map<string, unknown>();
    const changedKeys: string[] = [];
    let profilesInput: unknown;
    const remember = (inputKey: keyof typeof DB_KEYS, value: unknown): void => {
      persisted.set(DB_KEYS[inputKey], value);
      changedKeys.push(inputKey);
    };

    for (const [key, value] of Object.entries(body)) {
      switch (key as keyof typeof DB_KEYS) {
        case "dashboardAuthProvider": candidate.dashboardAuthProvider = provider(value); remember("dashboardAuthProvider", candidate.dashboardAuthProvider); break;
        case "proxyTrustIps": candidate.proxyTrustIps = stringArray(value, key, true); remember("proxyTrustIps", candidate.proxyTrustIps); break;
        case "proxySharedSecret":
          if (value === MASKED_SECRET || value === null) break;
          if (typeof value !== "string" || value.length < PROXY_SHARED_SECRET_MIN_LENGTH) throw new Error(`proxySharedSecret must contain at least ${PROXY_SHARED_SECRET_MIN_LENGTH} characters`);
          candidate.proxySharedSecret = value;
          remember("proxySharedSecret", { encrypted: encryptSecret(value, this.masterKey, `config:${DB_KEYS.proxySharedSecret}`) });
          break;
        case "cloudflareTeamDomain": candidate.cloudflareTeamDomain = optionalString(value, key); remember("cloudflareTeamDomain", candidate.cloudflareTeamDomain); break;
        case "cloudflareAudience": candidate.cloudflareAudience = optionalString(value, key); remember("cloudflareAudience", candidate.cloudflareAudience); break;
        case "cloudflareAllowedEmails": candidate.cloudflareAllowedEmails = stringArray(value, key, true).map((email) => email.toLowerCase()); remember("cloudflareAllowedEmails", candidate.cloudflareAllowedEmails); break;
        case "dashboardAdminEmails": candidate.dashboardAdminEmails = validateAdminEmails(value, key); remember("dashboardAdminEmails", candidate.dashboardAdminEmails); break;
        case "corsAllowedOrigin":
          if (value !== null && typeof value !== "string") throw new Error("corsAllowedOrigin must be a string or null");
          candidate.corsAllowedOrigin = value; remember("corsAllowedOrigin", value); break;
        case "connectors": candidate.connectors = connectorsFromInput(value, current.connectors); changedKeys.push("connectors"); break;
        // Validé après la boucle, contre le catalogue des connecteurs finaux.
        case "profiles": profilesInput = value; break;
        case "mcpRateLimit": candidate.mcpRateLimit = integer(value, key); remember("mcpRateLimit", candidate.mcpRateLimit); break;
        case "mcpRateWindowMs": candidate.mcpRateWindowMs = integer(value, key); remember("mcpRateWindowMs", candidate.mcpRateWindowMs); break;
        case "apiRateLimit": candidate.apiRateLimit = integer(value, key); remember("apiRateLimit", candidate.apiRateLimit); break;
        case "apiRateWindowMs": candidate.apiRateWindowMs = integer(value, key); remember("apiRateWindowMs", candidate.apiRateWindowMs); break;
      }
    }

    if (profilesInput !== undefined) {
      candidate.profiles = validateProfiles(profilesInput, catalogScopes(candidate.connectors));
      remember("profiles", candidate.profiles);
    }
    const authChanged = authNeedsRebuild(persisted.keys(), candidate.dashboardAuthProvider);
    const hydrated = validateAndHydrate(candidate, this.initialDashboardAuth, !authChanged);
    // Toute écriture termine la migration en mémoire vers la clé canonique.
    persisted.set(DB_KEYS.connectors, serializeConnectors(hydrated.connectors, this.masterKey));
    await this.db.withTransaction(async (client) => {
      for (const [key, value] of persisted) {
        await client.query(
          `INSERT INTO config (key, value) VALUES ($1, $2::jsonb)
           ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value`,
          [key, JSON.stringify(value)],
        );
      }
      await appendWithClient(client, actor, CONFIG_UPDATE_ACTION, null, { changedKeys });
    });
    this.invalidate();
    return { config: publicConfig(hydrated), changedKeys };
  }

  private applyStoredValue(snapshot: DynamicConfigSnapshot, row: ConfigRow): void {
    switch (row.key) {
      case DB_KEYS.dashboardAuthProvider: snapshot.dashboardAuthProvider = provider(row.value); break;
      case DB_KEYS.proxyTrustIps: snapshot.proxyTrustIps = stringArray(row.value, row.key, true); break;
      case DB_KEYS.proxySharedSecret: snapshot.proxySharedSecret = decryptSecret(encryptedValue(row.value), this.masterKey, `config:${row.key}`); break;
      case DB_KEYS.cloudflareTeamDomain: snapshot.cloudflareTeamDomain = optionalString(row.value, row.key); break;
      case DB_KEYS.cloudflareAudience: snapshot.cloudflareAudience = optionalString(row.value, row.key); break;
      case DB_KEYS.cloudflareAllowedEmails: snapshot.cloudflareAllowedEmails = stringArray(row.value, row.key, true).map((email) => email.toLowerCase()); break;
      case DB_KEYS.dashboardAdminEmails: snapshot.dashboardAdminEmails = validateAdminEmails(row.value, row.key); break;
      case DB_KEYS.corsAllowedOrigin:
        if (row.value !== null && typeof row.value !== "string") throw new Error("stored CORS origin is invalid");
        snapshot.corsAllowedOrigin = row.value; break;
      case DB_KEYS.mcpRateLimit: snapshot.mcpRateLimit = integer(row.value, row.key); break;
      case DB_KEYS.mcpRateWindowMs: snapshot.mcpRateWindowMs = integer(row.value, row.key); break;
      case DB_KEYS.apiRateLimit: snapshot.apiRateLimit = integer(row.value, row.key); break;
      case DB_KEYS.apiRateWindowMs: snapshot.apiRateWindowMs = integer(row.value, row.key); break;
      case DB_KEYS.connectors: break;
      case DB_KEYS.profiles:
        try {
          snapshot.profiles = validateProfiles(row.value);
        } catch {
          // Liste illisible : aucun profil, donc aucun droit hérité (refus par défaut).
          snapshot.profiles = [];
        }
        break;
    }
  }
}
