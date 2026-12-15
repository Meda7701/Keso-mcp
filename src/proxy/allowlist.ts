import { isIP } from "node:net";
import type { Operation } from "../mcp/operations.js";
import { promises as dns } from "node:dns";
import type { LookupAddress } from "node:dns";

/**
 * Liste d'autorisation du proxy Gitea.
 *
 * Le proxy est la seule couche autorisée à joindre Gitea : il construit la
 * destination depuis la configuration de confiance (hôte, port, schéma) et
 * n'accepte jamais une URL absolue fournie par un client. La cible est
 * re-parsée puis validée intégralement :
 *
 * - schéma http ou https uniquement (pas de ftp:, file:, etc.) ;
 * - hôte exactement égal à l'hôte allowlisté (pas de variante de notation,
 *   pas d'informations utilisateur, pas de fragment) ;
 * - port explicite exactement égal au port allowlisté (un port implicite est
 *   rejeté) ;
 * - chemin décodé et normalisé, sans segment `..`, `.`, antislash, double
 *   encodage ou séparateur ambigu, et correspondant à la liste d'autorisation
 *   de chemins (préfixes ou regex).
 *
 * La résolution DNS est la seconde barrière anti-SSRF : l'hôte est résolu et
 * toute adresse loopback, privée, lien-local ou réservée est refusée, sauf si
 * elle provient exactement de la cible allowlistée (qui peut être privée, ex.
 * 10.0.0.30 en homelab). Les adresses résolues sont ensuite « épinglées » :
 * le client se connecte directement à l'une d'elles, ce qui re-vérifie la
 * cible après résolution et rend un rebinding DNS inopérant.
 */

export const DEFAULT_GITEA_SCHEME = "http";
export const DEFAULT_GITEA_HOST = "10.0.0.30";
export const DEFAULT_GITEA_PORT = 3000;
export const DEFAULT_PATH_ALLOWLIST = "/api/v1/";
export const DEFAULT_TIMEOUT_MS = 10_000;
export const DEFAULT_MAX_BODY_BYTES = 10 * 1024 * 1024;

export type ProxyScheme = "http" | "https";

/** Mode d'injection du secret : `Authorization: Bearer …` ou `Basic …`. */
export type ConnectorAuthType = "bearer" | "basic";

/** Configuration canonique d'une destination réseau gérée par Keso. */
export interface ConnectorConfig {
  operations?: Operation[];
  id: string;
  scheme: ProxyScheme;
  host: string;
  port: number;
  pathPatterns: string[];
  timeoutMs: number;
  maxBodyBytes: number;
  /** Secret disponible uniquement dans la vue runtime, jamais dans l'API publique. */
  secret: string | null;
  /** Mode d'authentification ; `bearer` par défaut. */
  authType?: ConnectorAuthType;
  /** Login de l'authentification `basic` (non secret, stocké en clair). */
  username?: string | null;
}

export interface ProxyAllowlist {
  scheme: ProxyScheme;
  host: string;
  port: number;
  pathPatterns: RegExp[];
  timeoutMs: number;
  maxBodyBytes: number;
}

export const CONNECTOR_ID_PATTERN = /^[a-z0-9-]+$/;

export interface ValidatedPath {
  /** Chemin brut tel que fourni (validé, transmissible tel quel). */
  raw: string;
  /** Chemin décodé et normalisé, utilisé pour la comparaison. */
  normalized: string;
  /** Chaîne de requête, « ?... » ou chaîne vide. */
  search: string;
}

/** Refus de la liste d'autorisation. Le message ne reflète pas la cible. */
export class AllowlistViolationError extends Error {
  constructor(readonly reason: string) {
    super("proxy_target_not_allowed");
    this.name = "AllowlistViolationError";
  }
}

export type LookupAllFn = (hostname: string) => Promise<LookupAddress[]>;

export const defaultLookupAll: LookupAllFn = (hostname) =>
  dns.lookup(hostname, { all: true, verbatim: true });

const HOSTNAME_LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

/** Caractères de contrôle (C0 et DEL) interdits dans une URL ou un chemin. */
function hasControlChars(value: string): boolean {
  for (const char of value) {
    const code = char.charCodeAt(0);
    if (code <= 0x1f || code === 0x7f) {
      return true;
    }
  }
  return false;
}

/** Hôte configuré : littéral IP (v4/v6) ou nom DNS valide, sans schéma/port. */
export function isValidConfiguredHost(host: string): boolean {
  if (host === "" || host.length > 253) {
    return false;
  }
  if (isIP(host) !== 0) {
    return true;
  }
  if (host.includes(":") || host.includes("@") || host.includes("/")) {
    return false;
  }
  return host.split(".").every((label) => HOSTNAME_LABEL.test(label));
}

/** Normalise un hôte pour comparaison : minuscules, crochets IPv6 retirés. */
export function normalizeHostname(host: string): string {
  const lower = host.toLowerCase();
  if (lower.startsWith("[") && lower.endsWith("]")) {
    return lower.slice(1, -1);
  }
  return lower;
}

function parsePort(raw: string | undefined, fallback: number): number {
  if (raw === undefined || raw === "") {
    return fallback;
  }
  if (!/^\d{1,5}$/.test(raw)) {
    throw new Error("KESO_GITEA_PORT must be an integer between 1 and 65535");
  }
  const port = Number(raw);
  if (!Number.isInteger(port) || port < 1 || port > 65_535) {
    throw new Error("KESO_GITEA_PORT must be an integer between 1 and 65535");
  }
  return port;
}

function parseIntegerEnv(raw: string | undefined, fallback: number, min: number, max: number, name: string): number {
  if (raw === undefined || raw === "") {
    return fallback;
  }
  if (!/^\d+$/.test(raw)) {
    throw new Error(`${name} must be an integer between ${min} and ${max}`);
  }
  const value = Number(raw);
  if (!Number.isInteger(value) || value < min || value > max) {
    throw new Error(`${name} must be an integer between ${min} and ${max}`);
  }
  return value;
}

function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

/**
 * Liste de chemins : entrées séparées par des virgules. Une entrée commençant
 * par `/` est un préfixe littéral ; toute autre entrée est une expression
 * régulière. Défaut : `/api/v1/` (préfixe), soit `^/api/v1/`.
 */
export function parsePathAllowlist(raw: string | undefined): RegExp[] {
  const source = raw === undefined || raw === "" ? DEFAULT_PATH_ALLOWLIST : raw;
  const entries = source
    .split(",")
    .map((entry) => entry.trim())
    .filter((entry) => entry !== "");
  if (entries.length === 0) {
    throw new Error("KESO_PROXY_PATH_ALLOWLIST must contain at least one entry");
  }
  return entries.map((entry) => {
    if (entry.startsWith("/")) {
      return new RegExp(`^${escapeRegExp(entry)}`);
    }
    try {
      return new RegExp(entry);
    } catch {
      throw new Error("KESO_PROXY_PATH_ALLOWLIST contains an invalid regular expression");
    }
  });
}

function legacyPathPatterns(raw: string | undefined): string[] {
  const source = raw === undefined || raw === "" ? DEFAULT_PATH_ALLOWLIST : raw;
  return source.split(",").map((entry) => entry.trim()).filter((entry) => entry !== "");
}

/** Valide un connecteur fourni par la configuration dynamique. */
export function validateConnector(connector: ConnectorConfig): ConnectorConfig {
  if (!CONNECTOR_ID_PATTERN.test(connector.id)) {
    throw new Error("connector id must be a lowercase slug");
  }
  if (connector.scheme !== "http" && connector.scheme !== "https") {
    throw new Error("connector scheme must be http or https");
  }
  const host = connector.host.toLowerCase();
  if (!isValidConfiguredHost(host)) {
    throw new Error("connector host must be a hostname or an IP literal (no scheme, port or path)");
  }
  if (!Number.isInteger(connector.port) || connector.port < 1 || connector.port > 65_535) {
    throw new Error("connector port must be an integer between 1 and 65535");
  }
  if (
    !Array.isArray(connector.pathPatterns)
    || connector.pathPatterns.length === 0
    || connector.pathPatterns.some((pattern) => typeof pattern !== "string" || !pattern.startsWith("/"))
  ) {
    throw new Error("connector pathPatterns must contain paths starting with /");
  }
  if (!Number.isInteger(connector.timeoutMs) || connector.timeoutMs < 1 || connector.timeoutMs > 600_000) {
    throw new Error("connector timeoutMs must be an integer between 1 and 600000");
  }
  if (
    !Number.isInteger(connector.maxBodyBytes)
    || connector.maxBodyBytes < 1024
    || connector.maxBodyBytes > 1024 * 1024 * 1024
  ) {
    throw new Error("connector maxBodyBytes must be an integer between 1024 and 1073741824");
  }
  if (connector.secret !== null && (typeof connector.secret !== "string" || connector.secret.length === 0 || connector.secret.length > 4096 || hasControlChars(connector.secret))) {
    throw new Error("connector secret must contain between 1 and 4096 characters without control characters or be null");
  }
  const authType = connector.authType ?? "bearer";
  let username: string | null = null;
  if (authType === "basic") {
    // RFC 7617 : le login ne peut contenir ni « : » ni caractère de contrôle.
    if (
      typeof connector.username !== "string"
      || connector.username.length === 0
      || connector.username.length > 255
      || connector.username.includes(":")
      || hasControlChars(connector.username)
    ) {
      throw new Error("connector username must contain between 1 and 255 characters, without colon or control character");
    }
    if (connector.secret === null) {
      throw new Error("connector basic auth requires a password");
    }
    username = connector.username;
  } else if (authType !== "bearer") {
    throw new Error("connector authType must be bearer or basic");
  } else if (connector.username !== undefined && connector.username !== null) {
    throw new Error("connector username is only allowed with basic auth");
  }
  return {
    ...connector,
    host,
    pathPatterns: [...connector.pathPatterns],
    authType,
    username,
  };
}

/**
 * Charge la configuration historique Gitea sous la forme canonique multi-
 * connecteurs. Les variables KESO_GITEA_* restent la source de compatibilité.
 */
export function loadConnectors(env: NodeJS.ProcessEnv = process.env): ConnectorConfig[] {
  const connectorEnv: NodeJS.ProcessEnv = {
    ...env,
    KESO_PROXY_PATH_ALLOWLIST: env.KESO_GITEA_PATH_ALLOWLIST ?? env.KESO_PROXY_PATH_ALLOWLIST,
    KESO_PROXY_TIMEOUT_MS: env.KESO_GITEA_TIMEOUT_MS ?? env.KESO_PROXY_TIMEOUT_MS,
    KESO_PROXY_MAX_BODY_BYTES: env.KESO_GITEA_MAX_BODY_BYTES ?? env.KESO_PROXY_MAX_BODY_BYTES,
  };
  const legacy = loadProxyAllowlist(connectorEnv);
  const connector = validateConnector({
    id: "gitea",
    scheme: legacy.scheme,
    host: legacy.host,
    port: legacy.port,
    pathPatterns: legacyPathPatterns(connectorEnv.KESO_PROXY_PATH_ALLOWLIST),
    timeoutMs: legacy.timeoutMs,
    maxBodyBytes: legacy.maxBodyBytes,
    secret: env.KESO_GITEA_TOKEN ?? null,
  });
  return [connector];
}

/** Compile la vue canonique vers les contrôles historiques anti-SSRF. */
export function connectorAllowlist(connector: ConnectorConfig): ProxyAllowlist {
  const validated = validateConnector(connector);
  return {
    scheme: validated.scheme,
    host: validated.host,
    port: validated.port,
    pathPatterns: validated.pathPatterns.map((pattern) => new RegExp(`^${escapeRegExp(pattern)}`)),
    timeoutMs: validated.timeoutMs,
    maxBodyBytes: validated.maxBodyBytes,
  };
}

/**
 * Charge la liste d'autorisation depuis l'environnement. Une configuration
 * absente ou invalide fait échouer le chargement (jamais un contournement).
 */
export function loadProxyAllowlist(env: NodeJS.ProcessEnv = process.env): ProxyAllowlist {
  const schemeRaw = env.KESO_GITEA_SCHEME ?? DEFAULT_GITEA_SCHEME;
  if (schemeRaw !== "http" && schemeRaw !== "https") {
    throw new Error("KESO_GITEA_SCHEME must be http or https");
  }
  const hostRaw = env.KESO_GITEA_HOST ?? DEFAULT_GITEA_HOST;
  const host = hostRaw.toLowerCase();
  if (!isValidConfiguredHost(host)) {
    throw new Error("KESO_GITEA_HOST must be a hostname or an IP literal (no scheme, port or path)");
  }
  return {
    scheme: schemeRaw,
    host,
    port: parsePort(env.KESO_GITEA_PORT, DEFAULT_GITEA_PORT),
    pathPatterns: parsePathAllowlist(env.KESO_PROXY_PATH_ALLOWLIST),
    timeoutMs: parseIntegerEnv(env.KESO_PROXY_TIMEOUT_MS, DEFAULT_TIMEOUT_MS, 1, 600_000, "KESO_PROXY_TIMEOUT_MS"),
    maxBodyBytes: parseIntegerEnv(
      env.KESO_PROXY_MAX_BODY_BYTES,
      DEFAULT_MAX_BODY_BYTES,
      1024,
      1024 * 1024 * 1024,
      "KESO_PROXY_MAX_BODY_BYTES",
    ),
  };
}

/**
 * Valide un chemin (avec ou sans query) : décodage unique, rejet des segments
 * `..`, `.`, des antislashs, doubles encodages et séparateurs ambigus, puis
 * correspondance avec la liste d'autorisation de chemins.
 */
function validateAllowlistPath(allowlist: ProxyAllowlist, rawPath: string): ValidatedPath {
  if (typeof rawPath !== "string" || rawPath === "" || !rawPath.startsWith("/")) {
    throw new AllowlistViolationError("path");
  }
  if (hasControlChars(rawPath) || rawPath.includes("\\")) {
    throw new AllowlistViolationError("path");
  }
  const queryIndex = rawPath.indexOf("?");
  const rawPathname = queryIndex === -1 ? rawPath : rawPath.slice(0, queryIndex);
  const search = queryIndex === -1 ? "" : rawPath.slice(queryIndex);
  let decoded: string;
  try {
    decoded = decodeURIComponent(rawPathname);
  } catch {
    throw new AllowlistViolationError("path_encoding");
  }
  // Un pourcentage restant après un décodage = double encodage.
  if (decoded.includes("%") || hasControlChars(decoded) || decoded.includes("\\")) {
    throw new AllowlistViolationError("path_encoding");
  }
  const segments = decoded.split("/");
  for (let index = 1; index < segments.length; index += 1) {
    const segment = segments[index];
    if (segment === ".." || segment === ".") {
      throw new AllowlistViolationError("path_traversal");
    }
    // Seul un segment vide final (slash terminal) est admis.
    if (segment === "" && index !== segments.length - 1) {
      throw new AllowlistViolationError("path_separator");
    }
  }
  if (!allowlist.pathPatterns.some((pattern) => pattern.test(decoded))) {
    throw new AllowlistViolationError("path_not_allowed");
  }
  return { raw: rawPath, normalized: decoded, search };
}

export function validatePath(allowlist: ProxyAllowlist, rawPath: string): ValidatedPath;
export function validatePath(connectors: readonly ConnectorConfig[], connectorId: string, rawPath: string): ValidatedPath;
export function validatePath(
  target: ProxyAllowlist | readonly ConnectorConfig[],
  connectorIdOrPath: string,
  maybePath?: string,
): ValidatedPath {
  if (!Array.isArray(target)) {
    return validateAllowlistPath(target as ProxyAllowlist, connectorIdOrPath);
  }
  const connectors = target as readonly ConnectorConfig[];
  const connector = connectors.find((candidate) => candidate.id === connectorIdOrPath);
  if (connector === undefined || maybePath === undefined) {
    throw new AllowlistViolationError("connector_not_allowed");
  }
  return validateAllowlistPath(connectorAllowlist(connector), maybePath);
}

/** Extrait la partie chemin d'une URL brute (avant ? et #), autorité exclue. */
function rawPathOf(rawUrl: string): string {
  const withoutFragment = rawUrl.split("#", 1)[0] ?? "";
  const withoutQuery = withoutFragment.split("?", 1)[0] ?? "";
  const schemeMatch = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.exec(withoutQuery);
  if (schemeMatch === null) {
    return withoutQuery;
  }
  const afterScheme = withoutQuery.slice(schemeMatch[0].length);
  const pathStart = afterScheme.indexOf("/");
  return pathStart === -1 ? "" : afterScheme.slice(pathStart);
}

/**
 * Validation stricte d'une URL cible : re-parsing, schéma http/https
 * uniquement, hôte et port exactement ceux de la liste d'autorisation, pas
 * d'identifiants, pas de fragment, chemin conforme à la liste d'autorisation.
 * Retourne l'URL parsée en cas de succès.
 */
export function validateTargetUrl(allowlist: ProxyAllowlist, target: string | URL): URL {
  const raw = typeof target === "string" ? target : target.href;
  if (hasControlChars(raw) || raw.includes("\\")) {
    throw new AllowlistViolationError("url");
  }
  // Rejet des variantes de notation avant même le parsing (le parseur URL
  // normaliserait certains `..` lui-même).
  const rawPath = rawPathOf(raw);
  if (/(?:^|\/)(?:\.|%2e){2}(?:\/|$)/i.test(rawPath) || /(?:^|\/)\.(?:\/|$)/.test(rawPath)) {
    throw new AllowlistViolationError("path_traversal");
  }
  let url: URL;
  try {
    url = typeof target === "string" ? new URL(target) : target;
  } catch {
    throw new AllowlistViolationError("url_parse");
  }
  if (url.protocol !== "http:" && url.protocol !== "https:") {
    throw new AllowlistViolationError("scheme");
  }
  if (url.username !== "" || url.password !== "") {
    throw new AllowlistViolationError("userinfo");
  }
  if (url.hash !== "") {
    throw new AllowlistViolationError("fragment");
  }
  if (normalizeHostname(url.hostname) !== normalizeHostname(allowlist.host)) {
    throw new AllowlistViolationError("host");
  }
  const scheme = url.protocol.slice(0, -1);
  const defaultPort = scheme === "https" ? 443 : 80;
  // Port implicite rejeté sauf s'il est celui par défaut du schéma (le parseur
  // le rend alors vide) et que la cible configurée est ce même port.
  if (url.port === "" && allowlist.port !== defaultPort) {
    throw new AllowlistViolationError("port");
  }
  const effectivePort = url.port === "" ? defaultPort : Number(url.port);
  if (effectivePort !== allowlist.port) {
    throw new AllowlistViolationError("port");
  }
  validateAllowlistPath(allowlist, url.pathname + url.search);
  return url;
}

/**
 * Construit l'URL cible d'un chemin allowlisté à partir de la configuration de
 * confiance, puis la re-valide intégralement (re-parse compris).
 */
export function resolveTargetUrl(allowlist: ProxyAllowlist, path: string): URL {
  const validated = validateAllowlistPath(allowlist, path);
  const hostPart = allowlist.host.includes(":") ? `[${allowlist.host}]` : allowlist.host;
  const raw = `${allowlist.scheme}://${hostPart}:${allowlist.port}${validated.raw}`;
  return validateTargetUrl(allowlist, raw);
}

/**
 * Re-valide l'en-tête Location d'une redirection : mêmes contrôles qu'une URL
 * cible (schéma, hôte, port, chemin) avant toute éventuelle suite. Le proxy ne
 * suit jamais les redirections aveuglément.
 */
export function assertRedirectLocationAllowed(allowlist: ProxyAllowlist, location: string): URL {
  return validateTargetUrl(allowlist, location);
}

/* ------------------------------------------------------------------ */
/* Anti-SSRF : plages d'adresses bloquées et résolution DNS            */
/* ------------------------------------------------------------------ */

const BLOCKED_IPV4_RANGES: ReadonlyArray<readonly [bigint, bigint]> = [
  [0x00000000n, 0x00ffffffn], // 0.0.0.0/8 « ce réseau »
  [0x0a000000n, 0x0affffffn], // 10.0.0.0/8 privé
  [0x64400000n, 0x647fffffn], // 100.64.0.0/10 CGNAT
  [0x7f000000n, 0x7fffffffn], // 127.0.0.0/8 boucle locale
  [0xa9fe0000n, 0xa9feffffn], // 169.254.0.0/16 lien-local (métadonnées cloud)
  [0xac100000n, 0xac1fffffn], // 172.16.0.0/12 privé
  [0xc0000000n, 0xc00000ffn], // 192.0.0.0/24
  [0xc0000200n, 0xc00002ffn], // 192.0.2.0/24 TEST-NET-1
  [0xc0a80000n, 0xc0a8ffffn], // 192.168.0.0/16 privé
  [0xc6120000n, 0xc613ffffn], // 198.18.0.0/15 banc d'essai
  [0xc6336400n, 0xc63364ffn], // 198.51.100.0/24 TEST-NET-2
  [0xcb007100n, 0xcb0071ffn], // 203.0.113.0/24 TEST-NET-3
  [0xe0000000n, 0xffffffffn], // 224.0.0.0/4 multicast + diffusion
];

function parseIpv4ToBigInt(ip: string): bigint | null {
  const parts = ip.split(".");
  if (parts.length !== 4) {
    return null;
  }
  let value = 0n;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) {
      return null;
    }
    const octet = Number(part);
    if (octet > 255) {
      return null;
    }
    value = (value << 8n) | BigInt(octet);
  }
  return value;
}

function parseIpv6ToBigInt(ip: string): bigint | null {
  let text = ip.toLowerCase();
  const embedded = /(\d{1,3}(?:\.\d{1,3}){3})$/.exec(text);
  if (embedded !== null) {
    const embeddedIp = embedded[1] ?? "";
    const v4 = parseIpv4ToBigInt(embeddedIp);
    if (v4 === null) {
      return null;
    }
    text = `${text.slice(0, text.length - embeddedIp.length)}${(v4 >> 16n).toString(16)}:${(v4 & 0xffffn).toString(16)}`;
  }
  const halves = text.split("::");
  if (halves.length > 2) {
    return null;
  }
  const head = halves[0] === "" ? [] : (halves[0] ?? "").split(":");
  const tail = halves.length === 2 ? (halves[1] === "" ? [] : (halves[1] ?? "").split(":")) : [];
  if (halves.length === 1 && head.length !== 8) {
    return null;
  }
  if (halves.length === 2 && head.length + tail.length > 7) {
    return null;
  }
  const missing = 8 - head.length - tail.length;
  const hextets = [...head, ...new Array<string>(missing).fill("0"), ...tail];
  if (hextets.length !== 8) {
    return null;
  }
  let value = 0n;
  for (const hextet of hextets) {
    if (!/^[0-9a-f]{1,4}$/.test(hextet)) {
      return null;
    }
    value = (value << 16n) | BigInt(parseInt(hextet, 16));
  }
  return value;
}

function isBlockedIpv4Value(value: bigint): boolean {
  for (const [low, high] of BLOCKED_IPV4_RANGES) {
    if (value >= low && value <= high) {
      return true;
    }
  }
  return false;
}

function isBlockedIpv6Value(value: bigint): boolean {
  if (value <= 1n) {
    return true; // :: (non spécifiée) et ::1 (boucle locale)
  }
  const prefix32 = value >> 96n;
  if (prefix32 === 0x20010000n) {
    return true; // 2001::/32 Teredo
  }
  if (prefix32 === 0x20010db8n) {
    return true; // 2001:db8::/32 documentation
  }
  if (value >> 64n === 0x0100000000000000n) {
    return true; // 100::/64 discard-only
  }
  const top32 = value >> 32n;
  if (top32 === 0xffffn) {
    // ::ffff:0:0/96 (IPv4 mappée) : juger l'IPv4 embarquée.
    return isBlockedIpv4Value(value & 0xffffffffn);
  }
  if (value >> 96n === 0x64ff9bn) {
    // 64:ff9b::/96 (NAT64 bien connu) : juger l'IPv4 embarquée.
    return isBlockedIpv4Value(value & 0xffffffffn);
  }
  if (top32 === 0n) {
    // ::/96 (IPv4 compatible, déprécié) : juger l'IPv4 embarquée.
    return isBlockedIpv4Value(value);
  }
  if (value >> 121n === 0x7en) {
    return true; // fc00::/7 adresses locales uniques
  }
  if (value >> 118n === 0x3fan) {
    return true; // fe80::/10 lien-local
  }
  if (value >> 120n === 0xffn) {
    return true; // ff00::/8 multicast
  }
  return false;
}

/**
 * Une adresse est bloquée si elle est invalide, loopback, privée, lien-local,
 * réservée, multicast, etc. (IPv4 et IPv6, y compris les formes IPv4 mappées).
 */
export function isBlockedIp(ip: string): boolean {
  const family = isIP(ip);
  if (family === 4) {
    const value = parseIpv4ToBigInt(ip);
    return value === null ? true : isBlockedIpv4Value(value);
  }
  if (family === 6) {
    const value = parseIpv6ToBigInt(ip);
    return value === null ? true : isBlockedIpv6Value(value);
  }
  return true;
}

/**
 * Résout l'hôte d'une cible validée et contrôle chaque adresse résolue.
 * Toute adresse bloquée est refusée, sauf si l'hôte est exactement la cible
 * allowlistée (une cible homelab privée comme 10.0.0.30 est alors admise).
 * Retourne les adresses épinglées : le client s'y connecte directement, ce qui
 * re-vérifie la cible après résolution.
 */
export async function resolveTargetAddresses(
  allowlist: ProxyAllowlist,
  hostname: string,
  lookup: LookupAllFn = defaultLookupAll,
): Promise<string[]> {
  const normalized = normalizeHostname(hostname);
  const isAllowlistedTarget = normalized === normalizeHostname(allowlist.host);
  let addresses: string[];
  if (isIP(normalized) !== 0) {
    addresses = [normalized];
  } else {
    let resolved: LookupAddress[];
    try {
      resolved = await lookup(normalized);
    } catch {
      throw new AllowlistViolationError("dns");
    }
    addresses = resolved.map((entry) => entry.address);
    if (addresses.length === 0) {
      throw new AllowlistViolationError("dns");
    }
  }
  for (const address of addresses) {
    if (isBlockedIp(address) && !isAllowlistedTarget) {
      throw new AllowlistViolationError("ssrf_address");
    }
  }
  return addresses;
}
