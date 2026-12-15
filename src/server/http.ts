import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { db as defaultDb } from "../db/client.js";
import { AllowlistViolationError, CONNECTOR_ID_PATTERN, connectorAllowlist, loadConnectors } from "../proxy/allowlist.js";
import { forwardStream, PROXY_STREAM_AUDIT_ACTION, ProxyError, type ProxyContext } from "../proxy/client.js";
import { loadMasterKey } from "../security/crypto.js";
import { authenticate as authenticateToken, handleMcpRequest, MCP_PATH, type McpDeps } from "../mcp/server.js";
import { loadDashboardAuth, type DashboardAuthenticator } from "../dashboard/auth/index.js";
import { ProxyTrustAuthenticator } from "../dashboard/auth/proxy-trust.js";
import type { AuthenticatedUser } from "../dashboard/auth/types.js";
import { handleDashboardRequest } from "../dashboard/api.js";
import { isDashboardAsset } from "../dashboard/assets.js";
import { CONFIG_WRITE_SCOPE, DynamicConfigCache, type RateLimitPolicy } from "../dashboard/config.js";
import { hasScope, ScopeDeniedError, requireScope } from "../security/tokens.js";
import { append } from "../security/audit.js";
import { MCP_AUTH_FAILED_ACTION } from "../mcp/server.js";
import { MCP_TOOL_DENIED_ACTION } from "../mcp/tools.js";
import { scopeForToolId } from "../mcp/registry.js";

/**
 * Serveur HTTP Node de Keso : /healthz (sonde) et /mcp (transport MCP
 * streamable HTTP, auth Bearer kes_). Les routes / et /api/* forment le
 * dashboard, séparé de /mcp et protégé par le provider configuré.
 */

const DEFAULT_PORT = 3000;
const MCP_RATE_LIMIT: RateLimitPolicy = { limit: 60, windowMs: 60_000 };
const API_RATE_LIMIT: RateLimitPolicy = { limit: 120, windowMs: 60_000 };

interface RateWindow {
  startedAt: number;
  count: number;
  limit: number;
  windowMs: number;
}

/** Small, per-process edge guard. The reverse proxy remains the authoritative
 * distributed limit; this limits an accidental or hostile direct LAN client. */
class FixedWindowRateLimiter {
  private readonly windows = new Map<string, RateWindow>();

  public take(key: string, policy: { limit: number; windowMs: number }): boolean {
    const now = Date.now();
    const current = this.windows.get(key);
    if (
      current === undefined ||
      current.limit !== policy.limit ||
      current.windowMs !== policy.windowMs ||
      now - current.startedAt >= policy.windowMs
    ) {
      this.windows.set(key, { startedAt: now, count: 1, ...policy });
      return true;
    }
    current.count += 1;
    return current.count <= policy.limit;
  }
}

export function readPort(rawPort: string | undefined): number {
  if (rawPort === undefined) {
    return DEFAULT_PORT;
  }

  const port = Number(rawPort);
  if (!Number.isInteger(port) || port < 1 || port > 65_535) {
    throw new Error("PORT must be an integer between 1 and 65535");
  }

  return port;
}

/**
 * Charge les dépendances depuis l'environnement. Une configuration de sécurité
 * absente ou invalide (KESO_MASTER_KEY, allowlist proxy) fait échouer le
 * chargement : jamais de contournement au démarrage.
 */
export interface KesoServerDeps extends McpDeps {
  dashboardAuth?: DashboardAuthenticator;
  dynamicConfig?: DynamicConfigCache;
  /** Exact public origin allowed for browser API requests; no wildcard CORS. */
  corsAllowedOrigin?: string;
  publicBaseUrl?: string;
}

export function parsePublicBaseUrl(rawValue: string | undefined): string | undefined {
  if (rawValue === undefined || rawValue.trim() === "") return undefined;
  if (!/^https?:\/\//i.test(rawValue)) {
    throw new Error("KESO_PUBLIC_BASE_URL must be an absolute http(s) URL");
  }
  let url: URL;
  try {
    url = new URL(rawValue);
  } catch {
    throw new Error("KESO_PUBLIC_BASE_URL must be an absolute http(s) URL");
  }
  if (url.protocol !== "http:" && url.protocol !== "https:") {
    throw new Error("KESO_PUBLIC_BASE_URL must be an absolute http(s) URL");
  }
  return url.origin;
}

export function loadDepsFromEnv(env: NodeJS.ProcessEnv = process.env): KesoServerDeps {
  const database = defaultDb;
  const connectors = loadConnectors(env);
  const gitea = connectors.find((connector) => connector.id === "gitea");
  if (gitea === undefined) {
    throw new Error("a connector named gitea is required");
  }
  const allowlist = connectorAllowlist(gitea);
  const masterKey = loadMasterKey(env);
  const dashboardAuth = loadDashboardAuth(env);
  const proxy: ProxyContext = {
    connectors,
    allowlist,
    db: database,
    masterKey,
  };
  const deps: KesoServerDeps = {
    db: database,
    proxy,
    dashboardAuth,
    dynamicConfig: new DynamicConfigCache({
      db: database,
      masterKey,
      env,
      initialProxyAllowlist: allowlist,
      initialDashboardAuth: dashboardAuth,
    }),
  };
  if (env.KESO_CORS_ALLOWED_ORIGIN !== undefined) {
    deps.corsAllowedOrigin = env.KESO_CORS_ALLOWED_ORIGIN;
  }
  const publicBaseUrl = parsePublicBaseUrl(env.KESO_PUBLIC_BASE_URL);
  if (publicBaseUrl !== undefined) deps.publicBaseUrl = publicBaseUrl;
  return deps;
}

export function createKesoServer(deps: KesoServerDeps): Server {
  const limiter = new FixedWindowRateLimiter();
  return createServer((request, response) => {
    void routeRequest(deps, limiter, request, response);
  });
}

function clientKey(request: IncomingMessage): string {
  return request.socket.remoteAddress ?? "unknown";
}

function requestPublicBaseUrl(
  deps: KesoServerDeps,
  request: IncomingMessage,
  dashboardAuth: DashboardAuthenticator | undefined,
): string {
  if (deps.publicBaseUrl !== undefined) return deps.publicBaseUrl;
  const forwardedProto = request.headers["x-forwarded-proto"];
  const trustedForwardedProto = dashboardAuth instanceof ProxyTrustAuthenticator
    && dashboardAuth.isTrustedProxy(request)
    && typeof forwardedProto === "string"
    && (forwardedProto === "http" || forwardedProto === "https")
      ? forwardedProto
      : undefined;
  const encrypted = (request.socket as typeof request.socket & { encrypted?: boolean }).encrypted === true;
  const scheme = trustedForwardedProto ?? (encrypted ? "https" : "http");
  const host = request.headers.host;
  if (typeof host !== "string" || host === "" || /[\s/@\\]/.test(host)) return `${scheme}://localhost`;
  try {
    return new URL(`${scheme}://${host}`).origin;
  } catch {
    return `${scheme}://localhost`;
  }
}

async function readStreamRequestBody(request: IncomingMessage, maxBodyBytes: number): Promise<Buffer | undefined> {
  if (request.method !== "POST") return undefined;
  const contentType = request.headers["content-type"]?.split(";", 1)[0]?.trim().toLowerCase();
  if (contentType !== "application/json" && contentType?.endsWith("+json") !== true) {
    throw new ProxyError("invalid_content_type");
  }
  const declaredLength = Number(request.headers["content-length"]);
  if (Number.isFinite(declaredLength) && declaredLength > maxBodyBytes) {
    throw new ProxyError("proxy_request_too_large");
  }
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of request) {
    const buffer = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk as Uint8Array);
    size += buffer.length;
    if (size > maxBodyBytes) throw new ProxyError("proxy_request_too_large");
    chunks.push(buffer);
  }
  return Buffer.concat(chunks);
}

async function handleStreamRequest(
  deps: KesoServerDeps,
  request: IncomingMessage,
  response: ServerResponse,
  connectorId: string,
): Promise<void> {
  const auth = await authenticateToken(deps, request);
  if (auth === null) {
    try {
      await append(deps.db, "anonymous", MCP_AUTH_FAILED_ACTION, null, { path: `/stream/${connectorId}` });
    } catch {
      // Le refus d'authentification prime sur une indisponibilité de l'audit.
    }
    response.writeHead(401, { "content-type": "application/json", "www-authenticate": 'Bearer realm="keso-mcp"' });
    response.end(JSON.stringify({ error: "unauthorized" }));
    return;
  }
  const toolId = `connector.${connectorId}.call`;
  const scope = scopeForToolId(toolId);
  try {
    requireScope(auth.scopes, scope);
  } catch (error) {
    if (!(error instanceof ScopeDeniedError)) throw error;
    await append(deps.db, auth.id, MCP_TOOL_DENIED_ACTION, toolId, { scope });
    response.writeHead(403, { "content-type": "application/json" });
    response.end(JSON.stringify({ error: "scope_denied" }));
    return;
  }
  const parsed = new URL(request.url ?? "/", "http://localhost");
  const upstreamPath = parsed.searchParams.get("path");
  if (upstreamPath === null) {
    response.writeHead(400, { "content-type": "application/json" });
    response.end(JSON.stringify({ error: "invalid_path" }));
    return;
  }
  let streamStarted = false;
  try {
    const connector = deps.proxy.connectors?.find((candidate) => candidate.id === connectorId);
    if (connector === undefined) throw new AllowlistViolationError("connector_not_allowed");
    const body = await readStreamRequestBody(request, connector.maxBodyBytes);
    streamStarted = true;
    await forwardStream(deps.proxy, auth.id, connectorId, upstreamPath, request.method ?? "GET", body, response, (head) => {
      const contentType = head.headers["content-type"];
      const contentLength = head.headers["content-length"];
      const headers: Record<string, string | string[]> = {};
      if (contentType !== undefined) headers["content-type"] = contentType;
      if (contentLength !== undefined) headers["content-length"] = contentLength;
      response.writeHead(head.status, headers);
    });
  } catch (error) {
    if (!streamStarted) {
      const refused = error instanceof AllowlistViolationError
        ? error.reason
        : error instanceof ProxyError
          ? error.message
          : "stream_request_failed";
      await append(deps.db, auth.id, PROXY_STREAM_AUDIT_ACTION, null, {
        method: request.method ?? "GET",
        path: upstreamPath,
        status: 0,
        refused,
      });
    }
    if (response.headersSent) {
      response.destroy();
      return;
    }
    const status = error instanceof AllowlistViolationError
      ? 403
      : error instanceof ProxyError && error.message === "invalid_content_type"
        ? 415
        : error instanceof ProxyError && error.message === "proxy_request_too_large"
          ? 413
          : 502;
    const responseError = status === 403 ? "forbidden"
      : status === 415 ? "unsupported_media_type"
        : status === 413 ? "request_too_large"
          : "upstream_error";
    response.writeHead(status, { "content-type": "application/json" });
    response.end(JSON.stringify({ error: responseError }));
  }
}

function setSecurityHeaders(response: ServerResponse): void {
  response.setHeader("content-security-policy", "default-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'; object-src 'none'");
  response.setHeader("x-content-type-options", "nosniff");
  response.setHeader("x-frame-options", "DENY");
  response.setHeader("referrer-policy", "no-referrer");
  response.setHeader("permissions-policy", "camera=(), geolocation=(), microphone=()");
  response.setHeader("cross-origin-opener-policy", "same-origin");
  response.setHeader("cache-control", "no-store");
}

function logRequest(request: IncomingMessage, response: ServerResponse, startedAt: number): void {
  console.info(JSON.stringify({
    event: "http_request",
    method: request.method,
    path: (request.url ?? "/").split("?", 1)[0],
    status: response.statusCode,
    remoteAddress: request.socket.remoteAddress,
    durationMs: Date.now() - startedAt,
  }));
}

async function routeRequest(deps: KesoServerDeps, limiter: FixedWindowRateLimiter, request: IncomingMessage, response: ServerResponse): Promise<void> {
  deps = { ...deps, proxy: { ...deps.proxy } };
  const startedAt = Date.now();
  response.on("finish", () => logRequest(request, response, startedAt));
  try {
    const path = (request.url ?? "/").split("?", 1)[0] ?? "/";
    setSecurityHeaders(response);
    if (request.method === "GET" && path === "/healthz") {
      response.writeHead(200, { "content-type": "application/json" });
      response.end(JSON.stringify({ status: "ok" }));
      return;
    }

    let dashboardAuth = deps.dashboardAuth;
    let corsAllowedOrigin = deps.corsAllowedOrigin;
    let mcpRateLimit = MCP_RATE_LIMIT;
    let apiRateLimit = API_RATE_LIMIT;
    if (deps.dynamicConfig !== undefined) {
      const config = await deps.dynamicConfig.get();
      deps.proxy.connectors = config.connectors;
      deps.proxy.allowlist = config.proxyAllowlist;
      dashboardAuth = config.dashboardAuth;
      corsAllowedOrigin = config.corsAllowedOrigin ?? undefined;
      mcpRateLimit = { limit: config.mcpRateLimit, windowMs: config.mcpRateWindowMs };
      apiRateLimit = { limit: config.apiRateLimit, windowMs: config.apiRateWindowMs };
    }
    const origin = request.headers.origin;
    if (typeof origin === "string") {
      if (corsAllowedOrigin === undefined || origin !== corsAllowedOrigin) {
        response.writeHead(403, { "content-type": "application/json" });
        response.end(JSON.stringify({ error: "origin_forbidden" }));
        return;
      }
      response.setHeader("access-control-allow-origin", origin);
      response.setHeader("vary", "Origin");
      response.setHeader("access-control-allow-methods", "GET, POST, PUT, PATCH, DELETE");
      response.setHeader("access-control-allow-headers", "authorization, content-type, cf-access-jwt-assertion");
      if (request.method === "OPTIONS") {
        response.writeHead(204);
        response.end();
        return;
      }
    }

    if (path === MCP_PATH) {
      if (!limiter.take(`mcp:${clientKey(request)}`, mcpRateLimit)) {
        response.writeHead(429, {
          "content-type": "application/json",
          "retry-after": String(Math.ceil(mcpRateLimit.windowMs / 1000)),
        });
        response.end(JSON.stringify({ error: "rate_limited" }));
        return;
      }
      await handleMcpRequest(deps, request, response, requestPublicBaseUrl(deps, request, dashboardAuth));
      return;
    }

    const streamMatch = /^\/stream\/([^/]+)$/.exec(path);
    if ((request.method === "GET" || request.method === "POST") && streamMatch !== null) {
      if (!limiter.take(`mcp:${clientKey(request)}`, mcpRateLimit)) {
        response.writeHead(429, {
          "content-type": "application/json",
          "retry-after": String(Math.ceil(mcpRateLimit.windowMs / 1000)),
        });
        response.end(JSON.stringify({ error: "rate_limited" }));
        return;
      }
      let connectorId: string;
      try {
        connectorId = decodeURIComponent(streamMatch[1] ?? "");
      } catch {
        response.writeHead(404, { "content-type": "application/json" });
        response.end(JSON.stringify({ error: "not_found" }));
        return;
      }
      if (!CONNECTOR_ID_PATTERN.test(connectorId)) {
        response.writeHead(404, { "content-type": "application/json" });
        response.end(JSON.stringify({ error: "not_found" }));
        return;
      }
      await handleStreamRequest(deps, request, response, connectorId);
      return;
    }

    if (path === "/" || path === "/dashboard.js" || path === "/dashboard.css" || path === "/config" || path === "/config.js" || isDashboardAsset(path) || path.startsWith("/api/")) {
      if (path.startsWith("/api/") && !limiter.take(`api:${clientKey(request)}`, apiRateLimit)) {
        response.writeHead(429, {
          "content-type": "application/json",
          "retry-after": String(Math.ceil(apiRateLimit.windowMs / 1000)),
        });
        response.end(JSON.stringify({ error: "rate_limited" }));
        return;
      }
      const user = await dashboardAuth?.authenticate(request);
      if (path === "/api/config" || path === "/api/audit") {
        const configAccess = await authorizeConfig(deps, request, user);
        if (configAccess.actor === null) {
          response.writeHead(configAccess.status, {
            "content-type": "application/json",
            "cache-control": "no-store",
          });
          response.end(JSON.stringify({ error: configAccess.status === 401 ? "unauthorized" : "forbidden" }));
          return;
        }
        await handleDashboardRequest(deps, request, response, path, configAccess.actor);
        return;
      }
      if (user === undefined || user === null) {
        response.writeHead(401, { "content-type": "application/json", "cache-control": "no-store" });
        response.end(JSON.stringify({ error: "unauthorized" }));
        return;
      }
      const actor = user.email ?? user.name;
      await handleDashboardRequest(deps, request, response, path, actor, user);
      return;
    }

    response.writeHead(404, { "content-type": "application/json" });
    response.end(JSON.stringify({ error: "not_found" }));
  } catch {
    if (!response.headersSent) {
      response.writeHead(500, { "content-type": "application/json" });
    }
    response.end(JSON.stringify({ error: "internal_error" }));
  }
}

async function authorizeConfig(
  deps: KesoServerDeps,
  request: IncomingMessage,
  user: AuthenticatedUser | null | undefined,
): Promise<{ actor: string | null; status: 401 | 403 }> {
  if (user?.roles?.includes("admin") === true) {
    return { actor: user.email ?? user.name, status: 403 };
  }
  const token = await authenticateToken(deps, request);
  if (token !== null) {
    return hasScope(token.scopes, CONFIG_WRITE_SCOPE)
      ? { actor: `token:${token.id}`, status: 403 }
      : { actor: null, status: 403 };
  }
  return { actor: null, status: user === undefined || user === null ? 401 : 403 };
}
