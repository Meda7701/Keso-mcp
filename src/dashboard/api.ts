import type { IncomingMessage, ServerResponse } from "node:http";
import type { Db } from "../db/client.js";
import { discover, DiscoveryError } from "../discovery/index.js";
import { MAX_DOCUMENT_BYTES } from "../discovery/parse.js";
import { listToolCatalog } from "../mcp/registry.js";
import type { ProxyContext } from "../proxy/client.js";
import { append, appendWithClient, fetchChain, verifyChainInDb } from "../security/audit.js";
import { encryptSecret, GITEA_SECRET_CONTEXT } from "../security/crypto.js";
import { createToken, normalizeScopes } from "../security/tokens.js";
import type { AuthenticatedUser } from "./auth/types.js";
import { isDashboardAsset, readDashboardAsset } from "./assets.js";
import { CONFIG_UPDATE_ACTION,CONFIG_WRITE_SCOPE, type DynamicConfigCache } from "./config.js";
import { configHtml, configScript, dashboardHtml, dashboardScript, dashboardStyles } from "./ui/index.js";

export const DASHBOARD_ACCESS_ACTION = "dashboard.access";
export const DASHBOARD_TOKEN_CREATED_ACTION = "dashboard.token_created";
export const DASHBOARD_TOKEN_REVOKED_ACTION = "dashboard.token_revoked";
export const DASHBOARD_TOKEN_UPDATED_ACTION = "dashboard.token_updated";
export const DASHBOARD_TOKEN_DELETED_ACTION = "dashboard.token_deleted";
export const DASHBOARD_GITEA_BOOTSTRAPPED_ACTION = "dashboard.gitea_bootstrapped";

export interface DashboardDeps {
  db: Db;
  proxy: ProxyContext;
  dynamicConfig?: DynamicConfigCache;
}

interface ListedToken {
  id: string;
  name: string;
  scopes: unknown;
  created_at: Date | string;
  revoked_at: Date | string | null;
}

function sendJson(response: ServerResponse, status: number, body: unknown): void {
  response.writeHead(status, { "content-type": "application/json", "cache-control": "no-store" });
  response.end(JSON.stringify(body));
}

function sendDashboard(response: ServerResponse, html = dashboardHtml): void {
  response.writeHead(200, {
    "content-type": "text/html; charset=utf-8",
    "cache-control": "no-store",
    "x-content-type-options": "nosniff",
  });
  response.end(html);
}

function sendDashboardScript(response: ServerResponse, script = dashboardScript): void {
  response.writeHead(200, {
    "content-type": "application/javascript; charset=utf-8",
    "cache-control": "no-store",
    "x-content-type-options": "nosniff",
  });
  response.end(script);
}

function sendDashboardStyles(response: ServerResponse): void {
  response.writeHead(200, {
    "content-type": "text/css; charset=utf-8",
    "cache-control": "no-store",
    "x-content-type-options": "nosniff",
  });
  response.end(dashboardStyles);
}

async function readJson(request: IncomingMessage, maxBytes = 64 * 1024): Promise<unknown> {
  const chunks: Uint8Array[] = [];
  let size = 0;
  for await (const chunk of request.iterator({ destroyOnReturn: false })) {
    const buffer = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    size += buffer.length;
    if (size > maxBytes) {
      request.resume();
      throw new Error("body_too_large");
    }
    chunks.push(buffer);
  }
  try {
    return JSON.parse(Buffer.concat(chunks).toString("utf8")) as unknown;
  } catch {
    throw new Error("invalid_json");
  }
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function serializeDate(value: Date | string | null): string | null {
  if (value === null) {
    return null;
  }
  const date = value instanceof Date ? value : new Date(value);
  return Number.isNaN(date.getTime()) ? null : date.toISOString();
}

function serializeHash(value: Buffer | null): string | null {
  return value === null ? null : value.toString("hex");
}

function validateTokenInput(
  body: unknown,
  proxy: ProxyContext,
): { name: string; scopes: string[] } | null {
  if (!isRecord(body) || typeof body.name !== "string" || body.name.trim() === "" || body.name.length > 255) {
    return null;
  }
  const scopes = validateTokenScopes(body, proxy);
  if (scopes === null) {
    return null;
  }
  return { name: body.name.trim(), scopes };
}

function validateTokenScopes(body: unknown, proxy: ProxyContext): string[] | null {
  if (!isRecord(body)) {
    return null;
  }
  const scopes = normalizeScopes(body.scopes);
  const validScopes = new Set([
    ...listToolCatalog(proxy.connectors).map((tool) => tool.requiredScope),
    CONFIG_WRITE_SCOPE,
  ]);
  return scopes !== null && scopes.every((scope) => validScopes.has(scope)) ? scopes : null;
}

function parseTokenRevokeId(path: string): string | null {
  const match = /^\/api\/tokens\/(\d+)\/revoke$/.exec(path);
  return match === null ? null : (match[1] ?? null);
}

function parseTokenId(path: string): string | null {
  const match = /^\/api\/tokens\/(\d+)$/.exec(path);
  return match === null ? null : (match[1] ?? null);
}

function parseAuditLimit(request: IncomingMessage): number | null {
  const value = new URL(request.url ?? "/api/audit", "http://localhost").searchParams.get("limit");
  if (value === null) {
    return null;
  }
  if (!/^[1-9]\d*$/.test(value)) {
    throw new Error("invalid_audit_limit");
  }
  const limit = Number(value);
  if (!Number.isSafeInteger(limit) || limit > 100) {
    throw new Error("invalid_audit_limit");
  }
  return limit;
}

/** Seul le rôle `admin` peut émettre ou conserver le scope `config:write`. */
export function isAdmin(user: AuthenticatedUser | undefined): boolean {
  return user?.roles?.includes("admin") === true;
}

const CONFIG_WRITE_REFUSAL_REASON = "config_write_requires_admin";
const ADMIN_TOKEN_REFUSAL_REASON = "admin_token_protected";

function isAdminToken(scopes: unknown): boolean {
  return normalizeScopes(scopes)?.includes(CONFIG_WRITE_SCOPE) === true;
}

/**
 * Permissions effectives d'une session dashboard, alignées sur le routeur :
 * toute session authentifiée lit le catalogue et gère les jetons ; seul le rôle
 * `admin` ouvre `/api/config` et `/api/audit`.
 */
export function dashboardPermissions(user: AuthenticatedUser | undefined): string[] {
  const permissions = ["dashboard:read", "tokens:manage"];
  if (user?.roles?.includes("admin") === true) {
    permissions.push("audit:read", CONFIG_WRITE_SCOPE);
  }
  return permissions;
}

async function isLegacyGiteaSecretConfigured(db: Db): Promise<boolean> {
  const rows = await db.query<{ key: string }>("SELECT key FROM config WHERE key = $1", ["gitea_token"]);
  return rows.length > 0;
}

/**
 * Route / et /api/*. Son appel suppose que le provider du dashboard a déjà
 * validé l'identité, dont le nom ou l'e-mail est utilisé comme acteur d'audit.
 */
export async function handleDashboardRequest(
  deps: DashboardDeps,
  request: IncomingMessage,
  response: ServerResponse,
  path: string,
  actor: string,
  user?: AuthenticatedUser,
): Promise<void> {
  // Police et icône : contenu public et constant, mis en cache par le navigateur
  // et tenu hors du journal, qui ne trace que les accès à des données.
  if (request.method === "GET" && isDashboardAsset(path)) {
    const asset = await readDashboardAsset(path);
    response.writeHead(200, {
      "content-type": asset.contentType,
      "cache-control": "private, max-age=604800",
      "x-content-type-options": "nosniff",
    });
    response.end(asset.body);
    return;
  }

  await append(deps.db, actor, DASHBOARD_ACCESS_ACTION, null, { method: request.method ?? "GET", path });

  if (request.method === "GET" && path === "/") {
    sendDashboard(response);
    return;
  }
  if (request.method === "GET" && path === "/dashboard.js") {
    sendDashboardScript(response);
    return;
  }
  if (request.method === "GET" && path === "/dashboard.css") {
    sendDashboardStyles(response);
    return;
  }
  if (request.method === "GET" && path === "/config") {
    sendDashboard(response, configHtml);
    return;
  }
  if (request.method === "GET" && path === "/config.js") {
    sendDashboardScript(response, configScript);
    return;
  }
  if (request.method === "GET" && path === "/api/me") {
    await append(deps.db, actor, "dashboard.identity_read", null, {});
    sendJson(response, 200, {
      identity: {
        name: user?.name ?? actor,
        email: user?.email ?? null,
        provider: user?.provider ?? "unknown",
        actor,
        roles: [...(user?.roles ?? [])],
        scopes: [...(user?.scopes ?? [])],
        permissions: dashboardPermissions(user),
      },
    });
    return;
  }
  if (request.method === "GET" && path === "/api/tools") {
    await append(deps.db, actor, "dashboard.tools_read", null, {});
    sendJson(response, 200, {
      tools: listToolCatalog(deps.proxy.connectors).map((tool) => ({
        name: tool.name,
        toolId: tool.toolId,
        description: tool.description,
        requiredScope: tool.requiredScope,
      })),
    });
    return;
  }
  if (request.method === "GET" && path === "/api/tokens") {
    const tokens = await deps.db.query<ListedToken>(
      "SELECT id, name, scopes, created_at, revoked_at FROM api_tokens ORDER BY id ASC",
    );
    await append(deps.db, actor, "dashboard.tokens_read", null, { count: tokens.length });
    sendJson(response, 200, {
      tokens: tokens.map((token) => ({
        id: token.id,
        name: token.name,
        scopes: normalizeScopes(token.scopes) ?? [],
        createdAt: serializeDate(token.created_at),
        revokedAt: serializeDate(token.revoked_at),
      })),
    });
    return;
  }
  if (request.method === "POST" && path === "/api/tokens") {
    let body: unknown;
    try {
      body = await readJson(request);
    } catch (error) {
      if (!(error instanceof Error && error.message === "invalid_json")) {
        throw error;
      }
      await append(deps.db, actor, "dashboard.token_creation_refused", null, { reason: "invalid_json" });
      sendJson(response, 400, { error: "invalid_json" });
      return;
    }
    const input = validateTokenInput(body, deps.proxy);
    if (input === null) {
      await append(deps.db, actor, "dashboard.token_creation_refused", null, { reason: "invalid_request" });
      sendJson(response, 400, { error: "invalid_token_request" });
      return;
    }
    if (!isAdmin(user) && input.scopes.includes(CONFIG_WRITE_SCOPE)) {
      await append(deps.db, actor, "dashboard.token_creation_refused", null, { reason: CONFIG_WRITE_REFUSAL_REASON });
      sendJson(response, 403, { error: "config_write_forbidden" });
      return;
    }
    const issued = await createToken(deps.db, input.name, input.scopes);
    await append(deps.db, actor, DASHBOARD_TOKEN_CREATED_ACTION, null, {
      id: issued.id,
      name: issued.name,
      scopes: issued.scopes,
    });
    sendJson(response, 201, { token: issued });
    return;
  }
  const tokenId = parseTokenId(path);
  if (request.method === "PATCH" && tokenId !== null) {
    let body: unknown;
    try {
      body = await readJson(request);
    } catch (error) {
      const reason = error instanceof Error ? error.message : "invalid_json";
      if (reason !== "invalid_json" && reason !== "body_too_large") {
        throw error;
      }
      sendJson(response, 400, { error: reason });
      return;
    }
    const scopes = validateTokenScopes(body, deps.proxy);
    if (scopes === null) {
      sendJson(response, 400, { error: "invalid_token_scopes" });
      return;
    }
    if (!isAdmin(user) && scopes.includes(CONFIG_WRITE_SCOPE)) {
      await append(deps.db, actor, "dashboard.token_update_refused", null, { id: tokenId, reason: CONFIG_WRITE_REFUSAL_REASON });
      sendJson(response, 403, { error: "config_write_forbidden" });
      return;
    }
    const result = await deps.db.withTransaction(async (client) => {
      const rows = await client.query<{ id: string; name: string; scopes: unknown; revoked_at: Date | string | null }>(
        "SELECT id, name, scopes, revoked_at FROM api_tokens WHERE id = $1 FOR UPDATE",
        [tokenId],
      );
      const token = rows[0];
      if (token === undefined) {
        return { status: "not_found" as const };
      }
      if (!isAdmin(user) && isAdminToken(token.scopes)) {
        await appendWithClient(client, actor, "dashboard.token_update_refused", null, {
          id: token.id,
          reason: ADMIN_TOKEN_REFUSAL_REASON,
        });
        return { status: "protected" as const };
      }
      if (token.revoked_at !== null) {
        return { status: "revoked" as const };
      }
      await client.query(
        "UPDATE api_tokens SET scopes = $2::jsonb WHERE id = $1",
        [tokenId, JSON.stringify(scopes)],
      );
      await appendWithClient(client, actor, DASHBOARD_TOKEN_UPDATED_ACTION, null, {
        id: token.id,
        name: token.name,
        changedKeys: ["scopes"],
      });
      return { status: "updated" as const, token: { id: token.id, name: token.name, scopes } };
    });
    if (result.status === "not_found") {
      sendJson(response, 404, { error: "token_not_found" });
      return;
    }
    if (result.status === "revoked") {
      sendJson(response, 409, { error: "token_revoked" });
      return;
    }
    if (result.status === "protected") {
      sendJson(response, 403, { error: ADMIN_TOKEN_REFUSAL_REASON });
      return;
    }
    sendJson(response, 200, { token: result.token });
    return;
  }
  if (request.method === "DELETE" && tokenId !== null) {
    const result = await deps.db.withTransaction(async (client) => {
      const rows = await client.query<{ id: string; name: string; scopes: unknown; revoked_at: Date | string | null }>(
        "SELECT id, name, scopes, revoked_at FROM api_tokens WHERE id = $1 FOR UPDATE",
        [tokenId],
      );
      const token = rows[0];
      if (token === undefined) {
        return "not_found" as const;
      }
      if (!isAdmin(user) && isAdminToken(token.scopes)) {
        await appendWithClient(client, actor, "dashboard.token_deletion_refused", null, {
          id: token.id,
          reason: ADMIN_TOKEN_REFUSAL_REASON,
        });
        return "protected" as const;
      }
      if (token.revoked_at === null) {
        return "active" as const;
      }
      await client.query("DELETE FROM api_tokens WHERE id = $1", [tokenId]);
      await appendWithClient(client, actor, DASHBOARD_TOKEN_DELETED_ACTION, null, {
        id: token.id,
        name: token.name,
      });
      return "deleted" as const;
    });
    if (result === "not_found") {
      sendJson(response, 404, { error: "token_not_found" });
      return;
    }
    if (result === "active") {
      sendJson(response, 409, { error: "token_active" });
      return;
    }
    if (result === "protected") {
      sendJson(response, 403, { error: ADMIN_TOKEN_REFUSAL_REASON });
      return;
    }
    sendJson(response, 200, { deleted: true });
    return;
  }
  const tokenRevokeId = parseTokenRevokeId(path);
  if (request.method === "POST" && tokenRevokeId !== null) {
    const result = await deps.db.withTransaction(async (client) => {
      const rows = await client.query<{ id: string; scopes: unknown; revoked_at: Date | string | null }>(
        "SELECT id, scopes, revoked_at FROM api_tokens WHERE id = $1 FOR UPDATE",
        [tokenRevokeId],
      );
      const token = rows[0];
      if (token === undefined || token.revoked_at !== null) {
        return "not_found" as const;
      }
      if (!isAdmin(user) && isAdminToken(token.scopes)) {
        await appendWithClient(client, actor, "dashboard.token_revocation_refused", null, {
          id: token.id,
          reason: ADMIN_TOKEN_REFUSAL_REASON,
        });
        return "protected" as const;
      }
      await client.query("UPDATE api_tokens SET revoked_at = now() WHERE id = $1", [tokenRevokeId]);
      return "revoked" as const;
    });
    if (result === "protected") {
      sendJson(response, 403, { error: ADMIN_TOKEN_REFUSAL_REASON });
      return;
    }
    const revoked = result === "revoked";
    await append(deps.db, actor, DASHBOARD_TOKEN_REVOKED_ACTION, null, { id: tokenRevokeId, revoked });
    sendJson(response, revoked ? 200 : 404, revoked ? { revoked: true } : { error: "token_not_found" });
    return;
  }
  if (request.method === "GET" && path === "/api/audit") {
    let limit: number | null;
    try {
      limit = parseAuditLimit(request);
    } catch {
      sendJson(response, 400, { error: "invalid_audit_limit" });
      return;
    }
    const verification = await verifyChainInDb(deps.db);
    const chain = await fetchChain(deps.db);
    const entries = limit === null ? chain : chain.slice(-limit).reverse();
    await append(deps.db, actor, "dashboard.audit_read", null, { entries: verification.entries, valid: verification.valid });
    sendJson(response, 200, {
      verification,
      entries: entries.map((entry) => ({
        id: entry.id,
        actor: entry.actor,
        action: entry.action,
        toolId: entry.tool_id,
        payload: entry.payload,
        ts: serializeDate(entry.ts),
        prevHash: serializeHash(entry.prev_hash),
        hash: entry.hash.toString("hex"),
      })),
    });
    return;
  }
  if (request.method === "POST" && path === "/api/connectors/discover") {
    if (!isAdmin(user)) {
      await append(deps.db, actor, "connector.discovery_refused", null, { reason: "requires_admin" });
      sendJson(response, 403, { error: "forbidden" });
      return;
    }
    let body: unknown;
    try {
      body = await readJson(request, MAX_DOCUMENT_BYTES);
    } catch (error) {
      const reason = error instanceof Error && error.message === "body_too_large" ? "body_too_large" : "invalid_json";
      sendJson(response, reason === "body_too_large" ? 413 : 400, { error: reason });
      return;
    }
    try {
      const result = await discover(deps.proxy, actor, body);
      await append(deps.db, actor, "connector.discovered", null, { count: result.operations.length });
      sendJson(response, 200, result);
    } catch (error) {
      const status = error instanceof DiscoveryError ? error.status : 500;
      const reason = error instanceof DiscoveryError ? error.message : "discovery_failed";
      await append(deps.db, actor, "connector.discovery_refused", null, { reason });
      sendJson(response, status, { error: reason });
    }
    return;
  }
  if (request.method === "GET" && path === "/api/config") {
    if (deps.dynamicConfig === undefined) {
      sendJson(response, 503, { error: "config_unavailable" });
      return;
    }
    const config = await deps.dynamicConfig.getPublic();
    await append(deps.db, actor, "config.read", null, {});
    sendJson(response, 200, { config });
    return;
  }
  if (request.method === "PUT" && path === "/api/config") {
    if (deps.dynamicConfig === undefined) {
      sendJson(response, 503, { error: "config_unavailable" });
      return;
    }
    let body: unknown;
    try {
      body = await readJson(request, 2 * 1024 * 1024);
    } catch (error) {
      if (!(error instanceof Error && (error.message === "invalid_json" || error.message === "body_too_large"))) {
        throw error;
      }
      sendJson(response, 400, { error: error.message });
      return;
    }
    try {
      const result = await deps.dynamicConfig.update(body, actor);
      sendJson(response, 200, {
        config: result.config,
        audit: { action: CONFIG_UPDATE_ACTION, changedKeys: result.changedKeys },
      });
    } catch {
      sendJson(response, 400, { error: "invalid_config" });
    }
    return;
  }
  if (request.method === "GET" && path === "/api/config/proxy") {
    const { allowlist } = deps.proxy;
    await append(deps.db, actor, "dashboard.proxy_config_read", null, {});
    sendJson(response, 200, {
      proxy: {
        scheme: allowlist.scheme,
        host: allowlist.host,
        port: allowlist.port,
        paths: allowlist.pathPatterns.map((pattern) => pattern.source),
      },
    });
    return;
  }
  if (request.method === "POST" && path === "/api/bootstrap/secret-gitea") {
    if (!isAdmin(user)) {
      await append(deps.db, actor, "dashboard.gitea_bootstrap_refused", null, { reason: "requires_admin" });
      sendJson(response, 403, { error: "forbidden" });
      return;
    }
    let body: unknown;
    try {
      body = await readJson(request);
    } catch (error) {
      if (!(error instanceof Error && error.message === "invalid_json")) {
        throw error;
      }
      await append(deps.db, actor, "dashboard.gitea_bootstrap_refused", null, { reason: "invalid_json" });
      sendJson(response, 400, { error: "invalid_json" });
      return;
    }
    if (!isRecord(body) || typeof body.token !== "string" || body.token.length === 0 || body.token.length > 4096) {
      await append(deps.db, actor, "dashboard.gitea_bootstrap_refused", null, { reason: "invalid_request" });
      sendJson(response, 400, { error: "invalid_bootstrap_request" });
      return;
    }
    const alreadyConfigured = deps.dynamicConfig === undefined
      ? await isLegacyGiteaSecretConfigured(deps.db)
      : (await deps.dynamicConfig.getPublic()).giteaToken !== null;
    if (alreadyConfigured) {
      await append(deps.db, actor, "dashboard.gitea_bootstrap_refused", null, { reason: "already_initialized" });
      sendJson(response, 409, { error: "gitea_secret_already_initialized" });
      return;
    }
    if (deps.dynamicConfig !== undefined) {
      await deps.dynamicConfig.update({ giteaToken: body.token }, actor);
    } else {
      const encrypted = encryptSecret(body.token, deps.proxy.masterKey, GITEA_SECRET_CONTEXT);
      const rows = await deps.db.query<{ key: string }>(
        "INSERT INTO config (key, value) VALUES ($1, $2::jsonb) ON CONFLICT (key) DO NOTHING RETURNING key",
        ["gitea_token", JSON.stringify({ encrypted })],
      );
      if (rows.length === 0) {
        await append(deps.db, actor, "dashboard.gitea_bootstrap_refused", null, { reason: "already_initialized" });
        sendJson(response, 409, { error: "gitea_secret_already_initialized" });
        return;
      }
    }
    await append(deps.db, actor, DASHBOARD_GITEA_BOOTSTRAPPED_ACTION, null, {});
    sendJson(response, 201, { initialized: true });
    return;
  }
  sendJson(response, 404, { error: "not_found" });
}
