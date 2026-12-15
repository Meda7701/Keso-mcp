import { createServer, type Server } from "node:http";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { generateKeyPairSync, randomBytes, sign } from "node:crypto";
import { afterEach, describe, expect, it } from "vitest";
import type { Db, DbClient } from "../../src/db/client.js";
import { loadDashboardAuth } from "../../src/dashboard/auth/index.js";
import { CloudflareAccessAuthenticator } from "../../src/dashboard/auth/cloudflare-access.js";
import { CONFIG_WRITE_SCOPE, DynamicConfigCache, MASKED_SECRET } from "../../src/dashboard/config.js";
import { scopeForToolId } from "../../src/mcp/registry.js";
import { loadProxyAllowlist } from "../../src/proxy/allowlist.js";
import type { ProxyContext } from "../../src/proxy/client.js";
import { connectorSecretContext, decryptSecret, encryptSecret, GITEA_SECRET_CONTEXT } from "../../src/security/crypto.js";
import { hasScope, validateToken } from "../../src/security/tokens.js";
import { createKesoServer } from "../../src/server/http.js";

interface AuditRow {
  id: string;
  prev_hash: Buffer | null;
  hash: Buffer;
  actor: string;
  action: string;
  tool_id: string | null;
  payload: unknown;
  ts: Date;
}

interface TokenRow {
  id: string;
  name: string;
  hash_sha256: Buffer;
  scopes: string[];
  created_at: Date;
  revoked_at: Date | null;
}

function createDashboardDb(): { db: Db; audit: AuditRow[]; tokens: TokenRow[]; config: Map<string, unknown> } {
  const audit: AuditRow[] = [];
  const tokens: TokenRow[] = [];
  const config = new Map<string, unknown>();
  let nextAuditId = 1;
  let nextTokenId = 1;
  const client: DbClient = {
    query: <Row>(text: string, params?: unknown[]): Promise<Row[]> => {
      if (text.includes("pg_advisory_xact_lock")) {
        return Promise.resolve([]);
      }
      if (text.startsWith("SELECT hash FROM audit_log")) {
        const last = audit.at(-1);
        return Promise.resolve((last === undefined ? [] : [{ hash: last.hash }]) as unknown as Row[]);
      }
      if (text.startsWith("SELECT now()")) {
        return Promise.resolve([{ ts: new Date() }] as unknown as Row[]);
      }
      if (text.startsWith("INSERT INTO audit_log")) {
        const [prevHash, hash, actor, action, toolId, payloadJson, ts] = params as [Buffer | null, Buffer, string, string, string | null, string, string];
        audit.push({ id: String(nextAuditId++), prev_hash: prevHash, hash, actor, action, tool_id: toolId, payload: JSON.parse(payloadJson) as unknown, ts: new Date(ts) });
        return Promise.resolve([]);
      }
      if (text.includes("FROM audit_log ORDER BY id ASC")) {
        return Promise.resolve(audit as unknown as Row[]);
      }
      if (text.startsWith("INSERT INTO api_tokens")) {
        const [name, hash, scopesJson] = params as [string, Buffer, string];
        const row: TokenRow = { id: String(nextTokenId++), name, hash_sha256: hash, scopes: JSON.parse(scopesJson) as string[], created_at: new Date(), revoked_at: null };
        tokens.push(row);
        return Promise.resolve([{ id: row.id, name: row.name, scopes: row.scopes }] as unknown as Row[]);
      }
      if (text.startsWith("SELECT id, name, scopes, created_at, revoked_at FROM api_tokens")) {
        return Promise.resolve(tokens as unknown as Row[]);
      }
      if (text.startsWith("SELECT id, name, scopes, revoked_at FROM api_tokens") && text.includes("hash_sha256")) {
        const [hash] = params as [Buffer];
        const row = tokens.find((candidate) => candidate.hash_sha256.equals(hash));
        return Promise.resolve((row === undefined ? [] : [row]) as unknown as Row[]);
      }
      if (text.startsWith("SELECT id, name, scopes, revoked_at FROM api_tokens")) {
        const [id] = params as [string];
        const row = tokens.find((candidate) => candidate.id === id);
        return Promise.resolve((row === undefined ? [] : [row]) as unknown as Row[]);
      }
      if (text.startsWith("SELECT id, scopes, revoked_at FROM api_tokens")) {
        const [id] = params as [string];
        const row = tokens.find((candidate) => candidate.id === id);
        return Promise.resolve((row === undefined ? [] : [row]) as unknown as Row[]);
      }
      if (text.startsWith("SELECT id, name, revoked_at FROM api_tokens")) {
        const [id] = params as [string];
        const row = tokens.find((candidate) => candidate.id === id);
        return Promise.resolve((row === undefined ? [] : [row]) as unknown as Row[]);
      }
      if (text.startsWith("UPDATE api_tokens SET revoked_at")) {
        const [id] = params as [string];
        const row = tokens.find((candidate) => candidate.id === id && candidate.revoked_at === null);
        if (row === undefined) {
          return Promise.resolve([]);
        }
        row.revoked_at = new Date();
        return Promise.resolve([{ id: row.id }] as unknown as Row[]);
      }
      if (text.startsWith("UPDATE api_tokens SET scopes")) {
        const [id, scopesJson] = params as [string, string];
        const row = tokens.find((candidate) => candidate.id === id);
        if (row !== undefined) row.scopes = JSON.parse(scopesJson) as string[];
        return Promise.resolve([]);
      }
      if (text.startsWith("DELETE FROM api_tokens")) {
        const [id] = params as [string];
        const index = tokens.findIndex((candidate) => candidate.id === id);
        if (index !== -1) tokens.splice(index, 1);
        return Promise.resolve([]);
      }
      if (text.startsWith("SELECT key FROM config")) {
        const [key] = params as [string];
        return Promise.resolve(config.has(key) ? [{ key }] as unknown as Row[] : []);
      }
      if (text.startsWith("SELECT key, value FROM config")) {
        const [keys] = params as [string[]];
        return Promise.resolve([...config.entries()]
          .filter(([key]) => keys.includes(key))
          .map(([key, value]) => ({ key, value })) as unknown as Row[]);
      }
      if (text.startsWith("INSERT INTO config")) {
        const [key, valueJson] = params as [string, string];
        if (text.includes("DO UPDATE")) {
          config.set(key, JSON.parse(valueJson) as unknown);
          return Promise.resolve([]);
        }
        if (config.has(key)) {
          return Promise.resolve([]);
        }
        config.set(key, JSON.parse(valueJson) as unknown);
        return Promise.resolve([{ key }] as unknown as Row[]);
      }
      return Promise.reject(new Error(`unexpected query: ${text}`));
    },
  };
  return {
    db: { query: <Row>(text: string, params?: unknown[]) => client.query<Row>(text, params), withTransaction: async <T>(fn: (tx: DbClient) => Promise<T>) => fn(client) },
    audit,
    tokens,
    config,
  };
}

function makeJwt(privateKey: ReturnType<typeof generateKeyPairSync>["privateKey"], kid: string, issuer: string, audience: string, email = "admin@example.test", expiresAt = Math.floor(Date.now() / 1000) + 60, notBefore = Math.floor(Date.now() / 1000) - 60): string {
  const header = Buffer.from(JSON.stringify({ alg: "RS256", kid })).toString("base64url");
  const payload = Buffer.from(JSON.stringify({ iss: issuer, aud: audience, email, exp: expiresAt, nbf: notBefore })).toString("base64url");
  const signature = sign("RSA-SHA256", Buffer.from(`${header}.${payload}`, "ascii"), privateKey).toString("base64url");
  return `${header}.${payload}.${signature}`;
}

const servers: Server[] = [];
afterEach(async () => {
  while (servers.length > 0) {
    const server = servers.pop();
    if (server !== undefined) {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  }
});

async function createFixture(): Promise<{ baseUrl: string; db: Db; audit: AuditRow[]; tokens: TokenRow[]; config: Map<string, unknown>; masterKey: Buffer; headers: Record<string, string>; userHeaders: Record<string, string>; dynamicConfig: DynamicConfigCache }> {
  const { privateKey, publicKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const kid = "test-key";
  const issuer = "https://team.cloudflareaccess.com";
  const audience = "dashboard-audience";
  const authenticator = new CloudflareAccessAuthenticator(
    { issuer, audience, jwksUrl: "https://jwks.invalid/certs", allowedEmails: new Set(["admin@example.test", "user@example.test"]), adminEmails: new Set(["admin@example.test"]) },
    () => Promise.resolve({ ok: true, json: () => Promise.resolve({ keys: [{ ...publicKey.export({ format: "jwk" }), kid, alg: "RS256" }] }) }),
  );
  const { db, audit, tokens, config } = createDashboardDb();
  const masterKey = randomBytes(32);
  const env = {
    KESO_DASHBOARD_AUTH: "cloudflare-access",
    KESO_CF_ACCESS_TEAM_DOMAIN: "team",
    KESO_CF_ACCESS_AUD: audience,
    KESO_CF_ALLOWED_EMAILS: "admin@example.test,user@example.test",
    KESO_DASHBOARD_ADMIN_EMAILS: "admin@example.test",
    KESO_PROXY_SHARED_SECRET: "dashboard-proxy-secret-at-least-32-characters",
    KESO_GITEA_HOST: "gitea.example.test",
    KESO_GITEA_PORT: "3000",
    KESO_PROXY_PATH_ALLOWLIST: "/api/v1/,/healthz",
  };
  const allowlist = loadProxyAllowlist(env);
  const proxy: ProxyContext = { db, masterKey, allowlist };
  const dynamicConfig = new DynamicConfigCache({
    db,
    masterKey,
    env,
    initialProxyAllowlist: allowlist,
    initialDashboardAuth: authenticator,
  });
  const server = createKesoServer({ db, proxy, dashboardAuth: authenticator, dynamicConfig });
  servers.push(server);
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  if (address === null || typeof address === "string") {
    throw new Error("server has no TCP address");
  }
  return {
    baseUrl: `http://127.0.0.1:${address.port}`,
    db,
    audit,
    tokens,
    config,
    masterKey,
    dynamicConfig,
    headers: {
      "cf-access-authenticated-user-email": "admin@example.test",
      "cf-access-jwt-assertion": makeJwt(privateKey, kid, issuer, audience, "admin@example.test"),
    },
    userHeaders: {
      "cf-access-authenticated-user-email": "user@example.test",
      "cf-access-jwt-assertion": makeJwt(privateKey, kid, issuer, audience, "user@example.test"),
    },
  };
}

describe("dashboard API protégée par le provider configuré", () => {
  it("laisse /healthz public mais protège / et /api/*", async () => {
    const { baseUrl, headers } = await createFixture();
    const health = await fetch(`${baseUrl}/healthz`);
    expect(health.status).toBe(200);
    const dashboardWithoutAuth = await fetch(`${baseUrl}/`);
    expect(dashboardWithoutAuth.status).toBe(401);
    const dashboard = await fetch(`${baseUrl}/`, { headers });
    expect(dashboard.status).toBe(200);
    const apiWithoutAuth = await fetch(`${baseUrl}/api/tools`);
    expect(apiWithoutAuth.status).toBe(401);
    expect((await fetch(`${baseUrl}/config`)).status).toBe(401);
    expect((await fetch(`${baseUrl}/config.js`)).status).toBe(401);
    expect((await fetch(`${baseUrl}/dashboard.css`)).status).toBe(401);
    expect((await fetch(`${baseUrl}/api/audit?limit=20`)).status).toBe(401);
    expect((await fetch(`${baseUrl}/dashboard.js`)).status).toBe(401);
    expect((await fetch(`${baseUrl}/api/me`)).status).toBe(401);
  });

  it("sert la même coquille à sections sur / et /config", async () => {
    const { baseUrl, headers } = await createFixture();
    const home = await (await fetch(`${baseUrl}/`, { headers })).text();
    const config = await (await fetch(`${baseUrl}/config`, { headers })).text();
    expect(config).toBe(home);
    for (const section of ["vue-ensemble", "securite", "identite", "connecteurs", "jetons", "audit", "configuration"]) {
      expect(home).toContain(`href="#/${section}" data-nav="${section}"`);
      expect(home).toContain(`data-section="${section}"`);
    }
    expect(home).toContain('<script src="/dashboard.js"></script><script src="/config.js"></script>');
  });

  it("sert la police et l'icône aux sessions authentifiées, hors journal d'audit", async () => {
    const { baseUrl, headers, audit } = await createFixture();
    for (const [path, contentType] of [["/assets/archivo.woff2", "font/woff2"], ["/assets/keso.svg", "image/svg+xml"]] as const) {
      expect((await fetch(`${baseUrl}${path}`)).status).toBe(401);
      const asset = await fetch(`${baseUrl}${path}`, { headers });
      expect(asset.status).toBe(200);
      expect(asset.headers.get("content-type")).toBe(contentType);
      expect(asset.headers.get("cache-control")).toContain("private");
      expect((await asset.arrayBuffer()).byteLength).toBeGreaterThan(0);
    }
    expect(audit).toHaveLength(0);
    for (const path of ["/assets/", "/assets/archivo-OFL.txt", "/assets/..%2fpackage.json", "/assets/toString"]) {
      expect((await fetch(`${baseUrl}${path}`, { headers })).status).toBe(404);
    }
  });

  it("expose l'identité de la session courante sur /api/me", async () => {
    const { baseUrl, headers, audit } = await createFixture();
    const response = await fetch(`${baseUrl}/api/me`, { headers });
    expect(response.status).toBe(200);
    expect(response.headers.get("cache-control")).toBe("no-store");
    expect(await response.json()).toEqual({
      identity: {
        name: "admin@example.test",
        email: "admin@example.test",
        provider: "cloudflare-access",
        actor: "admin@example.test",
        roles: ["admin"],
        scopes: [],
        permissions: ["dashboard:read", "tokens:manage", "audit:read", CONFIG_WRITE_SCOPE],
      },
    });
    expect(audit.some((entry) => entry.action === "dashboard.identity_read" && entry.actor === "admin@example.test")).toBe(true);
  });

  it("sert les deux pages et leurs ressources externes avec une CSP restrictive", async () => {
    const { baseUrl, headers } = await createFixture();
    const dashboard = await fetch(`${baseUrl}/`, { headers });
    expect(dashboard.status).toBe(200);
    expect(dashboard.headers.get("content-type")).toContain("text/html");
    const dashboardCsp = dashboard.headers.get("content-security-policy");
    expect(dashboardCsp).toContain("default-src 'self'");
    expect(dashboardCsp).not.toContain("'unsafe-inline'");
    const dashboardBody = await dashboard.text();
    expect(dashboardBody).toContain('<link rel="stylesheet" href="/dashboard.css">');
    expect(dashboardBody).toContain('<script src="/dashboard.js"></script>');

    const page = await fetch(`${baseUrl}/config`, { headers });
    expect(page.status).toBe(200);
    expect(page.headers.get("content-type")).toContain("text/html");
    expect(page.headers.get("content-security-policy")).toContain("default-src 'self'");
    expect(page.headers.get("content-security-policy")).not.toContain("'unsafe-inline'");
    const html = await page.text();
    expect(html).toContain('<form id="config-form"');
    expect(html).toContain('<link rel="stylesheet" href="/dashboard.css">');
    expect(html).toContain('<script src="/config.js"></script>');
    expect(html).toContain('id="connectors"');
    expect(html).toContain('id="add-connector"');
    expect(html).toContain('id="connector-template"');
    expect(html).toContain('data-field="authType"');
    expect(html).toContain('Bearer token');
    expect(html).toContain('Login + mot de passe');
    expect(html).toContain('data-field="username"');
    expect(html).toContain('data-field="secret" type="password"');
    expect(html).not.toMatch(/data-field="secret"[^>]*\svalue=/);
    expect(html).not.toContain('id="giteaToken"');
    expect(html).toContain('type="password"');

    for (const document of [dashboardBody, html]) {
      expect(document).not.toMatch(/<style(?:\s|>)/i);
      expect(document).not.toMatch(/\sstyle\s*=/i);
      const scriptTags = document.match(/<script\b[^>]*>/gi) ?? [];
      expect(scriptTags.length).toBeGreaterThan(0);
      expect(scriptTags.every((tag) => /\ssrc="[^"]+"/i.test(tag))).toBe(true);
    }

    const style = await fetch(`${baseUrl}/dashboard.css`, { headers });
    expect(style.status).toBe(200);
    expect(style.headers.get("content-type")).toContain("text/css");
    expect(await style.text()).toContain("prefers-color-scheme:dark");

    const dashboardScript = await fetch(`${baseUrl}/dashboard.js`, { headers });
    expect(dashboardScript.status).toBe(200);
    expect(dashboardScript.headers.get("content-type")).toContain("application/javascript");
    const dashboardJavascript = await dashboardScript.text();
    expect(dashboardJavascript).toContain("/api/tokens");
    expect(dashboardJavascript).toContain("/api/audit?limit=100");
    expect(dashboardJavascript).toContain("addEventListener('hashchange'");

    const script = await fetch(`${baseUrl}/config.js`, { headers });
    expect(script.status).toBe(200);
    expect(script.headers.get("content-type")).toContain("application/javascript");
    const configJavascript = await script.text();
    expect(configJavascript).toContain("connectors:readConnectors()");
    expect(configJavascript).toContain("authType==='basic'");
    expect(configJavascript).not.toContain(".value=MASKED_SECRET");
  });

  it("refuse toute API sans en-têtes Cloudflare Access", async () => {
    const { baseUrl } = await createFixture();
    const response = await fetch(`${baseUrl}/api/tools`);
    expect(response.status).toBe(401);
    expect(await response.json()).toEqual({ error: "unauthorized" });
  });

  it("refuse un JWT Cloudflare Access expiré", async () => {
    const { baseUrl, headers } = await createFixture();
    const [encodedHeader, encodedPayload] = (headers["cf-access-jwt-assertion"] as string).split(".");
    expect(encodedHeader).toBeDefined();
    expect(encodedPayload).toBeDefined();
    const expiredPayload = Buffer.from(JSON.stringify({ iss: "https://team.cloudflareaccess.com", aud: "dashboard-audience", email: "admin@example.test", exp: 1, nbf: 1 })).toString("base64url");
    const response = await fetch(`${baseUrl}/api/tools`, { headers: { ...headers, "cf-access-jwt-assertion": `${encodedHeader}.${expiredPayload}.invalid` } });
    expect(response.status).toBe(401);
  });

  it("refuse un JWT Cloudflare Access dont le claim nbf est dans le futur", async () => {
    const { baseUrl, headers } = await createFixture();
    const [encodedHeader] = (headers["cf-access-jwt-assertion"] as string).split(".");
    expect(encodedHeader).toBeDefined();
    const notYetValidPayload = Buffer.from(JSON.stringify({
      iss: "https://team.cloudflareaccess.com",
      aud: "dashboard-audience",
      email: "admin@example.test",
      exp: Math.floor(Date.now() / 1000) + 3600,
      nbf: Math.floor(Date.now() / 1000) + 3600,
    })).toString("base64url");
    const response = await fetch(`${baseUrl}/api/tools`, { headers: { ...headers, "cf-access-jwt-assertion": `${encodedHeader}.${notYetValidPayload}.invalid` } });
    expect(response.status).toBe(401);
    expect(await response.json()).toEqual({ error: "unauthorized" });
  });

  it("crée, liste et révoque un jeton sans jamais relire son secret", async () => {
    const { baseUrl, headers, tokens, audit } = await createFixture();
    const create = await fetch(`${baseUrl}/api/tokens`, {
      method: "POST",
      headers: { ...headers, "content-type": "application/json" },
      body: JSON.stringify({ name: "CI", scopes: [scopeForToolId("gitea.user.get")] }),
    });
    expect(create.status).toBe(201);
    const created = await create.json() as { token: { id: string; token: string; scopes: string[] } };
    expect(created.token.token).toMatch(/^kes_/);
    expect(tokens[0]?.hash_sha256.toString("utf8")).not.toContain(created.token.token);

    const list = await fetch(`${baseUrl}/api/tokens`, { headers });
    expect(list.status).toBe(200);
    expect(JSON.stringify(await list.json())).not.toContain(created.token.token);

    const revoke = await fetch(`${baseUrl}/api/tokens/${created.token.id}/revoke`, { method: "POST", headers });
    expect(revoke.status).toBe(200);
    expect(tokens[0]?.revoked_at).not.toBeNull();
    expect(audit.some((entry) => entry.action === "dashboard.token_created")).toBe(true);
    expect(audit.some((entry) => entry.action === "dashboard.token_revoked")).toBe(true);
    expect(audit.every((entry) => !JSON.stringify(entry).includes(created.token.token))).toBe(true);
  });

  it("modifie les scopes des jetons actifs et ne supprime que les jetons révoqués", async () => {
    const { baseUrl, db, headers, tokens, audit } = await createFixture();
    const oldScope = scopeForToolId("gitea.user.get");
    const newScope = scopeForToolId("gitea.repos.list");
    const createToken = async (name: string): Promise<{ id: string; token: string }> => {
      const response = await fetch(`${baseUrl}/api/tokens`, {
        method: "POST",
        headers: { ...headers, "content-type": "application/json" },
        body: JSON.stringify({ name, scopes: [oldScope] }),
      });
      expect(response.status).toBe(201);
      return ((await response.json()) as { token: { id: string; token: string } }).token;
    };

    const active = await createToken("Active");
    const activeRow = tokens.find((token) => token.id === active.id);
    const originalHash = Buffer.from(activeRow?.hash_sha256 ?? []);
    const deleteActive = await fetch(`${baseUrl}/api/tokens/${active.id}`, { method: "DELETE", headers });
    expect(deleteActive.status).toBe(409);

    const invalidPatch = await fetch(`${baseUrl}/api/tokens/${active.id}`, {
      method: "PATCH",
      headers: { ...headers, "content-type": "application/json" },
      body: JSON.stringify({ scopes: ["tool:unknown"] }),
    });
    expect(invalidPatch.status).toBe(400);

    const patch = await fetch(`${baseUrl}/api/tokens/${active.id}`, {
      method: "PATCH",
      headers: { ...headers, "content-type": "application/json" },
      body: JSON.stringify({ scopes: [newScope] }),
    });
    expect(patch.status).toBe(200);
    expect(await patch.json()).toEqual({ token: { id: active.id, name: "Active", scopes: [newScope] } });
    expect(activeRow?.hash_sha256.equals(originalHash)).toBe(true);
    const effective = await validateToken(db, active.token);
    expect(effective?.scopes).toEqual([newScope]);
    expect(hasScope(effective?.scopes, oldScope)).toBe(false);
    expect(hasScope(effective?.scopes, newScope)).toBe(true);

    const revoked = await createToken("Revoked");
    expect((await fetch(`${baseUrl}/api/tokens/${revoked.id}/revoke`, { method: "POST", headers })).status).toBe(200);
    const patchRevoked = await fetch(`${baseUrl}/api/tokens/${revoked.id}`, {
      method: "PATCH",
      headers: { ...headers, "content-type": "application/json" },
      body: JSON.stringify({ scopes: [newScope] }),
    });
    expect(patchRevoked.status).toBe(409);
    const deleteRevoked = await fetch(`${baseUrl}/api/tokens/${revoked.id}`, { method: "DELETE", headers });
    expect(deleteRevoked.status).toBe(200);
    expect(tokens.some((token) => token.id === revoked.id)).toBe(false);

    const updatedAudit = audit.find((entry) => entry.action === "dashboard.token_updated");
    expect(updatedAudit?.payload).toEqual({ id: active.id, name: "Active", changedKeys: ["scopes"] });
    const deletedAudit = audit.find((entry) => entry.action === "dashboard.token_deleted");
    expect(deletedAudit?.payload).toEqual({ id: revoked.id, name: "Revoked" });
    expect(audit.every((entry) => !JSON.stringify(entry).includes(active.token))).toBe(true);
  });

  it("renvoie et vérifie la chaîne d'audit, ainsi que la configuration proxy sans secret", async () => {
    const { baseUrl, headers } = await createFixture();
    const tools = await fetch(`${baseUrl}/api/tools`, { headers });
    expect(tools.status).toBe(200);
    const audit = await fetch(`${baseUrl}/api/audit`, { headers });
    const auditBody = await audit.json() as { verification: { valid: boolean }; entries: unknown[] };
    expect(auditBody.verification.valid).toBe(true);
    expect(auditBody.entries.length).toBeGreaterThan(0);
    const proxy = await fetch(`${baseUrl}/api/config/proxy`, { headers });
    expect(await proxy.json()).toMatchObject({ proxy: { host: "gitea.example.test", port: 3000 } });
  });

  it("borne l'audit récent et renvoie les entrées les plus récentes d'abord", async () => {
    const { baseUrl, headers } = await createFixture();
    await fetch(`${baseUrl}/api/tools`, { headers });
    await fetch(`${baseUrl}/api/tools`, { headers });
    const response = await fetch(`${baseUrl}/api/audit?limit=2`, { headers });
    expect(response.status).toBe(200);
    const body = await response.json() as { entries: Array<{ id: string }> };
    expect(body.entries).toHaveLength(2);
    expect(Number(body.entries[0]?.id)).toBeGreaterThan(Number(body.entries[1]?.id));

    const invalid = await fetch(`${baseUrl}/api/audit?limit=101`, { headers });
    expect(invalid.status).toBe(400);
    expect(await invalid.json()).toEqual({ error: "invalid_audit_limit" });
  });

  it("chiffre le bootstrap Gitea et refuse toute seconde initialisation", async () => {
    const { baseUrl, headers, config, masterKey, audit } = await createFixture();
    const secret = "gitea-admin-secret";
    const first = await fetch(`${baseUrl}/api/bootstrap/secret-gitea`, { method: "POST", headers: { ...headers, "content-type": "application/json" }, body: JSON.stringify({ token: secret }) });
    expect(first.status).toBe(201);
    const stored = config.get("gitea_token") as { encrypted?: string } | undefined;
    expect(stored?.encrypted).toBeDefined();
    expect(JSON.stringify(stored)).not.toContain(secret);
    expect(decryptSecret(stored?.encrypted ?? "", masterKey, GITEA_SECRET_CONTEXT)).toBe(secret);
    const second = await fetch(`${baseUrl}/api/bootstrap/secret-gitea`, { method: "POST", headers: { ...headers, "content-type": "application/json" }, body: JSON.stringify({ token: "other" }) });
    expect(second.status).toBe(409);
    expect(audit.some((entry) => entry.action === "dashboard.gitea_bootstrapped")).toBe(true);
  });

  it("réserve le bootstrap du secret Gitea au rôle admin, sur les deux chemins d'écriture", async () => {
    const post = (baseUrl: string, hdrs: Record<string, string>, token: unknown) => fetch(`${baseUrl}/api/bootstrap/secret-gitea`, {
      method: "POST",
      headers: { ...hdrs, "content-type": "application/json" },
      body: JSON.stringify({ token }),
    });

    // Chemin dynamicConfig : non-admin → 403 + audit requires_admin, aucune écriture.
    const dyn = await createFixture();
    const dynRefused = await post(dyn.baseUrl, dyn.userHeaders, "user-supplied-secret");
    expect(dynRefused.status).toBe(403);
    expect(await dynRefused.json()).toEqual({ error: "forbidden" });
    expect(dyn.config.has("gitea_token")).toBe(false);
    expect((await dyn.dynamicConfig.getPublic()).giteaToken).toBeNull();
    const dynRefusal = dyn.audit.find((entry) => entry.action === "dashboard.gitea_bootstrap_refused" && (entry.payload as { reason?: string }).reason === "requires_admin");
    expect(dynRefusal).toBeDefined();
    expect(JSON.stringify(dynRefusal?.payload)).not.toContain("user-supplied-secret");
    expect(dyn.audit.some((entry) => entry.action === "dashboard.gitea_bootstrapped")).toBe(false);
    // Admin : 400 inchangé sur requête invalide, puis 201, puis 409.
    const dynInvalid = await post(dyn.baseUrl, dyn.headers, "");
    expect(dynInvalid.status).toBe(400);
    expect(await dynInvalid.json()).toEqual({ error: "invalid_bootstrap_request" });
    expect(dyn.config.has("gitea_token")).toBe(false);
    const dynFirst = await post(dyn.baseUrl, dyn.headers, "admin-secret");
    expect(dynFirst.status).toBe(201);
    expect((await dyn.dynamicConfig.getPublic()).giteaToken).toBe(MASKED_SECRET);
    const dynSecond = await post(dyn.baseUrl, dyn.headers, "other");
    expect(dynSecond.status).toBe(409);
    expect(await dynSecond.json()).toEqual({ error: "gitea_secret_already_initialized" });

    // Chemin legacy (sans dynamicConfig) : non-admin → 403 + audit, aucune écriture ;
    // admin → 201 avec secret chiffré en table config, puis 409.
    const { privateKey, publicKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
    const kid = "test-key";
    const issuer = "https://team.cloudflareaccess.com";
    const audience = "dashboard-audience";
    const authenticator = new CloudflareAccessAuthenticator(
      { issuer, audience, jwksUrl: "https://jwks.invalid/certs", allowedEmails: new Set(["admin@example.test", "user@example.test"]), adminEmails: new Set(["admin@example.test"]) },
      () => Promise.resolve({ ok: true, json: () => Promise.resolve({ keys: [{ ...publicKey.export({ format: "jwk" }), kid, alg: "RS256" }] }) }),
    );
    const { db, audit, config } = createDashboardDb();
    const masterKey = randomBytes(32);
    const env = {
      KESO_DASHBOARD_AUTH: "cloudflare-access",
      KESO_CF_ACCESS_TEAM_DOMAIN: "team",
      KESO_CF_ACCESS_AUD: audience,
      KESO_CF_ALLOWED_EMAILS: "admin@example.test,user@example.test",
      KESO_DASHBOARD_ADMIN_EMAILS: "admin@example.test",
      KESO_GITEA_HOST: "gitea.example.test",
      KESO_GITEA_PORT: "3000",
      KESO_PROXY_PATH_ALLOWLIST: "/api/v1/,/healthz",
    };
    const legacyProxy: ProxyContext = { db, masterKey, allowlist: loadProxyAllowlist(env) };
    const legacyServer = createKesoServer({ db, proxy: legacyProxy, dashboardAuth: authenticator });
    servers.push(legacyServer);
    await new Promise<void>((resolve) => legacyServer.listen(0, "127.0.0.1", resolve));
    const address = legacyServer.address();
    if (address === null || typeof address === "string") throw new Error("server has no TCP address");
    const legacyBase = `http://127.0.0.1:${address.port}`;
    const adminHeaders = {
      "cf-access-authenticated-user-email": "admin@example.test",
      "cf-access-jwt-assertion": makeJwt(privateKey, kid, issuer, audience, "admin@example.test"),
    };
    const userHeaders = {
      "cf-access-authenticated-user-email": "user@example.test",
      "cf-access-jwt-assertion": makeJwt(privateKey, kid, issuer, audience, "user@example.test"),
    };

    const legacyRefused = await post(legacyBase, userHeaders, "legacy-user-secret");
    expect(legacyRefused.status).toBe(403);
    expect(await legacyRefused.json()).toEqual({ error: "forbidden" });
    expect(config.has("gitea_token")).toBe(false);
    expect(audit.some((entry) => entry.action === "dashboard.gitea_bootstrap_refused" && (entry.payload as { reason?: string }).reason === "requires_admin")).toBe(true);
    expect(audit.some((entry) => entry.action === "dashboard.gitea_bootstrapped")).toBe(false);

    const legacyInvalid = await post(legacyBase, adminHeaders, "");
    expect(legacyInvalid.status).toBe(400);
    expect(await legacyInvalid.json()).toEqual({ error: "invalid_bootstrap_request" });
    expect(config.has("gitea_token")).toBe(false);
    const legacyFirst = await post(legacyBase, adminHeaders, "legacy-admin-secret");
    expect(legacyFirst.status).toBe(201);
    const stored = config.get("gitea_token") as { encrypted?: string } | undefined;
    expect(stored?.encrypted).toBeDefined();
    expect(JSON.stringify(stored)).not.toContain("legacy-admin-secret");
    expect(decryptSecret(stored?.encrypted ?? "", masterKey, GITEA_SECRET_CONTEXT)).toBe("legacy-admin-secret");
    const legacySecond = await post(legacyBase, adminHeaders, "other");
    expect(legacySecond.status).toBe(409);
    expect(await legacySecond.json()).toEqual({ error: "gitea_secret_already_initialized" });
    expect(audit.some((entry) => entry.action === "dashboard.gitea_bootstrapped")).toBe(true);
  });

  it("masque tous les secrets de la configuration effective", async () => {
    const { baseUrl, headers } = await createFixture();
    const secret = "a-new-proxy-shared-secret-with-32-characters";
    const giteaToken = "gitea-secret-never-returned";
    const update = await fetch(`${baseUrl}/api/config`, {
      method: "PUT",
      headers: { ...headers, "content-type": "application/json" },
      body: JSON.stringify({ proxySharedSecret: secret, giteaToken }),
    });
    expect(update.status).toBe(200);
    const updateText = await update.text();
    expect(updateText).not.toContain(secret);
    expect(updateText).not.toContain(giteaToken);
    expect(JSON.parse(updateText)).toMatchObject({
      config: { proxySharedSecret: MASKED_SECRET, giteaToken: MASKED_SECRET },
      audit: { action: "config.update", changedKeys: ["proxySharedSecret", "giteaToken"] },
    });
    const get = await fetch(`${baseUrl}/api/config`, { headers });
    expect(get.status).toBe(200);
    const text = await get.text();
    expect(text).not.toContain(secret);
    expect(text).not.toContain(giteaToken);
    expect(JSON.parse(text)).toMatchObject({
      config: { proxySharedSecret: MASKED_SECRET, giteaToken: MASKED_SECRET },
    });
  });

  it("migre les clés Gitea plates à la lecture puis persiste connectors au PUT suivant", async () => {
    const { baseUrl, headers, config, masterKey } = await createFixture();
    const legacySecret = "legacy-gitea-secret";
    config.set("gitea_host", "legacy-gitea.internal");
    config.set("gitea_port", 3443);
    config.set("gitea_scheme", "https");
    config.set("gitea_paths", ["/api/v1/"]);
    config.set("gitea_token", { encrypted: encryptSecret(legacySecret, masterKey, GITEA_SECRET_CONTEXT) });

    const migrated = await fetch(`${baseUrl}/api/config`, { headers });
    expect(migrated.status).toBe(200);
    expect(await migrated.json()).toMatchObject({
      config: {
        connectors: [{ id: "gitea", host: "legacy-gitea.internal", port: 3443, auth: { type: "bearer", secret: MASKED_SECRET } }],
      },
    });

    const persist = await fetch(`${baseUrl}/api/config`, {
      method: "PUT",
      headers: { ...headers, "content-type": "application/json" },
      body: JSON.stringify({ apiRateLimit: 121 }),
    });
    expect(persist.status).toBe(200);
    const stored = config.get("connectors") as Array<{ id: string; secret: { encrypted: string } }>;
    expect(stored[0]?.id).toBe("gitea");
    expect(decryptSecret(stored[0]?.secret.encrypted ?? "", masterKey, connectorSecretContext("gitea"))).toBe(legacySecret);
  });

  it("valide, chiffre et masque chaque secret de connecteur", async () => {
    const { baseUrl, headers, config, masterKey } = await createFixture();
    const connectors = [
      { id: "gitea", scheme: "http", host: "gitea.internal", port: 3000, pathPatterns: ["/api/v1/"], timeoutMs: 5000, maxBodyBytes: 4096, secret: "gitea-new-secret" },
      { id: "n8n", scheme: "https", host: "n8n.internal", port: 443, pathPatterns: ["/webhook/"], timeoutMs: 6000, maxBodyBytes: 8192, secret: "n8n-new-secret" },
    ];
    const update = await fetch(`${baseUrl}/api/config`, {
      method: "PUT",
      headers: { ...headers, "content-type": "application/json" },
      body: JSON.stringify({ connectors }),
    });
    expect(update.status).toBe(200);
    const text = await update.text();
    expect(text).not.toContain("gitea-new-secret");
    expect(text).not.toContain("n8n-new-secret");
    expect(JSON.parse(text)).toMatchObject({
      config: { connectors: [{ id: "gitea", auth: { type: "bearer", secret: MASKED_SECRET } }, { id: "n8n", auth: { type: "bearer", secret: MASKED_SECRET } }] },
      audit: { changedKeys: ["connectors"] },
    });
    const stored = config.get("connectors") as Array<{ id: string; secret: { encrypted: string } }>;
    for (const expected of connectors) {
      const row = stored.find((item) => item.id === expected.id);
      expect(row).toBeDefined();
      expect(decryptSecret(row?.secret.encrypted ?? "", masterKey, connectorSecretContext(expected.id))).toBe(expected.secret);
      expect(() => decryptSecret(row?.secret.encrypted ?? "", masterKey, connectorSecretContext(expected.id === "gitea" ? "n8n" : "gitea"))).toThrow(/decrypt_failed/);
    }
  });

  it("ajoute, modifie et supprime des connecteurs avec un audit sans secret", async () => {
    const { baseUrl, headers, audit } = await createFixture();
    const gitea = { id: "gitea", scheme: "http", host: "gitea.internal", port: 3000, pathPatterns: ["/api/v1/"], timeoutMs: 5000, maxBodyBytes: 4096, secret: null };
    const secret = "n8n-dashboard-secret";
    const create = await fetch(`${baseUrl}/api/config`, {
      method: "PUT",
      headers: { ...headers, "content-type": "application/json" },
      body: JSON.stringify({ connectors: [gitea, { ...gitea, id: "n8n", host: "n8n.internal", pathPatterns: ["/webhook/"], secret }] }),
    });
    expect(create.status).toBe(200);
    expect(await create.json()).toMatchObject({ audit: { changedKeys: ["connectors"] } });

    const edit = await fetch(`${baseUrl}/api/config`, {
      method: "PUT",
      headers: { ...headers, "content-type": "application/json" },
      body: JSON.stringify({ connectors: [gitea, { ...gitea, id: "n8n", host: "automation.internal", pathPatterns: ["/webhook/"], secret: MASKED_SECRET }] }),
    });
    expect(edit.status).toBe(200);
    expect(await edit.json()).toMatchObject({ config: { connectors: [{ id: "gitea" }, { id: "n8n", host: "automation.internal", auth: { type: "bearer", secret: MASKED_SECRET } }] } });

    const remove = await fetch(`${baseUrl}/api/config`, {
      method: "PUT",
      headers: { ...headers, "content-type": "application/json" },
      body: JSON.stringify({ connectors: [gitea] }),
    });
    expect(remove.status).toBe(200);
    expect(await remove.json()).toMatchObject({ config: { connectors: [{ id: "gitea" }] }, audit: { changedKeys: ["connectors"] } });
    const configAudits = audit.filter((entry) => entry.action === "config.update");
    expect(configAudits).toHaveLength(3);
    expect(JSON.stringify(configAudits)).not.toContain(secret);
  });

  it("accepte la forme auth bearer et basic, chiffre le seul secret et l'expurge de l'audit", async () => {
    const { baseUrl, headers, audit, config, masterKey } = await createFixture();
    const base = { scheme: "https", port: 443, timeoutMs: 5000, maxBodyBytes: 4096 };
    const bearerSecret = "gitea-bearer-secret";
    const basicSecret = "n8n-basic-password";
    const put = (connectors: unknown[]): Promise<Response> => fetch(`${baseUrl}/api/config`, {
      method: "PUT",
      headers: { ...headers, "content-type": "application/json" },
      body: JSON.stringify({ connectors }),
    });

    const create = await put([
      { ...base, id: "gitea", host: "gitea.internal", pathPatterns: ["/api/v1/"], auth: { type: "bearer", secret: bearerSecret } },
      { ...base, id: "n8n", host: "n8n.internal", pathPatterns: ["/webhook/"], auth: { type: "basic", username: "automation", secret: basicSecret } },
    ]);
    expect(create.status).toBe(200);
    const text = await create.text();
    expect(text).not.toContain(bearerSecret);
    expect(text).not.toContain(basicSecret);
    expect(JSON.parse(text)).toMatchObject({
      config: { connectors: [
        { id: "gitea", auth: { type: "bearer", secret: MASKED_SECRET } },
        { id: "n8n", auth: { type: "basic", username: "automation", secret: MASKED_SECRET } },
      ] },
      audit: { changedKeys: ["connectors"] },
    });

    const stored = config.get("connectors") as Array<{ id: string; authType: string; username: string | null; secret: { encrypted: string } }>;
    expect(JSON.stringify(stored)).not.toContain(basicSecret);
    const n8n = stored.find((item) => item.id === "n8n");
    expect(n8n).toMatchObject({ authType: "basic", username: "automation" });
    expect(decryptSecret(n8n?.secret.encrypted ?? "", masterKey, connectorSecretContext("n8n"))).toBe(basicSecret);
    expect(stored.find((item) => item.id === "gitea")).toMatchObject({ authType: "bearer", username: null });

    // Le masque conserve le mot de passe ; le login, lui, est modifiable en clair.
    const edit = await put([
      { ...base, id: "gitea", host: "gitea.internal", pathPatterns: ["/api/v1/"], auth: { type: "bearer", secret: MASKED_SECRET } },
      { ...base, id: "n8n", host: "n8n.internal", pathPatterns: ["/webhook/"], auth: { type: "basic", username: "robot", secret: MASKED_SECRET } },
    ]);
    expect(edit.status).toBe(200);
    expect(await edit.json()).toMatchObject({ config: { connectors: [{ id: "gitea" }, { id: "n8n", auth: { type: "basic", username: "robot", secret: MASKED_SECRET } }] } });
    const edited = (config.get("connectors") as Array<{ id: string; secret: { encrypted: string } }>).find((item) => item.id === "n8n");
    expect(decryptSecret(edited?.secret.encrypted ?? "", masterKey, connectorSecretContext("n8n"))).toBe(basicSecret);

    const current = await fetch(`${baseUrl}/api/config`, { headers });
    const currentText = await current.text();
    expect(currentText).not.toContain(bearerSecret);
    expect(currentText).not.toContain(basicSecret);

    const configAudits = audit.filter((entry) => entry.action === "config.update");
    expect(configAudits).toHaveLength(2);
    expect(JSON.stringify(configAudits)).not.toContain(bearerSecret);
    expect(JSON.stringify(configAudits)).not.toContain(basicSecret);
  });

  it("rejette une authentification de connecteur invalide ou un masque changeant de mode", async () => {
    const { baseUrl, headers } = await createFixture();
    const gitea = { id: "gitea", scheme: "http", host: "gitea.internal", port: 3000, pathPatterns: ["/api/v1/"], timeoutMs: 5000, maxBodyBytes: 4096 };
    const put = (connectors: unknown[]): Promise<Response> => fetch(`${baseUrl}/api/config`, {
      method: "PUT",
      headers: { ...headers, "content-type": "application/json" },
      body: JSON.stringify({ connectors }),
    });
    expect((await put([{ ...gitea, auth: { type: "bearer", secret: "initial-token" } }])).status).toBe(200);
    for (const auth of [
      { type: "basic", username: "robot", secret: MASKED_SECRET },
      { type: "basic", username: "", secret: "password" },
      { type: "basic", username: "ro:bot", secret: "password" },
      { type: "basic", username: "robot", secret: null },
      { type: "basic", secret: "password" },
      { type: "bearer", username: "robot", secret: "token" },
      { type: "digest", secret: "token" },
    ]) {
      const response = await put([{ ...gitea, auth }]);
      expect(response.status).toBe(400);
      expect(await response.json()).toEqual({ error: "invalid_config" });
    }
    const both = await put([{ ...gitea, secret: "token", auth: { type: "bearer", secret: "token" } }]);
    expect(both.status).toBe(400);
  });

  it("rejette tout ensemble de connecteurs ambigu ou invalide", async () => {
    const { baseUrl, headers } = await createFixture();
    const valid = { id: "gitea", scheme: "http", host: "gitea.internal", port: 3000, pathPatterns: ["/api/v1/"], timeoutMs: 5000, maxBodyBytes: 4096, secret: null };
    const invalidSets = [
      [{ ...valid, id: "Gitea" }],
      [valid, { ...valid }],
      [{ ...valid, host: "https://gitea.internal" }],
      [{ ...valid, port: 0 }],
      [{ ...valid, pathPatterns: ["api/v1/"] }],
      [{ ...valid, id: "n8n" }],
    ];
    for (const connectors of invalidSets) {
      const response = await fetch(`${baseUrl}/api/config`, {
        method: "PUT",
        headers: { ...headers, "content-type": "application/json" },
        body: JSON.stringify({ connectors }),
      });
      expect(response.status).toBe(400);
      expect(await response.json()).toEqual({ error: "invalid_config" });
    }
  });

  it("ignore au chargement un connecteur persisté invalide sans l'autoriser", async () => {
    const { baseUrl, headers, config } = await createFixture();
    config.set("connectors", [
      { id: "gitea", scheme: "http", host: "gitea.internal", port: 3000, pathPatterns: ["/api/v1/"], timeoutMs: 5000, maxBodyBytes: 4096, secret: null },
      { id: "invalid", scheme: "http", host: "http://metadata.internal", port: 80, pathPatterns: ["/"], timeoutMs: 5000, maxBodyBytes: 4096, secret: null },
    ]);
    const response = await fetch(`${baseUrl}/api/config`, { headers });
    expect(response.status).toBe(200);
    const body = await response.json() as { config: { connectors: Array<{ id: string }> } };
    expect(body.config.connectors.map((connector) => connector.id)).toEqual(["gitea"]);
  });

  it("recharge la liste des connecteurs sans redémarrage et conserve les secrets masqués", async () => {
    const { baseUrl, headers } = await createFixture();
    const first = await fetch(`${baseUrl}/api/config`, {
      method: "PUT",
      headers: { ...headers, "content-type": "application/json" },
      body: JSON.stringify({ connectors: [
        { id: "gitea", scheme: "http", host: "gitea-one.internal", port: 3000, pathPatterns: ["/api/v1/"], timeoutMs: 5000, maxBodyBytes: 4096, secret: "stable-secret" },
      ] }),
    });
    expect(first.status).toBe(200);
    const second = await fetch(`${baseUrl}/api/config`, {
      method: "PUT",
      headers: { ...headers, "content-type": "application/json" },
      body: JSON.stringify({ connectors: [
        { id: "gitea", scheme: "http", host: "gitea-two.internal", port: 3000, pathPatterns: ["/api/v1/"], timeoutMs: 5000, maxBodyBytes: 4096, secret: MASKED_SECRET },
      ] }),
    });
    expect(second.status).toBe(200);
    const proxy = await fetch(`${baseUrl}/api/config/proxy`, { headers });
    expect(await proxy.json()).toMatchObject({ proxy: { host: "gitea-two.internal" } });
    const current = await fetch(`${baseUrl}/api/config`, { headers });
    expect(await current.json()).toMatchObject({ config: { connectors: [{ host: "gitea-two.internal", auth: { type: "bearer", secret: MASKED_SECRET } }] } });
  });

  it("rejette strictement provider inconnu, wildcard CORS et IP invalide", async () => {
    const { baseUrl, headers } = await createFixture();
    for (const body of [
      { dashboardAuthProvider: "disabled" },
      { corsAllowedOrigin: "https://*.example.test" },
      { proxyTrustIps: ["not-an-ip"] },
    ]) {
      const response = await fetch(`${baseUrl}/api/config`, {
        method: "PUT",
        headers: { ...headers, "content-type": "application/json" },
        body: JSON.stringify(body),
      });
      expect(response.status).toBe(400);
      expect(await response.json()).toEqual({ error: "invalid_config" });
    }
  });

  it("persiste, rechiffre, audite sans secret et recharge proxy/CORS à chaud", async () => {
    const { baseUrl, headers, config, masterKey, audit } = await createFixture();
    const giteaToken = "rotated-gitea-secret";
    const body = {
      giteaToken,
      giteaHost: "gitea-new.example.test",
      corsAllowedOrigin: "https://dashboard.example.test",
    };
    const first = await fetch(`${baseUrl}/api/config`, {
      method: "PUT",
      headers: { ...headers, "content-type": "application/json" },
      body: JSON.stringify(body),
    });
    expect(first.status).toBe(200);
    expect(await first.json()).toMatchObject({
      audit: { action: "config.update", changedKeys: ["giteaToken", "giteaHost", "corsAllowedOrigin"] },
    });
    const firstStored = config.get("gitea_token") as { encrypted: string };
    expect(decryptSecret(firstStored.encrypted, masterKey, GITEA_SECRET_CONTEXT)).toBe(giteaToken);

    const second = await fetch(`${baseUrl}/api/config`, {
      method: "PUT",
      headers: { ...headers, "content-type": "application/json" },
      body: JSON.stringify({ giteaToken }),
    });
    expect(second.status).toBe(200);
    const secondStored = config.get("gitea_token") as { encrypted: string };
    expect(secondStored.encrypted).not.toBe(firstStored.encrypted);
    expect(decryptSecret(secondStored.encrypted, masterKey, GITEA_SECRET_CONTEXT)).toBe(giteaToken);

    const configAudits = audit.filter((entry) => entry.action === "config.update");
    expect(configAudits).toHaveLength(2);
    expect(configAudits.every((entry) => entry.tool_id === null)).toBe(true);
    expect(JSON.stringify(configAudits)).not.toContain(giteaToken);
    expect(configAudits[0]?.payload).toEqual({
      changedKeys: ["giteaToken", "giteaHost", "corsAllowedOrigin"],
    });

    const proxy = await fetch(`${baseUrl}/api/config/proxy`, {
      headers: { ...headers, origin: "https://dashboard.example.test" },
    });
    expect(proxy.status).toBe(200);
    expect(await proxy.json()).toMatchObject({ proxy: { host: "gitea-new.example.test" } });
    const blockedOrigin = await fetch(`${baseUrl}/api/tools`, {
      headers: { ...headers, origin: "https://evil.example.test" },
    });
    expect(blockedOrigin.status).toBe(403);
  });

  it("recharge le provider dashboard sans redémarrer", async () => {
    const { baseUrl, headers } = await createFixture();
    const update = await fetch(`${baseUrl}/api/config`, {
      method: "PUT",
      headers: { ...headers, "content-type": "application/json" },
      body: JSON.stringify({ dashboardAuthProvider: "deny" }),
    });
    expect(update.status).toBe(200);
    const after = await fetch(`${baseUrl}/api/tools`, { headers });
    expect(after.status).toBe(401);
  });

  it("recharge la limite API sans redémarrer", async () => {
    const { baseUrl, headers } = await createFixture();
    const update = await fetch(`${baseUrl}/api/config`, {
      method: "PUT",
      headers: { ...headers, "content-type": "application/json" },
      body: JSON.stringify({ apiRateLimit: 1 }),
    });
    expect(update.status).toBe(200);
    const first = await fetch(`${baseUrl}/api/tools`, { headers });
    expect(first.status).toBe(200);
    const second = await fetch(`${baseUrl}/api/tools`, { headers });
    expect(second.status).toBe(429);
  });

  it("réserve la configuration et l'audit aux admins et aux jetons avec config:write", async () => {
    const { baseUrl, headers } = await createFixture();
    const anonymous = await fetch(`${baseUrl}/api/config`);
    expect(anonymous.status).toBe(401);
    expect((await fetch(`${baseUrl}/api/audit?limit=20`)).status).toBe(401);

    const createTokenWithScopes = async (scopes: string[]): Promise<string> => {
      const response = await fetch(`${baseUrl}/api/tokens`, {
        method: "POST",
        headers: { ...headers, "content-type": "application/json" },
        body: JSON.stringify({ name: "config-client", scopes }),
      });
      expect(response.status).toBe(201);
      return ((await response.json()) as { token: { token: string } }).token.token;
    };
    const unscoped = await createTokenWithScopes([scopeForToolId("gitea.user.get")]);
    const forbidden = await fetch(`${baseUrl}/api/config`, {
      headers: { authorization: `Bearer ${unscoped}` },
    });
    expect(forbidden.status).toBe(403);
    expect((await fetch(`${baseUrl}/api/audit?limit=20`, {
      headers: { authorization: `Bearer ${unscoped}` },
    })).status).toBe(403);

    const scoped = await createTokenWithScopes([CONFIG_WRITE_SCOPE]);
    const allowed = await fetch(`${baseUrl}/api/config`, {
      headers: { authorization: `Bearer ${scoped}` },
    });
    expect(allowed.status).toBe(200);
    expect((await fetch(`${baseUrl}/api/audit?limit=20`, {
      headers: { authorization: `Bearer ${scoped}` },
    })).status).toBe(200);
  });

  it("réserve l'émission de config:write aux sessions admin (POST/PATCH /api/tokens)", async () => {
    const { baseUrl, headers, userHeaders, tokens, audit } = await createFixture();

    // Session non admin : authentifiée, mais sans le rôle admin ni la permission config:write.
    const me = await fetch(`${baseUrl}/api/me`, { headers: userHeaders });
    expect(me.status).toBe(200);
    expect(await me.json()).toMatchObject({ identity: { roles: [], permissions: ["dashboard:read", "tokens:manage"] } });
    expect((await fetch(`${baseUrl}/api/config`, { headers: userHeaders })).status).toBe(403);

    // POST avec config:write → 403 + audit, aucune création.
    const forbiddenCreate = await fetch(`${baseUrl}/api/tokens`, {
      method: "POST",
      headers: { ...userHeaders, "content-type": "application/json" },
      body: JSON.stringify({ name: "self-escalation", scopes: [CONFIG_WRITE_SCOPE] }),
    });
    expect(forbiddenCreate.status).toBe(403);
    expect(await forbiddenCreate.json()).toEqual({ error: "config_write_forbidden" });
    expect(tokens).toHaveLength(0);
    const creationRefusal = audit.find((entry) => entry.action === "dashboard.token_creation_refused");
    expect(creationRefusal?.payload).toEqual({ reason: "config_write_requires_admin" });

    // Une session non admin gère toujours des jetons sans config:write.
    const okScope = scopeForToolId("gitea.user.get");
    const create = await fetch(`${baseUrl}/api/tokens`, {
      method: "POST",
      headers: { ...userHeaders, "content-type": "application/json" },
      body: JSON.stringify({ name: "ci", scopes: [okScope] }),
    });
    expect(create.status).toBe(201);
    const created = (await create.json()) as { token: { id: string; token: string } };

    // PATCH qui conserve/ajoute config:write → 403 + audit, scopes inchangés.
    const forbiddenPatch = await fetch(`${baseUrl}/api/tokens/${created.token.id}`, {
      method: "PATCH",
      headers: { ...userHeaders, "content-type": "application/json" },
      body: JSON.stringify({ scopes: [okScope, CONFIG_WRITE_SCOPE] }),
    });
    expect(forbiddenPatch.status).toBe(403);
    expect(await forbiddenPatch.json()).toEqual({ error: "config_write_forbidden" });
    expect(tokens[0]?.scopes).toEqual([okScope]);
    const refusal = audit.find((entry) => entry.action === "dashboard.token_update_refused");
    expect(refusal?.payload).toEqual({ id: created.token.id, reason: "config_write_requires_admin" });

    // PATCH valide sans config:write → 200 ; scopes invalides → toujours 400.
    const newScope = scopeForToolId("gitea.repos.list");
    const patch = await fetch(`${baseUrl}/api/tokens/${created.token.id}`, {
      method: "PATCH",
      headers: { ...userHeaders, "content-type": "application/json" },
      body: JSON.stringify({ scopes: [newScope] }),
    });
    expect(patch.status).toBe(200);
    const invalid = await fetch(`${baseUrl}/api/tokens/${created.token.id}`, {
      method: "PATCH",
      headers: { ...userHeaders, "content-type": "application/json" },
      body: JSON.stringify({ scopes: ["tool:unknown"] }),
    });
    expect(invalid.status).toBe(400);

    // L'admin peut toujours émettre config:write.
    const adminCreate = await fetch(`${baseUrl}/api/tokens`, {
      method: "POST",
      headers: { ...headers, "content-type": "application/json" },
      body: JSON.stringify({ name: "admin-client", scopes: [CONFIG_WRITE_SCOPE] }),
    });
    expect(adminCreate.status).toBe(201);
  });

  it("protège les jetons admin contre toute mutation par une session non admin", async () => {
    const { baseUrl, headers, userHeaders, tokens, audit } = await createFixture();
    const regularScope = scopeForToolId("gitea.user.get");
    const create = async (name: string, scopes: string[], requestHeaders = headers): Promise<string> => {
      const response = await fetch(`${baseUrl}/api/tokens`, {
        method: "POST",
        headers: { ...requestHeaders, "content-type": "application/json" },
        body: JSON.stringify({ name, scopes }),
      });
      expect(response.status).toBe(201);
      return ((await response.json()) as { token: { id: string } }).token.id;
    };

    const adminTokenId = await create("admin-client", [CONFIG_WRITE_SCOPE, regularScope]);
    const beforeScopes = [...(tokens.find((token) => token.id === adminTokenId)?.scopes ?? [])];

    // Le cas principal : retirer config:write d'un jeton admin reste interdit,
    // car la décision repose sur les scopes stockés et non sur le corps reçu.
    const patch = await fetch(`${baseUrl}/api/tokens/${adminTokenId}`, {
      method: "PATCH",
      headers: { ...userHeaders, "content-type": "application/json" },
      body: JSON.stringify({ scopes: [regularScope] }),
    });
    expect(patch.status).toBe(403);
    expect(await patch.json()).toEqual({ error: "admin_token_protected" });
    expect(tokens.find((token) => token.id === adminTokenId)?.scopes).toEqual(beforeScopes);

    const revoke = await fetch(`${baseUrl}/api/tokens/${adminTokenId}/revoke`, { method: "POST", headers: userHeaders });
    expect(revoke.status).toBe(403);
    expect(await revoke.json()).toEqual({ error: "admin_token_protected" });
    expect(tokens.find((token) => token.id === adminTokenId)?.revoked_at).toBeNull();

    const deletion = await fetch(`${baseUrl}/api/tokens/${adminTokenId}`, { method: "DELETE", headers: userHeaders });
    expect(deletion.status).toBe(403);
    expect(await deletion.json()).toEqual({ error: "admin_token_protected" });
    expect(tokens.some((token) => token.id === adminTokenId)).toBe(true);

    expect(audit.filter((entry) => entry.action.endsWith("_refused")).map((entry) => [entry.action, entry.payload])).toEqual([
      ["dashboard.token_update_refused", { id: adminTokenId, reason: "admin_token_protected" }],
      ["dashboard.token_revocation_refused", { id: adminTokenId, reason: "admin_token_protected" }],
      ["dashboard.token_deletion_refused", { id: adminTokenId, reason: "admin_token_protected" }],
    ]);

    // Les jetons ordinaires restent autogérés par les non-admins.
    const regularTokenId = await create("user-client", [regularScope], userHeaders);
    expect((await fetch(`${baseUrl}/api/tokens/${regularTokenId}`, {
      method: "PATCH",
      headers: { ...userHeaders, "content-type": "application/json" },
      body: JSON.stringify({ scopes: [] }),
    })).status).toBe(200);
    expect((await fetch(`${baseUrl}/api/tokens/${regularTokenId}/revoke`, { method: "POST", headers: userHeaders })).status).toBe(200);
    expect((await fetch(`${baseUrl}/api/tokens/${regularTokenId}`, { method: "DELETE", headers: userHeaders })).status).toBe(200);

    // L'admin conserve les trois opérations sur un jeton admin.
    expect((await fetch(`${baseUrl}/api/tokens/${adminTokenId}`, {
      method: "PATCH",
      headers: { ...headers, "content-type": "application/json" },
      body: JSON.stringify({ scopes: [CONFIG_WRITE_SCOPE] }),
    })).status).toBe(200);
    expect((await fetch(`${baseUrl}/api/tokens/${adminTokenId}/revoke`, { method: "POST", headers })).status).toBe(200);
    expect((await fetch(`${baseUrl}/api/tokens/${adminTokenId}`, { method: "DELETE", headers })).status).toBe(200);
  });

  it("valide strictement dashboardAdminEmails (e-mails ou noms proxy-trust) et normalise en minuscules", async () => {
    const { baseUrl, headers, config } = await createFixture();

    // Valeurs invalides refusées (400 inchangé, rien de persisté) : chaîne non tableau,
    // entrée vide/espace/virgule/trop longue, type non chaîne.
    for (const body of [
      { dashboardAdminEmails: "root@admin.test" },
      { dashboardAdminEmails: ["bad entry"] },
      { dashboardAdminEmails: ["a,b"] },
      { dashboardAdminEmails: ["x".repeat(255)] },
      { dashboardAdminEmails: [42] },
    ]) {
      const invalid = await fetch(`${baseUrl}/api/config`, {
        method: "PUT",
        headers: { ...headers, "content-type": "application/json" },
        body: JSON.stringify(body),
      });
      expect(invalid.status).toBe(400);
      expect(await invalid.json()).toEqual({ error: "invalid_config" });
    }
    expect(config.has("dashboard_admin_emails")).toBe(false);

    // Écriture en casse mixte → stockée et renvoyée en minuscules, y compris un nom
    // d'utilisateur proxy-trust (sans @), valide et normalisé (dernier appel HTTP :
    // cette clé fait reconstruire l'authentificateur au rechargement).
    const update = await fetch(`${baseUrl}/api/config`, {
      method: "PUT",
      headers: { ...headers, "content-type": "application/json" },
      body: JSON.stringify({ dashboardAdminEmails: ["Root@Admin.Test", "Ops@Example.Test", "Alice"], cloudflareAllowedEmails: ["User@Example.Test"] }),
    });
    expect(update.status).toBe(200);
    expect(await update.json()).toMatchObject({
      config: { dashboardAdminEmails: ["root@admin.test", "ops@example.test", "alice"], cloudflareAllowedEmails: ["user@example.test"] },
      audit: { changedKeys: ["dashboardAdminEmails", "cloudflareAllowedEmails"] },
    });
    expect(config.get("dashboard_admin_emails")).toEqual(["root@admin.test", "ops@example.test", "alice"]);
    expect(config.get("cloudflare_allowed_emails")).toEqual(["user@example.test"]);
  });

  it("accepte une liste admin vide (fail-closed) et normalise cloudflareAllowedEmails à la lecture", async () => {
    const { dynamicConfig, config } = await createFixture();

    // Liste vide acceptée : aucun admin, persistance effective.
    const empty = await dynamicConfig.update({ dashboardAdminEmails: [] }, "test");
    expect(empty.changedKeys).toEqual(["dashboardAdminEmails"]);
    expect(config.get("dashboard_admin_emails")).toEqual([]);

    // Ligne stockée en casse mixte → relue en minuscules (todo 28 : plus de diff d'audit fantôme).
    config.set("cloudflare_allowed_emails", ["Mixed@Example.Test"]);
    dynamicConfig.invalidate();
    const pub = await dynamicConfig.getPublic();
    expect(pub.cloudflareAllowedEmails).toEqual(["mixed@example.test"]);
    expect(pub.dashboardAdminEmails).toEqual([]);
  });

  it("recharge à chaud la liste admin (proxy-trust) : un utilisateur devient admin sans redémarrage", async () => {
    const proxySecret = "proxy-fixture-secret-at-least-32-chars";
    const proxyEnv = {
      KESO_DASHBOARD_AUTH: "proxy-trust",
      KESO_PROXY_TRUST_IPS: "127.0.0.1",
      KESO_PROXY_SHARED_SECRET: proxySecret,
      KESO_DASHBOARD_ADMIN_EMAILS: "root@admin.test",
      KESO_GITEA_HOST: "gitea.example.test",
      KESO_GITEA_PORT: "3000",
      KESO_PROXY_PATH_ALLOWLIST: "/api/v1/,/healthz",
    };
    const { db, audit, tokens, config } = createDashboardDb();
    const masterKey = randomBytes(32);
    const allowlist = loadProxyAllowlist(proxyEnv);
    const proxy: ProxyContext = { db, masterKey, allowlist };
    const dashboardAuth = loadDashboardAuth(proxyEnv);
    const dynamicConfig = new DynamicConfigCache({ db, masterKey, env: proxyEnv, initialProxyAllowlist: allowlist, initialDashboardAuth: dashboardAuth });
    const server = createKesoServer({ db, proxy, dashboardAuth, dynamicConfig });
    servers.push(server);
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const address = server.address();
    if (address === null || typeof address === "string") throw new Error("server has no TCP address");
    const baseUrl = `http://127.0.0.1:${address.port}`;
    const adminHeaders = { "remote-user": "root@admin.test", "x-keso-proxy-secret": proxySecret };
    const opsHeaders = { "remote-user": "ops@example.test", "x-keso-proxy-secret": proxySecret };

    // Avant : ops est authentifié mais non admin.
    const before = await (await fetch(`${baseUrl}/api/me`, { headers: opsHeaders })).json() as { identity: { roles: string[]; permissions: string[] } };
    expect(before.identity.roles).toEqual([]);
    expect(before.identity.permissions).toEqual(["dashboard:read", "tokens:manage"]);
    expect((await fetch(`${baseUrl}/api/config`, { headers: opsHeaders })).status).toBe(403);
    const refused = await fetch(`${baseUrl}/api/tokens`, { method: "POST", headers: { ...opsHeaders, "content-type": "application/json" }, body: JSON.stringify({ name: "x", scopes: [CONFIG_WRITE_SCOPE] }) });
    expect(refused.status).toBe(403);
    expect(tokens).toHaveLength(0);

    // L'admin ajoute ops à la liste (casse mixte) : persistance normalisée.
    const update = await fetch(`${baseUrl}/api/config`, { method: "PUT", headers: { ...adminHeaders, "content-type": "application/json" }, body: JSON.stringify({ dashboardAdminEmails: ["Root@Admin.Test", "OPS@example.test"] }) });
    expect(update.status).toBe(200);
    expect(config.get("dashboard_admin_emails")).toEqual(["root@admin.test", "ops@example.test"]);
    expect(audit.some((entry) => entry.action === "config.update")).toBe(true);

    // Après : rechargée à chaud, ops a le rôle admin et peut émettre config:write.
    const after = await (await fetch(`${baseUrl}/api/me`, { headers: opsHeaders })).json() as { identity: { roles: string[]; permissions: string[] } };
    expect(after.identity.roles).toEqual(["admin"]);
    expect(after.identity.permissions).toContain(CONFIG_WRITE_SCOPE);
    const create = await fetch(`${baseUrl}/api/tokens`, { method: "POST", headers: { ...opsHeaders, "content-type": "application/json" }, body: JSON.stringify({ name: "ops-admin", scopes: [CONFIG_WRITE_SCOPE] }) });
    expect(create.status).toBe(201);
    expect(tokens[0]?.scopes).toEqual([CONFIG_WRITE_SCOPE]);

    // Un nom d'utilisateur proxy-trust (sans @, ex. Authelia) listé via PUT rend aussi la session admin.
    const addUsername = await fetch(`${baseUrl}/api/config`, { method: "PUT", headers: { ...adminHeaders, "content-type": "application/json" }, body: JSON.stringify({ dashboardAdminEmails: ["root@admin.test", "ops"] }) });
    expect(addUsername.status).toBe(200);
    expect(config.get("dashboard_admin_emails")).toEqual(["root@admin.test", "ops"]);
    const usernameHeaders = { "remote-user": "ops", "x-keso-proxy-secret": proxySecret };
    const afterUsername = await (await fetch(`${baseUrl}/api/me`, { headers: usernameHeaders })).json() as { identity: { roles: string[]; permissions: string[] } };
    expect(afterUsername.identity.roles).toEqual(["admin"]);
    expect(afterUsername.identity.permissions).toContain(CONFIG_WRITE_SCOPE);
  });

  it("renvoie 400 invalid_json sur un corps JSON malformé, sans 500", async () => {
    const { baseUrl, headers, audit } = await createFixture();
    const postMalformed = (path: string) => fetch(`${baseUrl}${path}`, {
      method: "POST",
      headers: { ...headers, "content-type": "application/json" },
      body: "{not-json",
    });
    const tokens = await postMalformed("/api/tokens");
    expect(tokens.status).toBe(400);
    expect(await tokens.json()).toEqual({ error: "invalid_json" });
    const bootstrap = await postMalformed("/api/bootstrap/secret-gitea");
    expect(bootstrap.status).toBe(400);
    expect(await bootstrap.json()).toEqual({ error: "invalid_json" });
    expect(audit.some((entry) => entry.action === "dashboard.token_creation_refused" && (entry.payload as { reason?: string }).reason === "invalid_json")).toBe(true);
    expect(audit.some((entry) => entry.action === "dashboard.gitea_bootstrap_refused" && (entry.payload as { reason?: string }).reason === "invalid_json")).toBe(true);
  });
});

describe("operation configuration", () => {
  it("executes a dynamically configured local API with dashboard-issued tokens and hot withdrawal", async () => {
    const requests: string[] = [];
    const upstream = createServer((req, res) => {
      requests.push(`${req.method} ${req.url}`);
      res.writeHead(200, { "content-type": "application/json" });
      res.end('{"ok":true}');
    });
    servers.push(upstream);
    await new Promise<void>((resolve) => upstream.listen(0, "127.0.0.1", resolve));
    const address = upstream.address();
    if (!address || typeof address === "string") throw new Error("missing address");
    const { baseUrl, headers, dynamicConfig, audit } = await createFixture();
    const current = await dynamicConfig.getPublic();
    const local = { id: "local", scheme: "http", host: "127.0.0.1", port: address.port,
      pathPatterns: ["/api/"], timeoutMs: 1000, maxBodyBytes: 1024, auth: { type: "bearer", secret: null },
      operations: [{ name: "update", method: "PUT", path: "/api/{id}",
        parameters: [{ name: "id", in: "path", type: "integer", required: true }],
        body: { required: true, properties: [{ name: "enabled", type: "boolean", required: true }] } }] };
    const put = (operations: unknown[]) => fetch(`${baseUrl}/api/config`, { method: "PUT", headers,
      body: JSON.stringify({ connectors: [...current.connectors, { ...local, operations }] }) });
    expect((await put(local.operations)).status).toBe(200);
    const catalog = await (await fetch(`${baseUrl}/api/tools`, { headers })).json() as { tools: { name: string; requiredScope: string; toolId: string }[] };
    const tool = catalog.tools.find((t) => t.name === "local.update")!;
    const issued = await (await fetch(`${baseUrl}/api/tokens`, { method: "POST", headers,
      body: JSON.stringify({ name: "local-operation", scopes: [tool.requiredScope] }) })).json() as { token: { token: string } };
    const client = new Client({ name: "dynamic-test", version: "1" });
    try {
      await client.connect(new StreamableHTTPClientTransport(new URL(`${baseUrl}/mcp`), {
        requestInit: { headers: { authorization: `Bearer ${issued.token.token}` } },
      }));
      expect((await client.listTools()).tools.map((t) => t.name)).toContain("local.update");
      expect((await client.callTool({ name: "local.update", arguments: { id: 7, body: { enabled: true } } })).isError).not.toBe(true);
      expect(requests).toEqual(["PUT /api/7"]);
      expect(audit.some((row) => row.action === "mcp.tool_call" && row.tool_id === tool.toolId)).toBe(true);
      expect((await put([])).status).toBe(200);
      expect((await client.listTools()).tools.map((t) => t.name)).not.toContain("local.update");
      expect((await client.callTool({ name: "local.update", arguments: { id: 7, body: { enabled: true } } })).isError).toBe(true);
      expect(requests).toHaveLength(1);
    } finally { await client.close(); }
  });
  it("persists selections, preserves omitted operations, validates stored data and scopes", async () => {
    const { baseUrl, headers, dynamicConfig, config } = await createFixture();
    const current = await dynamicConfig.getPublic();
    const operation = { name: "read_user", method: "GET", path: "/api/v1/user", parameters: [] };
    const connectors = current.connectors.map((c) => ({ ...c, operations: [operation] }));
    const put = (value: unknown) => fetch(`${baseUrl}/api/config`, { method: "PUT", headers,
      body: JSON.stringify({ connectors: value }) });
    expect((await put(connectors)).status).toBe(200);
    expect((await dynamicConfig.getPublic()).connectors[0]?.operations).toEqual([operation]);
    expect((await put(current.connectors)).status).toBe(200);
    expect((await dynamicConfig.getPublic()).connectors[0]?.operations).toEqual([operation]);
    const catalog = await (await fetch(`${baseUrl}/api/tools`, { headers })).json() as { tools: { name: string; requiredScope: string }[] };
    const scope = catalog.tools.find((t) => t.name === "gitea.read_user")!.requiredScope;
    const issue = () => fetch(`${baseUrl}/api/tokens`, { method: "POST", headers, body: JSON.stringify({ name: "operation", scopes: [scope] }) });
    expect((await issue()).status).toBe(201);
    expect((await put(connectors.map((c) => ({ ...c, operations: [{ ...operation, extra: true }] })))).status).toBe(400);
    expect((await put(connectors.map((c) => ({ ...c, operations: [] })))).status).toBe(200);
    expect((await issue()).status).toBe(400);
    const stored = config.get("connectors") as Record<string, unknown>[];
    stored[0]!.operations = [{ ...operation, path: "/../secret" }];
    dynamicConfig.invalidate();
    await expect(dynamicConfig.get()).rejects.toThrow();
  });
});
