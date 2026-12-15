import { createServer, request as httpRequest, type IncomingHttpHeaders, type Server } from "node:http";
import type { Socket } from "node:net";
import { createHash, randomBytes } from "node:crypto";
import { afterEach, describe, expect, it } from "vitest";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import {
  StreamableHTTPClientTransport,
  StreamableHTTPError,
} from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import type { Db, DbClient } from "../../src/db/client.js";
import {
  GITEA_TOOL_IDS,
  connectorCallToolId,
  listToolCatalog,
  scopeForToolId,
} from "../../src/mcp/registry.js";
import { MCP_TOOL_CALL_ACTION, MCP_TOOL_DENIED_ACTION } from "../../src/mcp/tools.js";
import { MCP_AUTH_FAILED_ACTION, type McpDeps } from "../../src/mcp/server.js";
import { loadProxyAllowlist, type ConnectorConfig } from "../../src/proxy/allowlist.js";
import { GITEA_SECRET_CONTEXT, encryptSecret } from "../../src/security/crypto.js";
import { createToken, generateToken } from "../../src/security/tokens.js";
import { createKesoServer, parsePublicBaseUrl, type KesoServerDeps } from "../../src/server/http.js";
import { ProxyTrustAuthenticator } from "../../src/dashboard/auth/proxy-trust.js";
import { operationTool, type Operation } from "../../src/mcp/operations.js";

/* --------------------------------------------------------------- */
/* Serveur HTTP mock jouant le rôle de Gitea sur 127.0.0.1          */
/* --------------------------------------------------------------- */

interface RecordedRequest {
  method: string;
  url: string;
  headers: IncomingHttpHeaders;
  body: string;
}

interface MockGitea {
  port: number;
  requests: RecordedRequest[];
  closedUrls: string[];
  close: () => Promise<void>;
}

async function startMockGitea(): Promise<MockGitea> {
  const requests: RecordedRequest[] = [];
  const closedUrls: string[] = [];
  const sockets = new Set<Socket>();
  const server = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (chunk: Buffer) => chunks.push(chunk));
    req.on("end", () => {
      const recorded: RecordedRequest = {
        method: req.method ?? "",
        url: req.url ?? "",
        headers: req.headers,
        body: Buffer.concat(chunks).toString("utf8"),
      };
      requests.push(recorded);
      const url = req.url ?? "";
      if (url === "/api/v1/user" && req.method === "GET") {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ login: "admin", id: 1 }));
      } else if (url === "/api/v1/media" && req.method === "GET") {
        res.writeHead(200, { "content-type": "video/mp4" });
        res.end(Buffer.from([0, 1, 2, 255]));
      } else if (url === "/api/v1/media" && req.method === "POST") {
        res.writeHead(200, { "content-type": "video/mp4" });
        res.end(Buffer.from(`video:${recorded.body}`));
      } else if (url === "/api/v1/media" && req.method === "PATCH") {
        res.writeHead(200, { "content-type": "video/mp4" });
        res.end(Buffer.from([4, 3, 2, 1]));
      } else if (url === "/api/v1/media" && req.method === "DELETE") {
        res.writeHead(200, { "content-type": "video/mp4" });
        res.end(Buffer.from([1, 2, 3, 4]));
      } else if (url === "/api/v1/chunked-large" && req.method === "GET") {
        res.writeHead(200, { "content-type": "application/octet-stream" });
        res.write(Buffer.alloc(768, 1));
        res.end(Buffer.alloc(768, 2));
      } else if (url === "/api/v1/slow-stream" && req.method === "GET") {
        res.writeHead(200, { "content-type": "application/octet-stream" });
        const timer = setInterval(() => res.write(Buffer.alloc(64 * 1024)), 2);
        res.on("close", () => {
          clearInterval(timer);
          closedUrls.push(url);
        });
      } else if (url === "/api/v1/large-json" && req.method === "GET") {
        const body = JSON.stringify({ data: "x".repeat(300 * 1024) });
        res.writeHead(200, { "content-type": "application/json", "content-length": Buffer.byteLength(body) });
        res.end(body);
      } else if (url === "/api/v1/repos/acme/infra" && req.method === "GET") {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ full_name: "acme/infra" }));
      } else if (url === "/api/v1/repos/acme/infra/issues" && req.method === "POST") {
        const parsed = JSON.parse(recorded.body) as { title?: string };
        res.writeHead(201, { "content-type": "application/json" });
        res.end(JSON.stringify({ number: 7, title: parsed.title }));
      } else if (url === "/vault/note" && req.method === "POST") {
        const parsed = JSON.parse(recorded.body) as { title?: string };
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ saved: parsed.title }));
      } else {
        res.writeHead(404, { "content-type": "application/json" });
        res.end(JSON.stringify({ message: "Not Found" }));
      }
    });
  });
  server.on("connection", (socket) => {
    sockets.add(socket);
    socket.on("close", () => sockets.delete(socket));
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  if (address === null || typeof address === "string") {
    throw new Error("mock server has no address");
  }
  return {
    port: address.port,
    requests,
    closedUrls,
    close: () =>
      new Promise<void>((resolve, reject) => {
        for (const socket of sockets) {
          socket.destroy();
        }
        server.close((error) => (error !== undefined ? reject(error) : resolve()));
      }),
  };
}

/* --------------------------------------------------------------- */
/* Base en mémoire : config, api_tokens, audit_log                 */
/* --------------------------------------------------------------- */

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
  revoked_at: Date | null;
}

function createKesoDb(encryptedGiteaToken: string): { db: Db; auditRows: AuditRow[]; tokens: TokenRow[] } {
  const auditRows: AuditRow[] = [];
  const tokens: TokenRow[] = [];
  let nextAuditId = 1;
  let nextTokenId = 1;
  const client: DbClient = {
    query: <Row>(text: string, params?: unknown[]): Promise<Row[]> => {
      if (text.includes("pg_advisory_xact_lock")) {
        return Promise.resolve([]);
      }
      if (text.startsWith("SELECT value FROM config")) {
        return Promise.resolve([{ value: { encrypted: encryptedGiteaToken } }] as unknown as Row[]);
      }
      if (text.startsWith("INSERT INTO api_tokens")) {
        const [name, hash, scopesJson] = params as [string, Buffer, string];
        const row: TokenRow = {
          id: String(nextTokenId++),
          name,
          hash_sha256: hash,
          scopes: JSON.parse(scopesJson) as string[],
          revoked_at: null,
        };
        tokens.push(row);
        return Promise.resolve([{ id: row.id, name: row.name, scopes: scopesJson }] as unknown as Row[]);
      }
      if (text.startsWith("SELECT id, name, scopes, revoked_at FROM api_tokens")) {
        const [hash] = params as [Buffer];
        const found = tokens.find((token) => token.hash_sha256.equals(hash));
        const rows = found === undefined ? [] : [{ id: found.id, name: found.name, scopes: found.scopes, revoked_at: found.revoked_at }];
        return Promise.resolve(rows as unknown as Row[]);
      }
      if (text.startsWith("SELECT hash FROM audit_log")) {
        const last = auditRows.length > 0 ? auditRows[auditRows.length - 1] : undefined;
        return Promise.resolve((last !== undefined ? [{ hash: last.hash }] : []) as unknown as Row[]);
      }
      if (text.startsWith("SELECT now()")) {
        return Promise.resolve([{ ts: new Date() }] as unknown as Row[]);
      }
      if (text.startsWith("INSERT INTO audit_log")) {
        const [prevHash, hash, actor, action, toolId, payloadJson, ts] = params as [
          Buffer | null,
          Buffer,
          string,
          string,
          string | null,
          string,
          string,
        ];
        auditRows.push({
          id: String(nextAuditId++),
          prev_hash: prevHash,
          hash,
          actor,
          action,
          tool_id: toolId,
          payload: JSON.parse(payloadJson) as unknown,
          ts: new Date(ts),
        });
        return Promise.resolve([]);
      }
      return Promise.reject(new Error(`unexpected query: ${text}`));
    },
  };
  const db: Db = {
    query: <Row>(text: string, params?: unknown[]): Promise<Row[]> => client.query<Row>(text, params),
    withTransaction: async <T>(fn: (c: DbClient) => Promise<T>): Promise<T> => fn(client),
  };
  return { db, auditRows, tokens };
}

/* --------------------------------------------------------------- */
/* Fixture : serveur Keso réel + Gitea mock + client MCP SDK        */
/* --------------------------------------------------------------- */

interface Fixture {
  baseUrl: string;
  db: Db;
  auditRows: AuditRow[];
  mock: MockGitea;
  plaintext: string;
  deps: McpDeps;
}

const servers: Server[] = [];
const mocks: MockGitea[] = [];
const clients: Client[] = [];

afterEach(async () => {
  while (clients.length > 0) {
    const client = clients.pop();
    if (client !== undefined) {
      await client.close();
    }
  }
  while (servers.length > 0) {
    const server = servers.pop();
    if (server !== undefined) {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  }
  while (mocks.length > 0) {
    const mock = mocks.pop();
    if (mock !== undefined) {
      await mock.close();
    }
  }
});

async function createFixture(): Promise<Fixture> {
  const mock = await startMockGitea();
  mocks.push(mock);
  const masterKey = randomBytes(32);
  const plaintext = "gitea-secret-token-xyz";
  const { db, auditRows } = createKesoDb(encryptSecret(plaintext, masterKey, GITEA_SECRET_CONTEXT));
  const allowlist = loadProxyAllowlist({
    KESO_GITEA_HOST: "127.0.0.1",
    KESO_GITEA_PORT: String(mock.port),
  });
  const connectors: ConnectorConfig[] = [{
    id: "gitea",
    scheme: "http",
    host: "127.0.0.1",
    port: mock.port,
    pathPatterns: ["/api/v1/"],
    timeoutMs: 1_000,
    maxBodyBytes: 10 * 1024 * 1024,
    secret: plaintext,
  }];
  const deps: McpDeps = { db, proxy: { connectors, allowlist, db, masterKey } };
  const server = createKesoServer(deps);
  servers.push(server);
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  if (address === null || typeof address === "string") {
    throw new Error("keso server has no address");
  }
  return { baseUrl: `http://127.0.0.1:${address.port}`, db, auditRows, mock, plaintext, deps };
}

async function connectClient(baseUrl: string, token: string | null, extraHeaders: Record<string, string> = {}): Promise<Client> {
  const client = new Client({ name: "keso-test-client", version: "1.0.0" });
  clients.push(client);
  const headers: Record<string, string> = { ...extraHeaders };
  if (token !== null) {
    headers.authorization = `Bearer ${token}`;
  }
  const transport = new StreamableHTTPClientTransport(new URL(`${baseUrl}/mcp`), {
    requestInit: { headers },
  });
  await client.connect(transport);
  return client;
}

async function connectExpecting401(baseUrl: string, token: string | null): Promise<void> {
  const client = new Client({ name: "keso-test-client", version: "1.0.0" });
  clients.push(client);
  const headers: Record<string, string> = {};
  if (token !== null) {
    headers.authorization = `Bearer ${token}`;
  }
  const transport = new StreamableHTTPClientTransport(new URL(`${baseUrl}/mcp`), {
    requestInit: { headers },
  });
  let error: unknown;
  try {
    await client.connect(transport);
  } catch (caught) {
    error = caught;
  }
  expect(error).toBeInstanceOf(StreamableHTTPError);
  expect((error as StreamableHTTPError).code).toBe(401);
}

function textOf(result: unknown): string {
  const content = (result as { content?: unknown }).content;
  if (!Array.isArray(content)) {
    throw new Error("expected a content array");
  }
  const first = content[0] as { type?: string; text?: string } | undefined;
  if (first === undefined || first.type !== "text" || typeof first.text !== "string") {
    throw new Error("expected a single text content block");
  }
  return first.text;
}

/* --------------------------------------------------------------- */

describe("serveur MCP Keso (intégration HTTP)", () => {
  it("répond sur /healthz", async () => {
    const { baseUrl } = await createFixture();
    const response = await fetch(`${baseUrl}/healthz`);
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({ status: "ok" });
  });

  it("expose le catalogue : 10 tool_id immuables, scope tool:<id>, schéma zod", () => {
    const catalog = listToolCatalog();
    expect(catalog.map((entry) => entry.toolId)).toEqual([...GITEA_TOOL_IDS]);
    expect(GITEA_TOOL_IDS).toHaveLength(10);
    for (const entry of catalog) {
      expect(entry.requiredScope).toBe(scopeForToolId(entry.toolId));
      expect(entry.requiredScope.startsWith("tool:")).toBe(true);
      expect(entry.description.length).toBeGreaterThan(0);
      expect(typeof entry.inputSchema).toBe("object");
    }
  });

  it("liste les outils et appelle gitea.user.get avec un token scopé (200, audit mcp.tool_call)", async () => {
    const { baseUrl, db, auditRows, mock, plaintext } = await createFixture();
    const issued = await createToken(db, "agent-lecture", [scopeForToolId("gitea.user.get")]);
    const client = await connectClient(baseUrl, issued.token);

    const tools = await client.listTools();
    expect(tools.tools.map((tool) => tool.name)).toEqual([...GITEA_TOOL_IDS, "gitea.call"]);

    const result = await client.callTool({ name: "gitea.user.get", arguments: {} });
    expect(result.isError).not.toBe(true);
    expect(textOf(result)).toContain('"login":"admin"');

    // Le proxy a bien appelé Gitea avec le secret déchiffré.
    const sent = mock.requests.find((request) => request.url === "/api/v1/user");
    expect(sent).toBeDefined();
    expect(sent?.headers.authorization).toBe(`Bearer ${plaintext}`);

    // Audit : appel d'outil + appel proxy, actor = id du jeton.
    const callEntry = auditRows.find((row) => row.action === MCP_TOOL_CALL_ACTION);
    expect(callEntry?.tool_id).toBe("gitea.user.get");
    expect(callEntry?.actor).toBe(issued.id);
    expect(callEntry?.payload).toEqual({ connectorId: "gitea", ok: true, status: 200 });
    expect(auditRows.some((row) => row.action === "proxy.call")).toBe(true);
    // Aucun secret dans l'audit.
    expect(JSON.stringify(auditRows)).not.toContain(plaintext);
    expect(JSON.stringify(auditRows)).not.toContain(issued.token);
  });

  it("refuse par défaut un outil non scopé (scope_denied, aucun appel réseau, audit mcp.tool_denied)", async () => {
    const { baseUrl, db, auditRows, mock } = await createFixture();
    const issued = await createToken(db, "agent-limite", [scopeForToolId("gitea.user.get")]);
    const client = await connectClient(baseUrl, issued.token);
    const requestsBefore = mock.requests.length;

    const result = await client.callTool({
      name: "gitea.repos.get",
      arguments: { owner: "acme", repo: "infra" },
    });

    expect(result.isError).toBe(true);
    expect(textOf(result)).toBe("scope_denied");
    expect(mock.requests).toHaveLength(requestsBefore);

    const denied = auditRows.find((row) => row.action === MCP_TOOL_DENIED_ACTION);
    expect(denied?.tool_id).toBe("gitea.repos.get");
    expect(denied?.actor).toBe(issued.id);
    expect(denied?.payload).toEqual({ scope: "tool:gitea.repos.get" });
  });

  it("crée une issue via gitea.issues.create avec le scope requis (POST signé vers Gitea)", async () => {
    const { baseUrl, db, auditRows, mock } = await createFixture();
    const issued = await createToken(db, "agent-issues", [scopeForToolId("gitea.issues.create")]);
    const client = await connectClient(baseUrl, issued.token);

    const result = await client.callTool({
      name: "gitea.issues.create",
      arguments: { owner: "acme", repo: "infra", title: "panne nfs", body: "depuis 3h" },
    });

    expect(result.isError).not.toBe(true);
    expect(textOf(result)).toContain('"number":7');

    const sent = mock.requests.find((request) => request.url === "/api/v1/repos/acme/infra/issues");
    expect(sent?.method).toBe("POST");
    expect(JSON.parse(sent?.body ?? "{}")).toEqual({ title: "panne nfs", body: "depuis 3h" });

    const callEntry = auditRows.find((row) => row.action === MCP_TOOL_CALL_ACTION);
    expect(callEntry?.tool_id).toBe("gitea.issues.create");
    expect(callEntry?.payload).toEqual({ connectorId: "gitea", ok: true, status: 201 });
  });

  it("refuse par défaut l'outil générique sans son scope immuable", async () => {
    const { baseUrl, db, auditRows, mock } = await createFixture();
    const issued = await createToken(db, "agent-sans-connecteur", [scopeForToolId("gitea.user.get")]);
    const client = await connectClient(baseUrl, issued.token);
    const requestsBefore = mock.requests.length;

    const result = await client.callTool({ name: "gitea.call", arguments: { path: "/api/v1/user" } });

    expect(result.isError).toBe(true);
    expect(textOf(result)).toBe("scope_denied");
    expect(mock.requests).toHaveLength(requestsBefore);
    expect(auditRows.find((row) => row.action === MCP_TOOL_DENIED_ACTION && row.tool_id === "connector.gitea.call")).toMatchObject({
      actor: issued.id,
      payload: { scope: "tool:connector.gitea.call" },
    });
  });

  it("refuse et audite un chemin générique hors allowlist sans appel réseau", async () => {
    const { baseUrl, db, auditRows, mock } = await createFixture();
    const toolId = connectorCallToolId("gitea");
    const issued = await createToken(db, "agent-chemin", [scopeForToolId(toolId)]);
    const client = await connectClient(baseUrl, issued.token);
    const requestsBefore = mock.requests.length;

    const result = await client.callTool({ name: "gitea.call", arguments: { path: "/private" } });

    expect(result.isError).toBe(true);
    expect(textOf(result)).toBe("upstream_error");
    expect(mock.requests).toHaveLength(requestsBefore);
    expect(auditRows.find((row) => row.action === MCP_TOOL_CALL_ACTION && row.tool_id === toolId)?.payload)
      .toEqual({ connectorId: "gitea", ok: false, status: 0 });
    expect(auditRows.find((row) => row.action === "proxy.call")?.payload)
      .toMatchObject({ path: "/private", status: 0, refused: "path_not_allowed" });
  });

  it("relaie status et body JSON d'un appel générique signé", async () => {
    const { baseUrl, db, auditRows, mock, deps } = await createFixture();
    const gitea = deps.proxy.connectors?.[0];
    if (gitea === undefined) throw new Error("missing test connector");
    const connectorSecret = "obsidian-runtime-secret";
    deps.proxy.connectors = [
      gitea,
      {
        id: "obsidian",
        scheme: "http",
        host: "127.0.0.1",
        port: mock.port,
        pathPatterns: ["/vault/"],
        timeoutMs: 1_000,
        maxBodyBytes: 4_096,
        secret: connectorSecret,
      },
    ];
    const toolId = connectorCallToolId("obsidian");
    const issued = await createToken(db, "agent-connecteur", [scopeForToolId(toolId)]);
    const client = await connectClient(baseUrl, issued.token);

    const result = await client.callTool({
      name: "obsidian.call",
      arguments: {
        path: "/vault/note",
        method: "POST",
        body: { title: "appel générique" },
      },
    });

    expect(result.isError).not.toBe(true);
    expect(JSON.parse(textOf(result))).toEqual({ status: 200, body: { saved: "appel générique" } });
    const sent = mock.requests.find((request) => request.url === "/vault/note");
    expect(sent?.headers.authorization).toBe(`Bearer ${connectorSecret}`);
    expect(JSON.parse(sent?.body ?? "{}")).toEqual({ title: "appel générique" });
    expect(auditRows.find((row) => row.action === MCP_TOOL_CALL_ACTION && row.tool_id === toolId)?.payload)
      .toEqual({ connectorId: "obsidian", ok: true, status: 200 });
    expect(JSON.stringify(auditRows)).not.toContain(connectorSecret);
    expect(JSON.stringify(auditRows)).not.toContain(issued.token);
  });

  it("remplace un binaire et un JSON volumineux par des métadonnées de téléchargement", async () => {
    const { baseUrl, db } = await createFixture();
    const toolId = connectorCallToolId("gitea");
    const issued = await createToken(db, "agent-download", [scopeForToolId(toolId)]);
    const client = await connectClient(baseUrl, issued.token);

    const binary = await client.callTool({ name: "gitea.call", arguments: { path: "/api/v1/media" } });
    const binaryResult = JSON.parse(textOf(binary)) as Record<string, unknown>;
    expect(binaryResult).toMatchObject({
      status: 200,
      body: null,
      contentType: "video/mp4",
      contentLength: 4,
      sha256: createHash("sha256").update(Buffer.from([0, 1, 2, 255])).digest("hex"),
      download: {
        method: "GET",
        path: "/stream/gitea?path=%2Fapi%2Fv1%2Fmedia",
        url: `${baseUrl}/stream/gitea?path=%2Fapi%2Fv1%2Fmedia`,
      },
    });

    const large = await client.callTool({ name: "gitea.call", arguments: { path: "/api/v1/large-json" } });
    const largeResult = JSON.parse(textOf(large)) as Record<string, unknown>;
    expect(largeResult.body).toBeNull();
    expect(largeResult.contentType).toBe("application/json");
    expect(largeResult.contentLength).toBeGreaterThan(256 * 1024);
    expect(largeResult.sha256).toMatch(/^[a-f0-9]{64}$/);
  });

  it("préfère KESO_PUBLIC_BASE_URL et tolère un Host malformé", async () => {
    const { baseUrl, db, deps } = await createFixture();
    const issued = await createToken(db, "agent-public-url", [scopeForToolId(connectorCallToolId("gitea"))]);
    (deps as KesoServerDeps).publicBaseUrl = "https://downloads.keso.example";
    const client = await connectClient(baseUrl, issued.token);
    const result = await client.callTool({ name: "gitea.call", arguments: { path: "/api/v1/media" } });
    expect(JSON.parse(textOf(result))).toMatchObject({
      download: { url: "https://downloads.keso.example/stream/gitea?path=%2Fapi%2Fv1%2Fmedia" },
    });

    (deps as KesoServerDeps).publicBaseUrl = undefined;
    const malformedHost = await fetch(`${baseUrl}/mcp`, {
      method: "POST",
      headers: { authorization: `Bearer ${issued.token}`, host: "a:abc", "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list", params: {} }),
    });
    expect(malformedHost.status).not.toBe(500);
  });

  it("ignore une KESO_PUBLIC_BASE_URL vide et refuse les origines non HTTP(S)", () => {
    expect(parsePublicBaseUrl(undefined)).toBeUndefined();
    expect(parsePublicBaseUrl("   ")).toBeUndefined();
    expect(parsePublicBaseUrl("https://downloads.keso.example/path")).toBe("https://downloads.keso.example");
    expect(() => parsePublicBaseUrl("host:443")).toThrow(/absolute http\(s\) URL/);
    expect(() => parsePublicBaseUrl("ftp://downloads.keso.example")).toThrow(/absolute http\(s\) URL/);
  });

  it("n'utilise X-Forwarded-Proto que depuis un proxy de confiance", async () => {
    const { baseUrl, db, deps } = await createFixture();
    const issued = await createToken(db, "agent-forwarded-url", [scopeForToolId(connectorCallToolId("gitea"))]);
    const untrusted = await connectClient(baseUrl, issued.token, { "x-forwarded-proto": "https" });
    const untrustedResult = await untrusted.callTool({ name: "gitea.call", arguments: { path: "/api/v1/media" } });
    expect((JSON.parse(textOf(untrustedResult)) as { download: { url: string } }).download.url)
      .toMatch(/^http:\/\//);

    (deps as KesoServerDeps).dashboardAuth = new ProxyTrustAuthenticator({
      sharedSecret: "x".repeat(32),
      trustedIps: ["127.0.0.1"],
      adminEmails: new Set(),
    });
    const trusted = await connectClient(baseUrl, issued.token, { "x-forwarded-proto": "https" });
    const trustedResult = await trusted.callTool({ name: "gitea.call", arguments: { path: "/api/v1/media" } });
    expect((JSON.parse(textOf(trustedResult)) as { download: { url: string } }).download.url)
      .toMatch(/^https:\/\//);
  });

  it("rejoue un POST pour télécharger sa réponse et refuse le rejeu PATCH", async () => {
    const { baseUrl, db } = await createFixture();
    const issued = await createToken(db, "agent-download-post", [scopeForToolId(connectorCallToolId("gitea"))]);
    const client = await connectClient(baseUrl, issued.token);
    const requestBody = JSON.stringify({ job: "kling-123" });

    const post = await client.callTool({
      name: "gitea.call",
      arguments: { path: "/api/v1/media", method: "POST", body: requestBody },
    });
    const postResult = JSON.parse(textOf(post)) as { download: { method: string; url: string } };
    expect(postResult.download.method).toBe("POST");
    const downloaded = await fetch(postResult.download.url, {
      method: "POST",
      headers: { authorization: `Bearer ${issued.token}`, "content-type": "application/json" },
      body: requestBody,
    });
    expect(Buffer.from(await downloaded.arrayBuffer())).toEqual(Buffer.from(`video:${requestBody}`));

    for (const method of ["PATCH", "DELETE"] as const) {
      const mutation = await client.callTool({
        name: "gitea.call",
        arguments: { path: "/api/v1/media", method, body: { job: "kling-123" } },
      });
      expect(JSON.parse(textOf(mutation))).toMatchObject({
        body: null,
        download: null,
        downloadUnavailable: `method_${method.toLowerCase()}_cannot_be_replayed`,
      });
    }
  });

  it("protège /stream par authentification, scope, allowlist et audite sans secret", async () => {
    const { baseUrl, db, auditRows, mock, plaintext } = await createFixture();
    expect((await fetch(`${baseUrl}/stream/gitea?path=%2Fapi%2Fv1%2Fmedia`)).status).toBe(401);

    const unscoped = await createToken(db, "agent-unscoped", [scopeForToolId("gitea.user.get")]);
    const denied = await fetch(`${baseUrl}/stream/gitea?path=%2Fapi%2Fv1%2Fmedia`, {
      headers: { authorization: `Bearer ${unscoped.token}` },
    });
    expect(denied.status).toBe(403);
    expect(await denied.json()).toEqual({ error: "scope_denied" });
    expect(auditRows.some((row) => row.action === MCP_TOOL_DENIED_ACTION
      && row.tool_id === connectorCallToolId("gitea"))).toBe(true);

    const toolId = connectorCallToolId("gitea");
    const issued = await createToken(db, "agent-stream", [scopeForToolId(toolId)]);
    const requestsBefore = mock.requests.length;
    const forbidden = await fetch(`${baseUrl}/stream/gitea?path=%2Fprivate`, {
      headers: { authorization: `Bearer ${issued.token}` },
    });
    expect(forbidden.status).toBe(403);
    expect(mock.requests).toHaveLength(requestsBefore);

    const missingIssued = await createToken(db, "agent-stream-missing", [scopeForToolId(connectorCallToolId("missing"))]);
    const missing = await fetch(`${baseUrl}/stream/missing?path=%2Fapi%2Fv1%2Fmedia`, {
      headers: { authorization: `Bearer ${missingIssued.token}` },
    });
    expect(missing.status).toBe(403);
    expect(mock.requests).toHaveLength(requestsBefore);

    const streamed = await fetch(`${baseUrl}/stream/gitea?path=%2Fapi%2Fv1%2Fmedia`, {
      headers: { authorization: `Bearer ${issued.token}` },
    });
    expect(streamed.status).toBe(200);
    expect(streamed.headers.get("content-type")).toBe("video/mp4");
    expect(Buffer.from(await streamed.arrayBuffer())).toEqual(Buffer.from([0, 1, 2, 255]));
    expect(auditRows.find((row) => row.action === "proxy.stream"
      && (row.payload as { path?: string }).path === "/private")?.payload)
      .toEqual({ method: "GET", path: "/private", status: 0, refused: "path_not_allowed" });
    expect(auditRows.find((row) => row.action === "proxy.stream"
      && (row.payload as { refused?: string }).refused === "connector_not_allowed")?.payload)
      .toEqual({ method: "GET", path: "/api/v1/media", status: 0, refused: "connector_not_allowed" });
    expect(auditRows.find((row) => row.action === "proxy.stream"
      && (row.payload as { path?: string; status?: number }).path === "/api/v1/media"
      && (row.payload as { status?: number }).status === 200)?.payload)
      .toEqual({ method: "GET", path: "/api/v1/media", status: 200 });
    expect(JSON.stringify(auditRows)).not.toContain(plaintext);
    expect(JSON.stringify(auditRows)).not.toContain(issued.token);
  });

  it("retourne 415/413 et audite les corps POST refusés avant le réseau", async () => {
    const { baseUrl, db, deps, auditRows, mock } = await createFixture();
    const connector = deps.proxy.connectors?.[0];
    if (connector === undefined) throw new Error("missing test connector");
    connector.maxBodyBytes = 16;
    const issued = await createToken(db, "agent-stream-body", [scopeForToolId(connectorCallToolId("gitea"))]);
    const requestsBefore = mock.requests.length;

    const unsupported = await fetch(`${baseUrl}/stream/gitea?path=%2Fapi%2Fv1%2Fmedia`, {
      method: "POST",
      headers: { authorization: `Bearer ${issued.token}`, "content-type": "text/plain" },
      body: "not-json",
    });
    expect(unsupported.status).toBe(415);
    expect(await unsupported.json()).toEqual({ error: "unsupported_media_type" });

    const oversized = await fetch(`${baseUrl}/stream/gitea?path=%2Fapi%2Fv1%2Fmedia`, {
      method: "POST",
      headers: { authorization: `Bearer ${issued.token}`, "content-type": "application/json" },
      body: JSON.stringify({ value: "x".repeat(32) }),
    });
    expect(oversized.status).toBe(413);
    expect(await oversized.json()).toEqual({ error: "request_too_large" });
    expect(mock.requests).toHaveLength(requestsBefore);
    expect(auditRows.filter((row) => row.action === "proxy.stream").map((row) => row.payload))
      .toEqual(expect.arrayContaining([
        expect.objectContaining({ status: 0, refused: "invalid_content_type" }),
        expect.objectContaining({ status: 0, refused: "proxy_request_too_large" }),
      ]));
  });

  it("refuse avant envoi un flux dont content-length dépasse maxBodyBytes", async () => {
    const { baseUrl, db, deps, auditRows } = await createFixture();
    const connector = deps.proxy.connectors?.[0];
    if (connector === undefined) throw new Error("missing test connector");
    connector.maxBodyBytes = 1_024;
    const issued = await createToken(db, "agent-stream-limit", [scopeForToolId(connectorCallToolId("gitea"))]);
    const response = await fetch(`${baseUrl}/stream/gitea?path=%2Fapi%2Fv1%2Flarge-json`, {
      headers: { authorization: `Bearer ${issued.token}` },
    });
    expect(response.status).toBe(502);
    expect(await response.json()).toEqual({ error: "upstream_error" });
    expect(auditRows.find((row) => row.action === "proxy.stream")?.payload)
      .toMatchObject({ status: 0, refused: "proxy_response_too_large" });
  });

  it("interrompt un flux chunked dès que maxBodyBytes est dépassé", async () => {
    const { baseUrl, db, deps, auditRows } = await createFixture();
    const connector = deps.proxy.connectors?.[0];
    if (connector === undefined) throw new Error("missing test connector");
    connector.maxBodyBytes = 1_024;
    const issued = await createToken(db, "agent-stream-chunk-limit", [scopeForToolId(connectorCallToolId("gitea"))]);
    await expect(fetch(`${baseUrl}/stream/gitea?path=%2Fapi%2Fv1%2Fchunked-large`, {
      headers: { authorization: `Bearer ${issued.token}` },
    })).rejects.toThrow();
    expect(auditRows.find((row) => row.action === "proxy.stream")?.payload)
      .toMatchObject({ status: 200, refused: "proxy_response_too_large" });
  });

  it("ferme immédiatement l'upstream quand le client de streaming se déconnecte", async () => {
    const { baseUrl, db, mock, auditRows } = await createFixture();
    const issued = await createToken(db, "agent-stream-abort", [scopeForToolId(connectorCallToolId("gitea"))]);
    const streamUrl = new URL("/stream/gitea?path=%2Fapi%2Fv1%2Fslow-stream", baseUrl);

    await new Promise<void>((resolve, reject) => {
      const request = httpRequest(streamUrl, { headers: { authorization: `Bearer ${issued.token}` } });
      request.on("response", (response) => {
        response.once("data", () => {
          response.destroy();
          resolve();
        });
      });
      request.on("error", reject);
      request.end();
    });
    for (let attempt = 0; attempt < 50 && !mock.closedUrls.includes("/api/v1/slow-stream"); attempt += 1) {
      await new Promise((resolve) => setTimeout(resolve, 10));
    }
    expect(mock.closedUrls).toContain("/api/v1/slow-stream");
    expect(auditRows.find((row) => row.action === "proxy.stream")?.payload)
      .toMatchObject({ path: "/api/v1/slow-stream", refused: "proxy_client_aborted" });
  });

  it("n'ouvre aucune connexion et ne lève aucune exception si le client part pendant le DNS", async () => {
    const { baseUrl, db, deps, auditRows, mock } = await createFixture();
    const connector = deps.proxy.connectors?.[0];
    if (connector === undefined) throw new Error("missing test connector");
    connector.host = "upstream.test";
    deps.proxy.lookup = async () => {
      await new Promise((resolve) => setTimeout(resolve, 300));
      return [{ address: "127.0.0.1", family: 4 }];
    };
    const issued = await createToken(db, "agent-stream-dns-abort", [scopeForToolId(connectorCallToolId("gitea"))]);
    const requestsBefore = mock.requests.length;
    const uncaught: unknown[] = [];
    const onUncaught = (error: unknown): void => { uncaught.push(error); };
    process.on("uncaughtException", onUncaught);
    try {
      await new Promise<void>((resolve) => {
        const request = httpRequest(new URL("/stream/gitea?path=%2Fapi%2Fv1%2Fmedia", baseUrl), {
          headers: { authorization: `Bearer ${issued.token}` },
        });
        request.on("error", () => resolve());
        request.end();
        setTimeout(() => {
          request.destroy();
          resolve();
        }, 80);
      });
      await new Promise((resolve) => setTimeout(resolve, 350));
    } finally {
      process.off("uncaughtException", onUncaught);
    }
    expect(uncaught).toEqual([]);
    expect(mock.requests).toHaveLength(requestsBefore);
    expect(auditRows.find((row) => row.action === "proxy.stream")?.payload)
      .toMatchObject({ path: "/api/v1/media", status: 0, refused: "proxy_client_aborted" });
  });

  it("refuse un body générique supérieur à maxBodyBytes avant le réseau", async () => {
    const { baseUrl, db, auditRows, mock, deps } = await createFixture();
    const connector = deps.proxy.connectors?.[0];
    if (connector === undefined) throw new Error("missing test connector");
    connector.maxBodyBytes = 1_024;
    const toolId = connectorCallToolId("gitea");
    const issued = await createToken(db, "agent-body", [scopeForToolId(toolId)]);
    const client = await connectClient(baseUrl, issued.token);
    const requestsBefore = mock.requests.length;

    const result = await client.callTool({
      name: "gitea.call",
      arguments: { path: "/api/v1/repos/acme/infra/issues", method: "POST", body: "x".repeat(1_025) },
    });

    expect(result.isError).toBe(true);
    expect(textOf(result)).toBe("upstream_error");
    expect(mock.requests).toHaveLength(requestsBefore);
    expect(auditRows.find((row) => row.action === "proxy.call")?.payload)
      .toMatchObject({ status: 0, refused: "proxy_request_too_large" });
  });

  it("ne résout jamais un connecteur inconnu", async () => {
    const { baseUrl, db, mock } = await createFixture();
    const issued = await createToken(db, "agent-inconnu", [scopeForToolId(connectorCallToolId("missing"))]);
    const client = await connectClient(baseUrl, issued.token);
    const requestsBefore = mock.requests.length;

    const result = await client.callTool({ name: "missing.call", arguments: { path: "/api/v1/user" } });
    expect(result.isError).toBe(true);
    expect(textOf(result)).toMatch(/not found|unknown tool/i);
    expect(mock.requests).toHaveLength(requestsBefore);
  });

  it("reflète l'ajout puis le retrait à chaud d'un connecteur dans tools/list", async () => {
    const { baseUrl, db, mock, deps } = await createFixture();
    const issued = await createToken(db, "agent-reload", []);
    const client = await connectClient(baseUrl, issued.token);
    expect((await client.listTools()).tools.map((tool) => tool.name)).not.toContain("obsidian.call");

    const gitea = deps.proxy.connectors?.[0];
    if (gitea === undefined) throw new Error("missing test connector");
    deps.proxy.connectors = [
      gitea,
      {
        id: "obsidian",
        scheme: "http",
        host: "127.0.0.1",
        port: mock.port,
        pathPatterns: ["/vault/"],
        timeoutMs: 1_000,
        maxBodyBytes: 4_096,
        secret: "obsidian-secret",
      },
    ];
    expect((await client.listTools()).tools.map((tool) => tool.name)).toContain("obsidian.call");

    deps.proxy.connectors = [gitea];
    expect((await client.listTools()).tools.map((tool) => tool.name)).not.toContain("obsidian.call");
  });

  it("rejette les arguments invalides (schéma zod : owner requis)", async () => {
    const { baseUrl, db, mock } = await createFixture();
    const issued = await createToken(db, "agent-validation", [scopeForToolId("gitea.repos.get")]);
    const client = await connectClient(baseUrl, issued.token);
    const requestsBefore = mock.requests.length;

    const result = await client.callTool({ name: "gitea.repos.get", arguments: {} });
    expect(result.isError).toBe(true);
    expect(textOf(result)).toContain("-32602");
    expect(mock.requests).toHaveLength(requestsBefore);
  });

  it("refuse un token kes_ bien formé mais inconnu (401 indistinguable, audit mcp.auth_failed)", async () => {
    const { baseUrl, auditRows } = await createFixture();
    const unknownToken = generateToken();

    await connectExpecting401(baseUrl, unknownToken);

    const authFailure = auditRows.find((row) => row.action === MCP_AUTH_FAILED_ACTION);
    expect(authFailure?.actor).toBe("anonymous");
    expect(JSON.stringify(auditRows)).not.toContain(unknownToken);
  });

  it("refuse une requête sans header Authorization (401)", async () => {
    const { baseUrl } = await createFixture();
    await connectExpecting401(baseUrl, null);
  });

  it("refuse un header Authorization mal formé (401)", async () => {
    const { baseUrl } = await createFixture();
    await connectExpecting401(baseUrl, "kes_short");
  });

  it("refuse le dashboard sans provider configuré", async () => {
    const { baseUrl } = await createFixture();
    const response = await fetch(`${baseUrl}/api/dashboard`);
    expect(response.status).toBe(401);
    expect(await response.json()).toEqual({ error: "unauthorized" });
  });
});

describe("operation HTTP execution", () => {
  it("scopes, audits, limits and removes operations dynamically", async () => {
    const { baseUrl, db, deps, mock, auditRows } = await createFixture();
    const connector = deps.proxy.connectors![0]!;
    const read: Operation = { name: "read_user", method: "GET", path: "/api/v1/user", parameters: [] };
    const media: Operation = { ...read, name: "media", path: "/api/v1/media" };
    const outside: Operation = { ...read, name: "outside", path: "/forbidden" };
    connector.operations = [read, media, outside];
    const scopes = connector.operations.map((op) => scopeForToolId(operationTool(connector, op).toolId));
    const issued = await createToken(db, "operations", scopes);
    const client = await connectClient(baseUrl, issued.token);
    expect((await client.listTools()).tools.map((t) => t.name)).toContain("gitea.read_user");
    expect(JSON.parse(textOf(await client.callTool({ name: "gitea.read_user", arguments: {} })))).toEqual({ status: 200, body: { login: "admin", id: 1 } });
    expect(auditRows.some((row) => row.action === MCP_TOOL_CALL_ACTION && row.tool_id === operationTool(connector, read).toolId)).toBe(true);
    const binary: unknown = JSON.parse(textOf(await client.callTool({ name: "gitea.media", arguments: {} })));
    expect(binary).toMatchObject({ body: null, download: null, contentLength: 4 });
    expect((await fetch(`${baseUrl}/stream/gitea?path=/api/v1/media`, { headers: { authorization: `Bearer ${issued.token}` } })).status).toBe(403);
    const before = mock.requests.length;
    expect((await client.callTool({ name: "gitea.outside", arguments: {} })).isError).toBe(true);
    expect(mock.requests).toHaveLength(before);
    const generic = await createToken(db, "generic", [scopeForToolId(connectorCallToolId("gitea"))]);
    const denied = await connectClient(baseUrl, generic.token);
    expect((await denied.listTools()).tools.map((t) => t.name)).not.toContain("gitea.read_user");
    expect((await denied.callTool({ name: "gitea.read_user", arguments: {} })).isError).toBe(true);
    expect(mock.requests).toHaveLength(before);
    expect(auditRows.filter((row) => row.action === MCP_TOOL_DENIED_ACTION && row.actor === generic.id)).toEqual([
      expect.objectContaining({ actor: generic.id, tool_id: operationTool(connector, read).toolId,
        payload: { scope: scopes[0] } }),
    ]);
    connector.operations = [];
    expect((await client.listTools()).tools.map((t) => t.name)).not.toContain("gitea.read_user");
    expect((await client.callTool({ name: "gitea.read_user", arguments: {} })).isError).toBe(true);
    expect(mock.requests).toHaveLength(before);
  });

  it("rejects unknown arguments over MCP before a destructive request", async () => {
    const { baseUrl, db, deps, mock } = await createFixture();
    const connector = deps.proxy.connectors![0]!;
    const op: Operation = { name: "delete_media", method: "DELETE", path: "/api/v1/media",
      parameters: [{ name: "dry_run", in: "query", type: "boolean", required: false }] };
    connector.operations = [op];
    const token = await createToken(db, "delete", [scopeForToolId(operationTool(connector, op).toolId)]);
    const client = await connectClient(baseUrl, token.token);
    const listed = (await client.listTools()).tools.find((tool) => tool.name === "gitea.delete_media");
    expect(listed?.inputSchema.additionalProperties).toBe(false);
    expect((await client.callTool({ name: "gitea.delete_media", arguments: { dryRun: true } })).isError).toBe(true);
    expect(mock.requests).toHaveLength(0);
  });

  it.each(["_def", "_zod"])("publishes and executes a parameter named %s over MCP", async (name) => {
    const { baseUrl, db, deps, mock } = await createFixture();
    const connector = deps.proxy.connectors![0]!;
    const op: Operation = { name: "named_parameter", method: "GET", path: "/api/v1/{" + name + "}",
      parameters: [{ name, in: "path", type: "string", required: true }] };
    connector.operations = [op];
    const token = await createToken(db, "named", [scopeForToolId(operationTool(connector, op).toolId)]);
    const client = await connectClient(baseUrl, token.token);
    const listed = (await client.listTools()).tools.find((tool) => tool.name === "gitea.named_parameter");
    expect(listed?.inputSchema.properties?.[name]).toMatchObject({ type: "string" });
    expect(listed?.inputSchema.required).toContain(name);
    const result = await client.callTool({ name: "gitea.named_parameter", arguments: { [name]: "user" } });
    expect(result.isError).not.toBe(true);
    expect(JSON.parse(textOf(result))).toEqual({ status: 200, body: { login: "admin", id: 1 } });
    expect(mock.requests.map((request) => request.url)).toEqual(["/api/v1/user"]);
  });
});
