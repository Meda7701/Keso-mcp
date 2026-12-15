import { createServer, type IncomingHttpHeaders } from "node:http";
import type { Socket } from "node:net";
import { randomBytes } from "node:crypto";
import { afterEach, describe, expect, it } from "vitest";
import type { Db, DbClient } from "../../src/db/client.js";
import { GITEA_SECRET_CONTEXT, encryptSecret } from "../../src/security/crypto.js";
import {
  AllowlistViolationError,
  loadProxyAllowlist,
  resolveTargetUrl,
  type ConnectorConfig,
  type ProxyAllowlist,
} from "../../src/proxy/allowlist.js";
import {
  ProxyError,
  forward,
  forwardToConnector,
  targetHostHeader,
  type ProxyContext,
} from "../../src/proxy/client.js";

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
  close: () => Promise<void>;
}

async function startMockGitea(): Promise<MockGitea> {
  const requests: RecordedRequest[] = [];
  const sockets = new Set<Socket>();
  let port = 0;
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
      if (url === "/api/v1/version") {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ version: "1.22.0" }));
      } else if (url === "/api/v1/repos" && req.method === "POST") {
        res.writeHead(201, { "content-type": "application/json" });
        res.end(JSON.stringify({ created: true, received: recorded.body }));
      } else if (url === "/api/v1/notfound") {
        res.writeHead(404, { "content-type": "application/json" });
        res.end(JSON.stringify({ message: "Not Found" }));
      } else if (url === "/api/v1/redirect-external") {
        res.writeHead(302, { location: "http://169.254.169.254/latest/meta-data/" });
        res.end();
      } else if (url === "/api/v1/redirect-internal") {
        res.writeHead(302, { location: `http://127.0.0.1:${port}/api/v1/version` });
        res.end();
      } else if (url === "/api/v1/hang") {
        // ne répond jamais (test de timeout)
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
  port = address.port;
  return {
    port,
    requests,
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
/* Base en mémoire : table config (secret chiffré) + audit_log      */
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

function createProxyDb(encryptedToken: string | null): { db: Db; auditRows: AuditRow[] } {
  const auditRows: AuditRow[] = [];
  let nextId = 1;
  const client: DbClient = {
    query: <Row>(text: string, params?: unknown[]): Promise<Row[]> => {
      if (text.includes("pg_advisory_xact_lock")) {
        return Promise.resolve([]);
      }
      if (text.startsWith("SELECT value FROM config")) {
        const rows =
          encryptedToken === null ? [] : [{ value: { encrypted: encryptedToken } }];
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
          id: String(nextId++),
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
  return { db, auditRows };
}

/* --------------------------------------------------------------- */

interface Fixture {
  ctx: ProxyContext;
  allowlist: ProxyAllowlist;
  auditRows: AuditRow[];
  masterKey: Buffer;
  plaintext: string;
  mock: MockGitea;
}

const mocks: MockGitea[] = [];

afterEach(async () => {
  while (mocks.length > 0) {
    const mock = mocks.pop();
    if (mock !== undefined) {
      await mock.close();
    }
  }
});

async function createFixture(env: NodeJS.ProcessEnv = {}): Promise<Fixture> {
  const mock = await startMockGitea();
  mocks.push(mock);
  const masterKey = randomBytes(32);
  const plaintext = "gitea-secret-token-xyz";
  const encrypted = encryptSecret(plaintext, masterKey, GITEA_SECRET_CONTEXT);
  const { db, auditRows } = createProxyDb(encrypted);
  const allowlist = loadProxyAllowlist({
    KESO_GITEA_HOST: "127.0.0.1",
    KESO_GITEA_PORT: String(mock.port),
    ...env,
  });
  const ctx: ProxyContext = { allowlist, db, masterKey };
  return { ctx, allowlist, auditRows, masterKey, plaintext, mock };
}

describe("forward (client proxy signé)", () => {
  it.each([
    ["https", 443, "api.venice.ai"],
    ["https", 8443, "api.venice.ai:8443"],
    ["http", 80, "api.venice.ai"],
  ] as const)(
    "construit Host sans port vide pour %s:%i",
    (scheme, port, expectedHost) => {
      const allowlist: ProxyAllowlist = {
        scheme,
        host: "api.venice.ai",
        port,
        pathPatterns: [/^\/api\//],
        timeoutMs: 1000,
        maxBodyBytes: 4096,
      };

      const target = resolveTargetUrl(allowlist, "/api/models");

      expect(targetHostHeader(target)).toBe(expectedHost);
    },
  );

  it("sélectionne la cible et envoie l'auth Bearer ou Basic du connecteur demandé", async () => {
    const { ctx, mock } = await createFixture();
    const connectors: ConnectorConfig[] = [
      {
        id: "gitea", scheme: "http", host: "127.0.0.1", port: mock.port,
        pathPatterns: ["/api/v1/"], timeoutMs: 1000, maxBodyBytes: 4096,
        secret: "gitea-runtime",
      },
      {
        id: "n8n", scheme: "http", host: "127.0.0.1", port: mock.port,
        pathPatterns: ["/webhook/"], timeoutMs: 1000, maxBodyBytes: 4096,
        authType: "basic", username: "n8n-service", secret: "n8n-runtime",
      },
    ];
    ctx.connectors = connectors;

    const response = await forwardToConnector(ctx, "token-connector", "n8n", "POST", "/webhook/run", "{}");
    expect(response.status).toBe(404);
    expect(mock.requests[0]?.headers.authorization).toBe(`Basic ${Buffer.from("n8n-service:n8n-runtime").toString("base64")}`);
    expect(mock.requests[0]?.url).toBe("/webhook/run");
    await expect(forwardToConnector(ctx, "token-connector", "gitea", "GET", "/api/v1/version")).resolves.toMatchObject({ status: 200 });
    expect(mock.requests[1]?.headers.authorization).toBe("Bearer gitea-runtime");
    await expect(forwardToConnector(ctx, "token-connector", "n8n", "GET", "/api/v1/version")).rejects.toThrow(AllowlistViolationError);
    await expect(forwardToConnector(ctx, "token-connector", "missing", "GET", "/webhook/run")).rejects.toThrow(AllowlistViolationError);
    expect(mock.requests).toHaveLength(2);
  });

  it("injecte un en-tête Basic login:mot de passe pour un connecteur basic", async () => {
    const { ctx, auditRows, mock } = await createFixture();
    ctx.connectors = [
      {
        id: "gitea", scheme: "http", host: "127.0.0.1", port: mock.port,
        pathPatterns: ["/api/v1/"], timeoutMs: 1000, maxBodyBytes: 4096, secret: "gitea-runtime",
      },
      {
        id: "n8n", scheme: "http", host: "127.0.0.1", port: mock.port,
        pathPatterns: ["/webhook/"], timeoutMs: 1000, maxBodyBytes: 4096,
        authType: "basic", username: "robot", secret: "pässword:1",
      },
    ];

    await forwardToConnector(ctx, "token-basic", "n8n", "GET", "/webhook/run");
    await forwardToConnector(ctx, "token-basic", "gitea", "GET", "/api/v1/version");

    expect(mock.requests[0]?.headers.authorization).toBe(`Basic ${Buffer.from("robot:pässword:1", "utf8").toString("base64")}`);
    expect(mock.requests[1]?.headers.authorization).toBe("Bearer gitea-runtime");
    expect(JSON.stringify(auditRows)).not.toContain("pässword");
  });

  it("transfère un GET vers Gitea avec le secret déchiffré injecté et audite l'appel", async () => {
    const { ctx, auditRows, plaintext, mock } = await createFixture();

    const response = await forward(ctx, "token-42", "GET", "/api/v1/version");

    expect(response.status).toBe(200);
    expect(JSON.parse(response.body.toString("utf8"))).toEqual({ version: "1.22.0" });

    expect(mock.requests).toHaveLength(1);
    const sent = mock.requests[0];
    if (sent === undefined) {
      throw new Error("no request recorded");
    }
    expect(sent.method).toBe("GET");
    expect(sent.url).toBe("/api/v1/version");
    expect(sent.headers.authorization).toBe(`token ${plaintext}`);
    expect(sent.headers.host).toBe(`127.0.0.1:${mock.port}`);

    expect(auditRows).toHaveLength(1);
    const entry = auditRows[0];
    if (entry === undefined) {
      throw new Error("no audit entry");
    }
    expect(entry.actor).toBe("token-42");
    expect(entry.action).toBe("proxy.call");
    expect(entry.tool_id).toBeNull();
    expect(entry.payload).toEqual({ method: "GET", path: "/api/v1/version", status: 200 });
    // Aucun secret dans l'audit.
    expect(JSON.stringify(entry.payload)).not.toContain(plaintext);
  });

  it("transfère un POST avec corps et audite le statut 201", async () => {
    const { ctx, auditRows, mock } = await createFixture();
    const payload = JSON.stringify({ name: "infra" });

    const response = await forward(ctx, "token-7", "POST", "/api/v1/repos", payload);

    expect(response.status).toBe(201);
    const sent = mock.requests[0];
    if (sent === undefined) {
      throw new Error("no request recorded");
    }
    expect(sent.method).toBe("POST");
    expect(sent.body).toBe(payload);
    expect(sent.headers["content-type"]).toBe("application/json");
    expect(sent.headers["content-length"]).toBe(String(Buffer.byteLength(payload)));
    expect(auditRows[0]?.payload).toEqual({ method: "POST", path: "/api/v1/repos", status: 201 });
  });

  it("refuse un chemin hors allowlist avant tout appel réseau et audite le refus", async () => {
    const { ctx, auditRows, mock } = await createFixture();

    await expect(forward(ctx, "token-42", "GET", "/admin/hooks")).rejects.toThrow(AllowlistViolationError);

    expect(mock.requests).toHaveLength(0);
    expect(auditRows).toHaveLength(1);
    expect(auditRows[0]?.payload).toEqual({
      method: "GET",
      path: "/admin/hooks",
      status: 0,
      refused: "path_not_allowed",
    });
  });

  it("refuse une méthode inconnue", async () => {
    const { ctx, mock } = await createFixture();
    await expect(forward(ctx, "token-42", "TRACE", "/api/v1/version")).rejects.toThrow(ProxyError);
    expect(mock.requests).toHaveLength(0);
  });

  it("retourne la réponse d'erreur Gitea (statut + corps) et l'audite", async () => {
    const { ctx, auditRows } = await createFixture();

    const response = await forward(ctx, "token-42", "GET", "/api/v1/notfound");

    expect(response.status).toBe(404);
    expect(JSON.parse(response.body.toString("utf8"))).toEqual({ message: "Not Found" });
    expect(auditRows[0]?.payload).toEqual({ method: "GET", path: "/api/v1/notfound", status: 404 });
  });

  it("ne suit jamais une redirection externe : refus + audit du 302", async () => {
    const { ctx, auditRows, mock } = await createFixture();

    await expect(forward(ctx, "token-42", "GET", "/api/v1/redirect-external")).rejects.toThrow(
      AllowlistViolationError,
    );

    // Une seule requête (la redirection elle-même) : jamais de seconde vers 169.254.169.254.
    expect(mock.requests).toHaveLength(1);
    expect(auditRows[0]?.payload).toEqual({
      method: "GET",
      path: "/api/v1/redirect-external",
      status: 302,
      refused: "host",
    });
  });

  it("ne suit pas une redirection interne (réponse 3xx renvoyée telle quelle)", async () => {
    const { ctx, mock } = await createFixture();

    const response = await forward(ctx, "token-42", "GET", "/api/v1/redirect-internal");

    expect(response.status).toBe(302);
    expect(response.headers.location).toBe(`http://127.0.0.1:${mock.port}/api/v1/version`);
    expect(mock.requests).toHaveLength(1);
  });

  it("se connecte à l'adresse DNS épinglée de la cible allowlistée (rebinding exclu)", async () => {
    const mock = await startMockGitea();
    mocks.push(mock);
    const masterKey = randomBytes(32);
    const plaintext = "gitea-secret-token-xyz";
    const { db, auditRows } = createProxyDb(encryptSecret(plaintext, masterKey, GITEA_SECRET_CONTEXT));
    const allowlist = loadProxyAllowlist({
      KESO_GITEA_HOST: "gitea.homelab.test",
      KESO_GITEA_PORT: String(mock.port),
    });
    const ctx: ProxyContext = {
      allowlist,
      db,
      masterKey,
      lookup: (hostname: string) => {
        expect(hostname).toBe("gitea.homelab.test");
        return Promise.resolve([{ address: "127.0.0.1", family: 4 }]);
      },
    };

    const response = await forward(ctx, "token-9", "GET", "/api/v1/version");

    expect(response.status).toBe(200);
    const sent = mock.requests[0];
    if (sent === undefined) {
      throw new Error("no request recorded");
    }
    // Connexion à l'IP épinglée, en-tête Host sur la cible d'origine.
    expect(sent.headers.host).toBe(`gitea.homelab.test:${mock.port}`);
    expect(sent.headers.authorization).toBe(`token ${plaintext}`);
    expect(auditRows[0]?.payload).toEqual({ method: "GET", path: "/api/v1/version", status: 200 });
  });

  it("échoue proprement si la résolution DNS de la cible échoue (aucun appel réseau)", async () => {
    const mock = await startMockGitea();
    mocks.push(mock);
    const masterKey = randomBytes(32);
    const { db, auditRows } = createProxyDb(
      encryptSecret("gitea-secret-token-xyz", masterKey, GITEA_SECRET_CONTEXT),
    );
    const allowlist = loadProxyAllowlist({
      KESO_GITEA_HOST: "gitea.homelab.test",
      KESO_GITEA_PORT: String(mock.port),
    });
    const ctx: ProxyContext = {
      allowlist,
      db,
      masterKey,
      lookup: () => Promise.reject(new Error("ENOTFOUND gitea.homelab.test")),
    };

    await expect(forward(ctx, "token-9", "GET", "/api/v1/version")).rejects.toThrow(
      AllowlistViolationError,
    );

    expect(mock.requests).toHaveLength(0);
    expect(auditRows[0]?.payload).toEqual({
      method: "GET",
      path: "/api/v1/version",
      status: 0,
      refused: "dns",
    });
  });

  it("échoue proprement si le secret Gitea n'est pas configuré en base", async () => {
    const mock = await startMockGitea();
    mocks.push(mock);
    const { db, auditRows } = createProxyDb(null);
    const allowlist = loadProxyAllowlist({
      KESO_GITEA_HOST: "127.0.0.1",
      KESO_GITEA_PORT: String(mock.port),
    });
    const ctx: ProxyContext = { allowlist, db, masterKey: randomBytes(32) };

    await expect(forward(ctx, "token-1", "GET", "/api/v1/version")).rejects.toThrow(
      /gitea_token_not_configured/,
    );
    expect(mock.requests).toHaveLength(0);
    expect(auditRows[0]?.payload).toMatchObject({ status: 0, refused: "gitea_token_not_configured" });
  });

  it("échoue proprement si le secret ne peut pas être déchiffré (mauvaise clé maître)", async () => {
    const mock = await startMockGitea();
    mocks.push(mock);
    const { db } = createProxyDb(encryptSecret("secret", randomBytes(32), GITEA_SECRET_CONTEXT));
    const allowlist = loadProxyAllowlist({
      KESO_GITEA_HOST: "127.0.0.1",
      KESO_GITEA_PORT: String(mock.port),
    });
    const ctx: ProxyContext = { allowlist, db, masterKey: randomBytes(32) };

    await expect(forward(ctx, "token-1", "GET", "/api/v1/version")).rejects.toThrow(
      /gitea_token_unavailable/,
    );
    expect(mock.requests).toHaveLength(0);
  });

  it("applique le timeout configuré et audite l'échec", async () => {
    const { ctx, auditRows, mock } = await createFixture({ KESO_PROXY_TIMEOUT_MS: "100" });

    await expect(forward(ctx, "token-42", "GET", "/api/v1/hang")).rejects.toThrow(/proxy_timeout/);

    expect(mock.requests).toHaveLength(1);
    expect(auditRows[0]?.payload).toEqual({
      method: "GET",
      path: "/api/v1/hang",
      status: 0,
      refused: "proxy_timeout",
    });
  });
});
