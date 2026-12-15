import type { Server } from "node:http";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { Db } from "../../src/db/client.js";
import { connectorAllowlist, type ConnectorConfig } from "../../src/proxy/allowlist.js";
import { append } from "../../src/security/audit.js";
import type * as AuditModule from "../../src/security/audit.js";
import { createKesoServer } from "../../src/server/http.js";

vi.mock("../../src/security/audit.js", async (original) => ({
  ...await original<typeof AuditModule>(), append: vi.fn().mockResolvedValue(undefined),
}));
const servers: Server[] = [];
afterEach(async () => {
  vi.clearAllMocks();
  await Promise.all(servers.splice(0).map((server) => new Promise<void>((resolve) => server.close(() => resolve()))));
});
async function fixture() {
  const connector: ConnectorConfig = { id: "pets", scheme: "https", host: "no-network.invalid", port: 443,
    pathPatterns: ["/api/"], timeoutMs: 1000, maxBodyBytes: 3_000_000, secret: "connector-secret" };
  const query = vi.fn().mockRejectedValue(new Error("No database writes expected"));
  const db = { query } as unknown as Db;
  const server = createKesoServer({ db,
    proxy: { db, masterKey: Buffer.alloc(32), connectors: [connector], allowlist: connectorAllowlist(connector) },
    dashboardAuth: { authenticate: (request) => Promise.resolve(request.headers["x-session"] === undefined ? null : {
      name: "tester", provider: "test", roles: request.headers["x-session"] === "admin" ? ["admin"] : [],
    }) },
  });
  servers.push(server);
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  if (!address || typeof address === "string") throw new Error("missing address");
  return { url: `http://127.0.0.1:${address.port}/api/connectors/discover`, query };
}
const input = { connectorId: "pets", document: { openapi: "3.0.0", info: { title: "private-document-text" },
  paths: { "/api/pets": { get: {} } } } };

describe("admin discovery endpoint", () => {
  it("requires a dashboard session, not a bearer token", async () => {
    const { url } = await fixture();
    const response = await fetch(url, { method: "POST", headers: { authorization: "Bearer kes_not_a_session" }, body: JSON.stringify(input) });
    expect(response.status).toBe(401);
  });
  it("refuses non-admin sessions before parsing the body", async () => {
    const { url } = await fixture();
    const response = await fetch(url, { method: "POST", headers: { "x-session": "user" }, body: "not-json" });
    expect(response.status).toBe(403);
    expect(await response.json()).toEqual({ error: "forbidden" });
  });
  it("returns the discovery contract for admins without writing config or secrets to audit", async () => {
    const { url, query } = await fixture();
    const response = await fetch(url, { method: "POST", headers: { "x-session": "admin" }, body: JSON.stringify(input) });
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({ source: "document", title: "private-document-text", version: "", warnings: [],
      operations: [{ name: "get_api_pets", method: "GET", path: "/api/pets", parameters: [] }] });
    expect(query).not.toHaveBeenCalled();
    const audit = JSON.stringify(vi.mocked(append).mock.calls.map((call) => call.slice(1)));
    expect(audit).not.toContain("private-document-text");
    expect(audit).not.toContain("connector-secret");
  });
  it.each([
    ["{", 400, "invalid_json"],
    [JSON.stringify({ ...input, connectorId: "missing" }), 404, "connector_not_found"],
    [JSON.stringify({ ...input, document: { swagger: "1" } }), 400, "invalid_discovery_document"],
    [JSON.stringify({ connectorId: "pets", path: "/secret" }), 403, "discovery_path_not_allowed"],
    [JSON.stringify({ ...input, document: { description: "x".repeat(2 * 1024 * 1024) } }), 413, "body_too_large"],
  ])("returns a clean error (case %#)", async (body, status, error) => {
    const { url } = await fixture();
    const response = await fetch(url, { method: "POST", headers: { "x-session": "admin" }, body: String(body) });
    expect(response.status).toBe(status);
    expect(await response.json()).toEqual({ error });
  });
});
