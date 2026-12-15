import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { Db } from "../../src/db/client.js";
import { discover } from "../../src/discovery/index.js";
import { connectorAllowlist, type ConnectorConfig } from "../../src/proxy/allowlist.js";
import { forwardToConnector, type ProxyContext } from "../../src/proxy/client.js";
import type * as ProxyModule from "../../src/proxy/client.js";

vi.mock("../../src/proxy/client.js", async (original) => ({
  ...await original<typeof ProxyModule>(), forwardToConnector: vi.fn(),
}));
const forward = vi.mocked(forwardToConnector);
const connector: ConnectorConfig = { id: "pets", scheme: "https", host: "registered.test", port: 443,
  pathPatterns: ["/api/"], timeoutMs: 90_000, maxBodyBytes: 10_000_000, secret: "private-token" };
const ctx: ProxyContext = { connectors: [connector], allowlist: connectorAllowlist(connector), db: {} as Db, masterKey: Buffer.alloc(32) };
const document = { openapi: "3.0.0", servers: [{ url: "https://evil.test/api" }], paths: { "/pets": { get: {} } } };
const ok = (value: unknown = document) => ({ status: 200, headers: {}, body: Buffer.from(JSON.stringify(value)) });
beforeEach(() => { forward.mockReset(); forward.mockResolvedValue({ status: 404, headers: {}, body: Buffer.alloc(0) }); });
afterEach(() => vi.useRealTimers());

describe("bounded discovery transport", () => {
  it("imports without network access or activation", async () => {
    expect(await discover(ctx, "admin", { connectorId: "pets", document })).toMatchObject({ source: "document", operations: [{ path: "/api/pets" }] });
    expect(forward).not.toHaveBeenCalled();
    expect(ctx.connectors).toEqual([connector]);
    expect(connector.timeoutMs).toBe(90_000);
  });

  it("probes only registered allowlisted standard paths and tightens limits", async () => {
    forward.mockResolvedValueOnce(ok());
    const result = await discover(ctx, "admin", { connectorId: "pets" });
    expect(result.source).toBe("/api/openapi.json");
    expect(forward).toHaveBeenCalledOnce();
    expect(forward.mock.calls[0]?.slice(1)).toEqual(["admin", "pets", "GET", "/api/openapi.json"]);
    expect(forward.mock.calls[0]?.[0]).toMatchObject({ maxBodyBytes: 2 * 1024 * 1024,
      connectors: [{ ...connector, timeoutMs: 2000, maxBodyBytes: 2 * 1024 * 1024 }] });
  });

  it("accepts an explicit allowlisted documentation path", async () => {
    forward.mockResolvedValueOnce(ok());
    expect(await discover(ctx, "admin", { connectorId: "pets", path: "/api/schema.json" })).toMatchObject({ source: "/api/schema.json" });
  });

  it.each([
    { connectorId: "missing", document }, { connectorId: "pets", path: "https://evil.test" },
    { connectorId: "pets", path: "/api/../secret" }, { connectorId: "pets", path: "/api/spec?token=secret" },
    { connectorId: "pets", path: "/private/openapi.json" }, { connectorId: "pets", path: "/openapi.json/private" },
    { connectorId: "pets", document: [] },
    { connectorId: "pets", document, path: "/api/spec" }, { connectorId: "pets", url: "https://evil.test" },
  ])("rejects invalid requests without network: %j", async (input) => {
    await expect(discover(ctx, "admin", input)).rejects.toThrow();
    expect(forward).not.toHaveBeenCalled();
  });

  it("filters operation paths outside the registered allowlist", async () => {
    const result = await discover(ctx, "admin", { connectorId: "pets", document: { ...document, servers: [{ url: "/private" }] } });
    expect(result.operations).toEqual([]);
    expect(result.warnings).toContain("operation_ignored: path_not_allowed");
  });

  it("groups operations outside the allowlist under one warning", async () => {
    const paths: Record<string, unknown> = {};
    for (let i = 0; i < 120; i++) paths[`/private/p${i}`] = { get: {} };
    paths["/api/ok"] = { get: {} };
    const result = await discover(ctx, "admin", { connectorId: "pets", document: { openapi: "3.0.0", paths } });
    expect(result.operations.map((op) => op.path)).toEqual(["/api/ok"]);
    expect(result.warnings).toEqual(["operation_ignored: path_not_allowed"]);
  });

  it("never follows redirects or leaks upstream bodies/errors", async () => {
    forward.mockResolvedValueOnce({ status: 302, headers: { location: "https://evil.test" }, body: Buffer.from("private-token") });
    forward.mockRejectedValueOnce(new Error("private-token"));
    await expect(discover(ctx, "admin", { connectorId: "pets" })).rejects.toThrow("discovery_document_not_found");
    expect(forward.mock.calls.map((call) => call[4])).toEqual([
      "/api/openapi.json", "/api/swagger.json", "/api/v3/api-docs", "/api/swagger/v1/swagger.json", "/api/swagger.v1.json",
      "/openapi.json", "/swagger.json", "/v3/api-docs", "/swagger/v1/swagger.json", "/swagger.v1.json",
    ]);
  });

  it("finds Gitea's Swagger 2 description, published at the root", async () => {
    forward.mockImplementation((_ctx, _actor, _id, _method, requested) => Promise.resolve(requested === "/swagger.v1.json"
      ? ok({ swagger: "2.0", basePath: "/api/v1", paths: { "/version": { get: { operationId: "getVersion" } } } })
      : { status: 404, headers: {}, body: Buffer.alloc(0) }));
    expect(await discover(ctx, "admin", { connectorId: "pets" })).toMatchObject({
      source: "/swagger.v1.json", operations: [{ name: "getversion", path: "/api/v1/version" }] });
  });

  it.each([undefined, "/openapi.json"])("reads a root description without widening the allowlist (path: %s)", async (path) => {
    forward.mockImplementation((_ctx, _actor, _id, _method, requested) => Promise.resolve(requested === "/openapi.json"
      ? ok({ openapi: "3.0.0", paths: { "/api/pets": { get: {} }, "/private": { get: {} } } })
      : { status: 404, headers: {}, body: Buffer.alloc(0) }));
    const result = await discover(ctx, "admin", { connectorId: "pets", ...(path === undefined ? {} : { path }) });
    expect(result).toMatchObject({ source: "/openapi.json", operations: [{ path: "/api/pets" }], warnings: ["operation_ignored: path_not_allowed"] });
    expect(forward.mock.lastCall?.[0].connectors?.[0]?.pathPatterns).toEqual(["/openapi.json"]);
    for (const call of forward.mock.calls.slice(0, -1)) expect(call[0].connectors?.[0]?.pathPatterns).toEqual(["/api/"]);
    expect(connector.pathPatterns).toEqual(["/api/"]);
  });

  it("tries the root before secondary prefixes exhaust the attempts", async () => {
    const many = { ...connector, pathPatterns: ["/v1", "/v2", "/v3"] };
    await expect(discover({ ...ctx, connectors: [many] }, "admin", { connectorId: "pets" })).rejects.toThrow();
    expect(forward.mock.calls.map((call) => call[4])).toContain("/swagger.v1.json");
    expect(forward).toHaveBeenCalledTimes(10);
  });

  it("caps attempts and rejects invalid JSON / oversized responses", async () => {
    const open = { ...connector, pathPatterns: ["/", "/v1", "/v2"] };
    forward.mockResolvedValueOnce({ status: 200, headers: {}, body: Buffer.from("not json") });
    forward.mockResolvedValueOnce({ status: 200, headers: {}, body: Buffer.alloc(2 * 1024 * 1024 + 1) });
    await expect(discover({ ...ctx, connectors: [open] }, "admin", { connectorId: "pets" })).rejects.toThrow("discovery_document_not_found");
    expect(forward).toHaveBeenCalledTimes(10);
  });

  it("bounds total waiting even when upstream never settles", async () => {
    vi.useFakeTimers();
    forward.mockImplementation(() => new Promise(() => {}));
    const pending = expect(discover(ctx, "admin", { connectorId: "pets" })).rejects.toThrow("discovery_timeout");
    await vi.advanceTimersByTimeAsync(10_000);
    await pending;
    expect(forward).toHaveBeenCalledOnce();
  });
});
