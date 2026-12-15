import { describe, expect, it } from "vitest";
import { operationsSchema, operationTool, type Operation } from "../../src/mcp/operations.js";
import type { ConnectorConfig } from "../../src/proxy/allowlist.js";

const op: Operation = { name: "read", method: "GET", path: "/api/{id}", parameters: [
  { name: "id", in: "path", type: "string", required: true },
] };
const connector: ConnectorConfig = { id: "demo", scheme: "http", host: "localhost", port: 3000,
  pathPatterns: ["/api/"], timeoutMs: 1000, maxBodyBytes: 1024, secret: null };

describe("operation contract", () => {
  it("rejects unsafe and extra fields at every level", () => {
    for (const bad of [
      { ...op, extra: true }, { ...op, name: "call" }, { ...op, name: "constructor" },
      ...["/api/../x", "/api//x", "/api/%2e", "/api/x?q=1", "https://evil/x", "/{missing}"].map((path) => ({ ...op, path })),
      ...["body", "__proto__", "constructor", "prototype", "toString"].map((name) => ({ ...op, parameters: [{ ...op.parameters[0], name }] })),
      { ...op, parameters: [{ ...op.parameters[0], required: false }] },
      { ...op, parameters: [...op.parameters, { name: "id", in: "query", type: "string", required: false }] },
      { ...op, body: { required: false, properties: [] } },
      { ...op, parameters: [{ ...op.parameters[0], extra: true }] },
    ]) expect(operationsSchema.safeParse([bad]).success).toBe(false);
    expect(operationsSchema.safeParse(Array(101).fill(op)).success).toBe(false);
    expect(operationsSchema.safeParse([op, op]).success).toBe(false);
    expect(operationsSchema.safeParse([op, { ...op, name: "alias" }]).success).toBe(false);
  });
  it("binds authority to the destination and request, never the display name", () => {
    const tool = operationTool(connector, op);
    expect(operationTool(connector, { ...op, name: "renamed" }).toolId).toBe(tool.toolId);
    for (const changed of [{ ...connector, port: 4000 }, { ...connector, host: "elsewhere" }, { ...connector, id: "other" }])
      expect(operationTool(changed, op).toolId).not.toBe(tool.toolId);
    expect(operationTool(connector, { ...op, method: "DELETE" }).toolId).not.toBe(tool.toolId);
    expect(operationTool(connector, { ...op, path: "/other/{id}" }).toolId).not.toBe(tool.toolId);
  });
  it("builds typed flat inputs and rejects segment injection and unknown bodies", () => {
    const tool = operationTool(connector, { ...op, method: "PUT", parameters: [...op.parameters,
      { name: "search", in: "query", type: "string", required: false }],
    body: { required: true, properties: [{ name: "enabled", type: "boolean", required: true }] } });
    expect(tool.build({ id: "a~b", search: "x&admin=true", body: { enabled: false } })).toEqual({
      method: "PUT", path: "/api/a~b?search=x%26admin%3Dtrue", body: '{"enabled":false}',
    });
    for (const id of ["..", ".", "a/b", "%2f", "a?x=1", "a\\b"]) expect(() => tool.build({ id, body: { enabled: true } })).toThrow();
    expect(() => tool.build({ id: "ok", body: { enabled: true, extra: 1 } })).toThrow();
  });
  it("passes structured body values through and still enforces their outer shape", () => {
    const tool = operationTool(connector, { name: "chat", method: "POST", path: "/api/chat", parameters: [], body: { required: true, properties: [
      { name: "messages", type: "array", required: true }, { name: "input", type: "json", required: true },
      { name: "options", type: "object", required: false },
    ] } });
    const body = { messages: [{ role: "user", content: "Bonjour" }], input: ["a", 1, null], options: { deep: { x: true } } };
    expect(tool.build({ body }).body).toBe(JSON.stringify(body));
    for (const bad of [{ ...body, messages: "x" }, { ...body, options: [] }, { messages: [] }, { ...body, extra: 1 }])
      expect(() => tool.build({ body: bad })).toThrow();
  });
  it("keeps structured types out of path and query parameters", () => {
    for (const type of ["array", "object", "json"])
      expect(operationsSchema.safeParse([{ ...op, parameters: [...op.parameters, { name: "q", in: "query", type, required: false }] }]).success).toBe(false);
  });
});
