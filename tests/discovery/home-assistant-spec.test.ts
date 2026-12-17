import { readFileSync } from "node:fs";
import { expect, it } from "vitest";
import { parseDocument } from "../../src/discovery/parse.js";
import { connectorOperationTools } from "../../src/mcp/operations.js";

it("discovers all 39 Home Assistant bridge operations without warnings and builds MCP tools", () => {
  const file = new URL("../../integrations/home-assistant/openapi.json", import.meta.url);
  const doc: unknown = JSON.parse(readFileSync(file, "utf8"));
  const pathAllowed = (path: string) => path === "/openapi.json" || path.startsWith("/api/v1/");
  const result = parseDocument(doc, "homeassistant", pathAllowed);
  expect(result.warnings).toEqual([]);
  expect(result.operations).toHaveLength(39);

  const tools = connectorOperationTools({
    id: "homeassistant",
    scheme: "http",
    host: "127.0.0.1",
    port: 8767,
    pathPatterns: ["/api/v1/"],
    timeoutMs: 30000,
    maxBodyBytes: 1048576,
    secret: null,
    operations: result.operations,
  });
  expect(tools).toHaveLength(39);
});
