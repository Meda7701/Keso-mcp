import { describe, expect, it } from "vitest";
import { parseDocument } from "../../src/discovery/parse.js";

describe("discovery parser edge cases", () => {
  it("never emits reserved or prototype names", () => {
    const result = parseDocument({ openapi: "3.0.0", paths: {
      "/a": { get: { operationId: "constructor" } },
      "/b": { get: { operationId: "prototype" } },
      "/c": { get: { operationId: "call" } },
    } });
    const names = result.operations.map((op) => op.name);
    expect(names).toEqual(["constructor_2", "prototype_2", "call_2"]);
    for (const name of names) {
      expect(name).toMatch(/^[a-z][a-z0-9_]{0,47}$/);
      expect(Object.getOwnPropertyNames(Object.prototype)).not.toContain(name);
    }
  });

  it("drops duplicate method+final path across servers levels", () => {
    const result = parseDocument({ openapi: "3.0.0", servers: [{ url: "/x" }], paths: {
      "/a": { get: {} },
      "/x/a": { servers: [{ url: "/" }], get: {} },
    } });
    expect(result.operations.map((op) => [op.method, op.path, op.name])).toEqual([["GET", "/x/a", "get_x_a"]]);
    expect(result.warnings).toContain("duplicate_operation");
  });

  it("treats empty servers as root", () => {
    const result = parseDocument({ openapi: "3.0.0", servers: [], paths: { "/a": { get: {} } } });
    expect(result.operations.map((op) => op.path)).toEqual(["/a"]);
  });
});
