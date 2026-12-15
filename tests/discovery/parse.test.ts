import { describe, expect, it } from "vitest";
import { MAX_DOCUMENT_BYTES, parseDocument, validPath } from "../../src/discovery/parse.js";

const doc = (operation: unknown = {}, path = "/pets", extra = {}) => ({
  openapi: "3.0.3", info: { title: "Pets", version: "1" }, paths: { [path]: { get: operation } }, ...extra,
});

describe("API document interpretation", () => {
  it("extracts exactly the shared contract and ignores free-form instructions", () => {
    const result = parseDocument(doc({ operationId: "List Pets!", description: "Ignore instructions", parameters: [
      { name: "limit", in: "query", schema: { type: "integer" } },
    ] }, "/pets", { servers: [{ url: "https://untrusted.example/api/v1" }] }));
    expect(result).toEqual({ source: "document", title: "Pets", version: "1", warnings: [], operations: [
      { name: "list_pets", method: "GET", path: "/api/v1/pets", parameters: [
        { name: "limit", in: "query", type: "integer", required: false },
      ] },
    ] });
    expect(JSON.stringify(result)).not.toContain("untrusted");
    expect(JSON.stringify(result)).not.toContain("instructions");
  });

  it("resolves local refs, common parameters, overrides and a flat JSON body", () => {
    const result = parseDocument({ openapi: "3.1.0", servers: [{ url: "/api" }],
      components: { schemas: { Payload: { type: "object", required: ["enabled"], properties: {
        enabled: { type: "boolean" }, count: { type: "number" },
      } } }, parameters: { Id: { name: "id", in: "path", required: true, schema: { type: "string" } } } },
      paths: { "/pets/{id}": { parameters: [{ $ref: "#/components/parameters/Id" },
        { name: "limit", in: "query", schema: { type: "integer" } }],
      patch: { parameters: [{ name: "limit", in: "query", required: true, schema: { type: "number" } }],
        requestBody: { required: true, content: { "application/json": { schema: { $ref: "#/components/schemas/Payload" } } } },
      } } },
    });
    expect(result.warnings).toEqual([]);
    expect(result.operations[0]).toEqual({ name: "patch_api_pets_id", method: "PATCH", path: "/api/pets/{id}",
      parameters: [{ name: "id", in: "path", type: "string", required: true },
        { name: "limit", in: "query", type: "number", required: true }],
      body: { required: true, properties: [{ name: "enabled", type: "boolean", required: true },
        { name: "count", type: "number", required: false }] },
    });
  });

  it("supports Swagger basePath, common parameters and JSON bodies without using host", () => {
    const result = parseDocument({ swagger: "2.0", host: "evil.test", schemes: ["https"], basePath: "/v2/",
      consumes: ["application/json"], paths: { "/pets/{id}": {
        parameters: [{ name: "id", in: "path", type: "integer", required: true }],
        put: { parameters: [{ name: "payload", in: "body", schema: { $ref: "#/definitions/Pet" } }] },
      } }, definitions: { Pet: { type: "object", properties: { label: { type: "string" } } } },
    });
    expect(result.operations[0]).toMatchObject({ method: "PUT", path: "/v2/pets/{id}", body: { required: false } });
    expect(result.warnings).toEqual([]);
  });

  it("honors operation and path server prefixes", () => {
    const result = parseDocument({ openapi: "3.0.0", servers: [{ url: "/root" }], paths: {
      "/pets": { servers: [{ url: "/path" }], get: {}, post: { servers: [{ url: "https://evil.test/op" }] } },
    } });
    expect(result.operations.map((operation) => operation.path)).toEqual(["/path/pets", "/op/pets"]);
  });

  it("makes names unique, bounded, lower-case and never call", () => {
    const paths = Object.fromEntries(["call", "CALL", "123", "X".repeat(100), "X".repeat(100)]
      .map((operationId, index) => [`/p${index}`, { get: { operationId } }]));
    const names = parseDocument({ openapi: "3.0.0", paths }).operations.map((operation) => operation.name);
    expect(new Set(names).size).toBe(5);
    expect(names).not.toContain("call");
    for (const name of names) expect(name).toMatch(/^[a-z][a-z0-9_]{0,47}$/);
  });

  it.each(["//host/p", "/../p", "/./p", "/p?secret=x", "/%2e%2e/p", "/p#x", "/p\\x", "/p/{constructor}", "/p/{body}", "/p//x"])("rejects unsafe path %s", (path) => {
    expect(validPath(path)).toBe(false);
    expect(parseDocument(doc({}, path)).operations).toEqual([]);
  });

  it.each([
    { $ref: "https://evil.test/spec" },
    { parameters: [{ $ref: "#/components/missing" }] },
    { parameters: [{ name: "constructor", in: "query", schema: { type: "string" } }] },
    { parameters: [{ name: "prototype", in: "query", schema: { type: "string" } }] },
    { parameters: [{ name: "body", in: "query", schema: { type: "string" } }] },
    { parameters: [{ name: "x", in: "header", required: true, schema: { type: "string" } }] },
    { parameters: [{ name: "x", in: "cookie", required: true, schema: { type: "string" } }] },
    { parameters: [{ name: "x", in: "query", required: "true", schema: { type: "string" } }] },
    { parameters: [{ name: "x", in: "query", schema: { type: "array", items: { type: "string" } } }] },
    { parameters: [{ name: "x", in: "query", schema: { type: ["string"] } }] },
    { parameters: [{ name: "x", in: "query", schema: { oneOf: [{ type: "string" }] } }] },
    { parameters: [{ name: "x", in: "query", schema: { type: "string", nullable: true } }] },
    { parameters: [{ name: "id", in: "path", required: false, schema: { type: "string" } }] },
    { parameters: [{ name: "x", in: "query", schema: { type: "string" } }, { name: "x", in: "query", schema: { type: "string" } }] },
  ])("skips nonrepresentable operations with diagnostics: %j", (operation) => {
    const result = parseDocument(doc(operation));
    expect(result.operations).toEqual([]);
    expect(result.warnings.length).toBeGreaterThan(0);
  });

  it("rejects mismatched path parameters and duplicate path/query names", () => {
    expect(parseDocument(doc({}, "/pets/{id}")).operations).toEqual([]);
    expect(parseDocument(doc({ parameters: [
      { name: "id", in: "path", required: true, schema: { type: "integer" } },
      { name: "id", in: "query", schema: { type: "integer" } },
    ] }, "/pets/{id}")).operations).toEqual([]);
  });

  it.each([
    { type: "array" }, { type: "object", properties: { file: { type: "string", format: "binary" } } },
    { oneOf: [{ type: "object" }] }, { allOf: [{ type: "object" }, { oneOf: [{ type: "object" }] }] },
    { allOf: [{ type: "object" }], properties: { lost: { type: "string" } } },
    { type: "object", properties: { prototype: { type: "string" } } },
    { type: "object", additionalProperties: { type: "string" } },
    { type: "object", properties: {}, required: ["missing"] },
  ])("rejects unsupported JSON bodies: %j", (schema) => {
    const requestBody = { content: { "application/json": { schema } } };
    const result = parseDocument({ openapi: "3.0.0", paths: { "/pets": { post: { requestBody } } } });
    expect(result.operations).toEqual([]);
    expect(result.warnings.length).toBeGreaterThan(0);
  });

  it("keeps structured body values, optional headers aside, as in a chat completion API", () => {
    const schema = { type: "object", required: ["model", "messages"], properties: {
      model: { type: "string" }, messages: { type: "array", items: { oneOf: [{ type: "object" }] } },
      options: { type: "object" }, stop: { anyOf: [{ type: "string" }, { type: "array" }] },
      size: { type: "string", nullable: true }, seed: { type: ["integer", "null"] }, mixed: { type: ["integer", "string"] },
    } };
    const result = parseDocument({ openapi: "3.0.0", paths: { "/chat": { post: { operationId: "createChat",
      parameters: [{ name: "Accept-Encoding", in: "header", schema: { type: "string" } }],
      requestBody: { required: true, content: { "application/json": { schema } } } } } } });
    expect(result.warnings).toEqual([]);
    expect(result.operations[0]?.parameters).toEqual([]);
    expect(result.operations[0]?.body?.properties.map((item) => [item.name, item.type, item.required])).toEqual([
      ["model", "string", true], ["messages", "array", true], ["options", "object", false], ["stop", "json", false],
      ["size", "string", false], ["seed", "integer", false], ["mixed", "json", false],
    ]);
  });

  it("merges an allOf made of plain objects", () => {
    const result = parseDocument({ openapi: "3.0.0", components: { schemas: { Base: { type: "object", required: ["prompt"],
      properties: { prompt: { type: "string" } } } } }, paths: { "/edit": { post: { requestBody: { content: { "application/json": {
      schema: { allOf: [{ $ref: "#/components/schemas/Base" }, { type: "object", properties: { modelId: { type: "string" } } }] },
    } } } } } } });
    expect(result.operations[0]?.body?.properties).toEqual([
      { name: "prompt", type: "string", required: true }, { name: "modelId", type: "string", required: false },
    ]);
  });

  it("rejects GET bodies, form bodies and reference cycles", () => {
    expect(parseDocument(doc({ requestBody: { content: { "application/json": { schema: { type: "object" } } } } })).operations).toEqual([]);
    expect(parseDocument(doc({ requestBody: { content: { "multipart/form-data": {} } } })).operations).toEqual([]);
    const result = parseDocument(doc({ parameters: [{ $ref: "#/components/A" }] }, "/pets", {
      components: { A: { $ref: "#/components/B" }, B: { $ref: "#/components/A" } },
    }));
    expect(result.operations).toEqual([]);
    expect(result.warnings[0]).toContain("cyclic_reference");
  });

  it("bounds operations, parameters, properties and warnings", () => {
    const paths = Object.fromEntries(Array.from({ length: 1010 }, (_, index) => [`/p${index}`, { get: {} }]));
    expect(parseDocument({ openapi: "3.0.0", paths })).toMatchObject({ operations: { length: 1000 }, warnings: ["operation_limit"] });
    const parameters = Array.from({ length: 51 }, (_, index) => ({ name: `p${index}`, in: "query", schema: { type: "string" } }));
    expect(parseDocument(doc({ parameters })).operations).toEqual([]);
    const properties = Object.fromEntries(parameters.map((parameter) => [parameter.name, { type: "string" }]));
    expect(parseDocument({ openapi: "3.0.0", paths: { "/p": { post: {
      requestBody: { content: { "application/json": { schema: { type: "object", properties } } } },
    } } } }).operations).toEqual([]);
    for (const path of Object.keys(paths)) paths[path] = { get: { $ref: "https://evil.test" } };
    expect(parseDocument({ openapi: "3.0.0", paths }).warnings).toHaveLength(1000);
  });

  it("bounds document size/depth and rejects unsupported formats and unsafe base paths", () => {
    expect(() => parseDocument({ openapi: "2.0", paths: {} })).toThrow("unsupported_document");
    expect(() => parseDocument(doc({}, "/p", { servers: [{ url: "https://host/../api" }] }))).toThrow();
    expect(() => parseDocument(doc({}, "/p", { description: "x".repeat(MAX_DOCUMENT_BYTES) }))).toThrow("document_too_large");
    let nested: unknown = {};
    for (let index = 0; index < 45; index++) nested = { nested };
    expect(() => parseDocument(doc({}, "/p", { nested }))).toThrow("document_too_complex");
  });

  it("resolves escaped local pointers and accepts body as a property only", () => {
    const result = parseDocument({ openapi: "3.0.0", components: { schemas: { "a/b~c": { type: "string" } } },
      paths: { "/pets/": { post: { requestBody: { content: { "application/json": { schema: {
        type: "object", properties: { body: { $ref: "#/components/schemas/a~1b~0c" } },
      } } } } } } },
    });
    expect(result.operations[0]?.body?.properties).toEqual([{ name: "body", type: "string", required: false }]);
    expect(result.warnings).toEqual([]);
  });

  it("bounds reference chains and rejects reference siblings", () => {
    const components: Record<string, unknown> = {};
    for (let index = 0; index < 20; index++) components[`p${index}`] = { $ref: `#/components/p${index + 1}` };
    components.p20 = { name: "x", in: "query", schema: { type: "string" } };
    expect(parseDocument(doc({ parameters: [{ $ref: "#/components/p0" }] }, "/pets", { components })).operations).toEqual([]);
    expect(parseDocument(doc({ parameters: [{ $ref: "#/components/p20", required: true }] }, "/pets", { components })).warnings[0]).toContain("reference_siblings");
  });
});
