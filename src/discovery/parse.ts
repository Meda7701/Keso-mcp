export type Scalar = "string" | "integer" | "number" | "boolean";
/** Structured values keep their outer shape only; "json" is any JSON value (union, untyped). */
export type BodyType = Scalar | "array" | "object" | "json";
export interface Operation {
  name: string;
  method: "GET" | "POST" | "PUT" | "PATCH" | "DELETE";
  path: string;
  parameters: Array<{ name: string; in: "path" | "query"; type: Scalar; required: boolean }>;
  body?: { required: boolean; properties: Array<{ name: string; type: BodyType; required: boolean }> };
}
export interface DiscoveryResult {
  source: string;
  title: string;
  version: string;
  operations: Operation[];
  warnings: string[];
}
export const MAX_DOCUMENT_BYTES = 2 * 1024 * 1024;
const MAX_EXAMINED = 1000;
const combinators = ["allOf", "anyOf", "oneOf", "not", "if", "then", "else"];
const methods = ["get", "post", "put", "patch", "delete"] as const;
const forbidden = new Set([...Object.getOwnPropertyNames(Object.prototype), "prototype"]);
export function record(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}
function fail(reason: string): never { throw new Error(reason); }
function requiredFlag(value: unknown): boolean {
  if (value !== undefined && typeof value !== "boolean") fail("invalid_required_flag");
  return value === true;
}
function fieldName(value: unknown, parameter = false): value is string {
  return typeof value === "string" && /^[A-Za-z_][A-Za-z0-9_.-]{0,63}$/.test(value)
    && !forbidden.has(value) && (!parameter || value !== "body");
}
export function validPath(path: string, templates = true): boolean {
  if (!path.startsWith("/") || path.length > 2048) return false;
  return path.slice(1).split("/").every((segment, index, all) => {
    if (segment === "") return index === all.length - 1;
    if (segment === "." || segment === "..") return false;
    if (/^[A-Za-z0-9._~-]+$/.test(segment)) return true;
    return templates && segment.startsWith("{") && segment.endsWith("}") && fieldName(segment.slice(1, -1), true);
  });
}

/** Bound even unused extensions before traversing references; never recurse on input. */
function checkComplexity(document: unknown): void {
  const pending: Array<[unknown, number]> = [[document, 0]];
  const seen = new Set<object>();
  let nodes = 0;
  while (pending.length) {
    const [value, depth] = pending.pop()!;
    if (++nodes > 100_000 || depth > 40) fail("document_too_complex");
    if (typeof value !== "object" || value === null) continue;
    if (seen.has(value)) fail("document_too_complex");
    seen.add(value);
    for (const child of Object.values(value)) pending.push([child, depth + 1]);
  }
  if (Buffer.byteLength(JSON.stringify(document)) > MAX_DOCUMENT_BYTES) fail("document_too_large");
}

/** Output contains only structured identifiers/types, never descriptions or instructions. */
export function parseDocument(document: unknown, source = "document", pathAllowed?: (path: string) => boolean): DiscoveryResult {
  checkComplexity(document);
  if (!record(document) || !(document.swagger === "2.0" ||
    (typeof document.openapi === "string" && /^3\.\d+\.\d+(?:[-+].*)?$/.test(document.openapi)))) {
    fail("unsupported_document");
  }
  const swagger = document.swagger === "2.0";
  const result: DiscoveryResult = { source, title: "", version: "", operations: [], warnings: [] };
  const warn = (message: string): void => { if (result.warnings.length < MAX_EXAMINED) result.warnings.push(message); };
  const text = (value: unknown): string => typeof value === "string"
    ? [...value].filter((char) => char.charCodeAt(0) >= 32 && char.charCodeAt(0) !== 127).join("").slice(0, 200) : "";
  if (record(document.info)) {
    result.title = text(document.info.title);
    result.version = text(document.info.version);
  }
  let resolutions = 0;
  const resolve = (input: unknown): Record<string, unknown> => {
    let value = input;
    const visited = new Set<string>();
    while (record(value) && value.$ref !== undefined) {
      if (++resolutions > 5000) fail("reference_limit");
      const ref = value.$ref;
      if (typeof ref !== "string" || !ref.startsWith("#/") || ref.length > 512) fail("unsupported_reference");
      if (visited.has(ref) || visited.size >= 16) fail("cyclic_reference");
      // Sibling constraints cannot safely be discarded (notably OpenAPI 3.1).
      if (Object.keys(value).some((key) => !["$ref", "description", "summary"].includes(key))) fail("reference_siblings");
      visited.add(ref);
      value = document;
      for (const raw of ref.slice(2).split("/")) {
        if (/~(?![01])/.test(raw)) fail("invalid_reference");
        const key = raw.replace(/~1/g, "/").replace(/~0/g, "~");
        if (forbidden.has(key) || !record(value) || !Object.hasOwn(value, key)) fail("invalid_reference");
        value = value[key];
      }
    }
    if (!record(value)) fail("invalid_object");
    return value;
  };
  const schema = (input: unknown): Record<string, unknown> => {
    const value = resolve(input);
    if (combinators.some((key) => key in value) || value.nullable === true) fail("unsupported_schema");
    return value;
  };
  const scalar = (input: unknown): Scalar => {
    const value = schema(input);
    if (typeof value.type !== "string" || !["string", "integer", "number", "boolean"].includes(value.type)) fail("unsupported_type");
    if (value.format === "binary" || value.format === "byte") fail("unsupported_type");
    return value.type as Scalar;
  };
  /** The service validates nested content; null is simply not offered for typed values. */
  const bodyType = (value: Record<string, unknown>): BodyType => {
    if (value.format === "binary") fail("unsupported_type");
    if (combinators.some((key) => key in value) || value.type === undefined) return "json";
    const types = (Array.isArray(value.type) ? value.type as unknown[] : [value.type]).filter((item) => item !== "null");
    if (types.length !== 1) return "json";
    const [type] = types;
    if (typeof type !== "string" || !["string", "integer", "number", "boolean", "array", "object"].includes(type)) fail("unsupported_type");
    return type as BodyType;
  };
  /** Flatten a JSON body: one object, or an allOf made only of plain objects. */
  const bodyObject = (input: unknown): { properties: Array<[string, unknown]>; required: string[] } => {
    const root = resolve(input);
    let parts = [root];
    if (root.allOf !== undefined) {
      if (!Array.isArray(root.allOf) || root.allOf.length === 0 || root.allOf.length > 10
        || Object.keys(root).some((key) => !["allOf", "type", "title", "description", "example"].includes(key))) fail("unsupported_schema");
      parts = root.allOf.map(resolve);
    }
    const properties = new Map<string, unknown>();
    const required = new Set<string>();
    for (const part of parts) {
      const value = schema(part);
      if (value.type !== "object" || (value.properties !== undefined && !record(value.properties))
        || (value.additionalProperties !== undefined && value.additionalProperties !== false)
        || value.patternProperties !== undefined) fail("unsupported_body_schema");
      for (const [name, property] of Object.entries(value.properties ?? {})) properties.set(name, property);
      const names = value.required ?? [];
      if (!Array.isArray(names) || names.some((name) => typeof name !== "string")) fail("invalid_required_properties");
      for (const name of names as string[]) required.add(name);
    }
    if (properties.size > 50) fail("property_limit");
    if ([...required].some((name) => !properties.has(name))) fail("invalid_required_properties");
    return { properties: [...properties], required: [...required] };
  };
  const prefix = (servers: unknown): string => {
    if (!Array.isArray(servers)) fail("invalid_servers");
    if (servers.length === 0) return "";
    if (servers.length > 1) warn("multiple_servers_first_used");
    const first: unknown = servers[0];
    if (!record(first) || typeof first.url !== "string") fail("invalid_server");
    if (/[?#\\]/.test(first.url)) fail("unsupported_server_path");
    // Extract the raw path before URL normalisation; never use server authority.
    const raw = first.url.replace(/^https?:\/\/[^/]+(?=\/|$)/, "");
    const path = raw === "" ? "/" : raw;
    if (!validPath(path, false)) fail("unsupported_server_path");
    return path === "/" ? "" : path.replace(/\/$/, "");
  };
  const rootPrefix = swagger ? (() => {
    const base = document.basePath ?? "/";
    if (typeof base !== "string" || !validPath(base, false)) fail("invalid_base_path");
    return base === "/" ? "" : base.replace(/\/$/, "");
  })() : document.servers === undefined ? "" : prefix(document.servers);
  if (!record(document.paths)) fail("invalid_paths");
  const names = new Set(["call", ...forbidden]);
  const operationKeys = new Set<string>();
  let warnedPathNotAllowed = false;
  let examined = 0;
  outer: for (const [path, rawItem] of Object.entries(document.paths)) {
    if (path.startsWith("x-")) continue;
    let item: Record<string, unknown>;
    try { item = resolve(rawItem); } catch { warn("path_item_ignored: unsupported_reference"); continue; }
    for (const method of methods) {
      if (!Object.hasOwn(item, method)) continue;
      // Everything is offered; only the selection is capped (operationsSchema, 100).
      if (++examined > MAX_EXAMINED) { warn("operation_limit"); break outer; }
      try {
        const op = resolve(item[method]);
        const base = swagger ? rootPrefix : op.servers !== undefined ? prefix(op.servers)
          : item.servers !== undefined ? prefix(item.servers) : rootPrefix;
        if (!validPath(path) || !validPath(base + path)) fail("invalid_operation_path");
        if (pathAllowed && !pathAllowed(base + path)) {
          if (!warnedPathNotAllowed) warn("operation_ignored: path_not_allowed");
          warnedPathNotAllowed = true;
          continue;
        }
        const operationKey = `${method}:${base + path}`;
        if (operationKeys.has(operationKey)) { warn("duplicate_operation"); continue; }
        const operation: Operation = { name: "", method: method.toUpperCase() as Operation["method"], path: base + path, parameters: [] };
        const merged = new Map<string, Record<string, unknown>>();
        for (const list of [item.parameters, op.parameters]) {
          if (list === undefined) continue;
          if (!Array.isArray(list) || list.length > 51) fail("parameter_limit");
          const local = new Set<string>();
          for (const rawParameter of list) {
            const parameter = resolve(rawParameter);
            const key = `${String(parameter.in)}:${String(parameter.name)}`;
            if (local.has(key)) fail("duplicate_parameter");
            local.add(key);
            merged.set(key, parameter);
          }
        }
        let bodySchema: unknown;
        let bodyRequired = false;
        const used = new Set<string>();
        for (const parameter of merged.values()) {
          if (swagger && parameter.in === "body") {
            if (bodySchema !== undefined) fail("multiple_bodies");
            bodySchema = parameter.schema;
            if (bodySchema === undefined) fail("invalid_body");
            bodyRequired = requiredFlag(parameter.required);
            continue;
          }
          // Keso never forwards caller headers or cookies: only optional ones can be left out.
          if ((parameter.in === "header" || parameter.in === "cookie") && !requiredFlag(parameter.required)) continue;
          if (parameter.in !== "path" && parameter.in !== "query") fail("unsupported_parameter_location");
          if (!fieldName(parameter.name, true) || used.has(parameter.name)) fail("invalid_parameter_name");
          if (parameter.in === "path" && parameter.required !== true) fail("optional_path_parameter");
          if (parameter.content !== undefined || parameter.allowReserved === true
            || (parameter.style !== undefined && parameter.style !== (parameter.in === "path" ? "simple" : "form"))) fail("unsupported_parameter_encoding");
          used.add(parameter.name);
          operation.parameters.push({ name: parameter.name, in: parameter.in,
            type: scalar(swagger ? parameter : parameter.schema), required: requiredFlag(parameter.required) });
        }
        if (operation.parameters.length > 50) fail("parameter_limit");
        const placeholders = [...operation.path.matchAll(/\{([^}]+)\}/g)].map((match) => match[1]!);
        const pathParams = operation.parameters.filter((parameter) => parameter.in === "path");
        if (new Set(placeholders).size !== placeholders.length || placeholders.length !== pathParams.length
          || placeholders.some((name) => !pathParams.some((parameter) => parameter.name === name))) fail("path_parameter_mismatch");
        if (!swagger && op.requestBody !== undefined) {
          const body = resolve(op.requestBody);
          if (!record(body.content) || !record(body.content["application/json"])) fail("unsupported_body_media_type");
          bodySchema = body.content["application/json"].schema;
          if (bodySchema === undefined) fail("invalid_body");
          bodyRequired = requiredFlag(body.required);
        }
        if (bodySchema !== undefined) {
          if (!["post", "put", "patch"].includes(method)) fail("unsupported_body_method");
          if (swagger) {
            const consumes = op.consumes ?? document.consumes;
            if (!Array.isArray(consumes) || !consumes.includes("application/json")) fail("unsupported_body_media_type");
          }
          const { properties, required } = bodyObject(bodySchema);
          operation.body = { required: bodyRequired, properties: properties.map(([name, value]) => {
            if (!fieldName(name)) fail("invalid_property_name");
            const property = resolve(value);
            if (property.readOnly === true) fail("unsupported_readonly_property");
            return { name, type: bodyType(property), required: required.includes(name) };
          }) };
        }
        const rawName = typeof op.operationId === "string" ? op.operationId : `${method}_${operation.path}`;
        let slug = rawName.toLowerCase().replace(/[^a-z0-9]+/g, "_").replace(/^_+|_+$/g, "");
        if (!/^[a-z]/.test(slug)) slug = `${method}_${slug}`;
        slug = slug.slice(0, 48);
        let name = slug;
        for (let suffix = 2; names.has(name); suffix++) name = `${slug.slice(0, 48 - String(suffix).length - 1)}_${suffix}`;
        names.add(name);
        operation.name = name;
        operationKeys.add(operationKey);
        result.operations.push(operation);
      } catch (error) {
        // Never echo arbitrary spec text (including paths) in diagnostics or logs.
        warn(`operation_${examined}_ignored: ${error instanceof Error ? error.message : "invalid_operation"}`);
      }
    }
    if (["head", "options", "trace"].some((method) => Object.hasOwn(item, method))) warn("unsupported_http_method");
  }
  return result;
}
