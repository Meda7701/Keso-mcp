import { createHash } from "node:crypto";
import { z } from "zod";
import type { ConnectorConfig } from "../proxy/allowlist.js";

const safeName = z.string().regex(/^[A-Za-z_][A-Za-z0-9_.-]{0,63}$/)
  .refine((name) => !(name in Object.prototype) && name !== "prototype");
const scalarType = z.enum(["string", "integer", "number", "boolean"]);
const bodyType = z.enum([...scalarType.options, "array", "object", "json"]);
const property = z.object({ name: safeName, type: bodyType, required: z.boolean() }).strict();
const parameter = property.extend({ type: scalarType, in: z.enum(["path", "query"]) }).strict()
  .refine((p) => p.name !== "body" && (p.in !== "path" || p.required));
export const operationSchema = z.object({
  name: z.string().regex(/^[a-z][a-z0-9_]{0,47}$/).refine((name) => name !== "call" && !(name in Object.prototype) && name !== "prototype"),
  method: z.enum(["GET", "POST", "PUT", "PATCH", "DELETE"]),
  path: z.string().max(4096),
  parameters: z.array(parameter).max(50),
  body: z.object({ required: z.boolean(), properties: z.array(property).max(50) }).strict().optional(),
}).strict().superRefine((op, ctx) => {
  const fail = () => ctx.addIssue({ code: "custom", message: "invalid operation" });
  const parts = op.path.split("/").slice(1);
  if (!op.path.startsWith("/") || parts.some((s, i) =>
    !(s === "" && i === parts.length - 1) &&
    (!/^(?:[A-Za-z0-9._~-]+|\{[A-Za-z_][A-Za-z0-9_.-]{0,63}\})$/.test(s) || s === "." || s === ".."))) fail();
  const placeholders = parts.filter((s) => s.startsWith("{")).map((s) => s.slice(1, -1));
  const paths = op.parameters.filter((p) => p.in === "path").map((p) => p.name);
  if (new Set(op.parameters.map((p) => p.name)).size !== op.parameters.length ||
    placeholders.some((p) => !paths.includes(p)) || paths.some((p) => !placeholders.includes(p))) fail();
  if (op.body && (!["POST", "PUT", "PATCH"].includes(op.method) ||
    new Set(op.body.properties.map((p) => p.name)).size !== op.body.properties.length)) fail();
});
export type Operation = z.infer<typeof operationSchema>;
// Two aliases of the same request must not masquerade as independently scoped tools.
export const operationsSchema = z.array(operationSchema).max(100).refine((ops) =>
  new Set(ops.map((op) => op.name)).size === ops.length &&
  new Set(ops.map((op) => JSON.stringify([op.method, op.path]))).size === ops.length,
"duplicate operation");

const list = z.array(z.unknown());
const dictionary = z.record(z.string(), z.unknown());

/** Nested content is left to the service; the request size stays bounded by the connector. */
function valueSchema(type: z.infer<typeof bodyType>): z.ZodType {
  switch (type) {
    case "array": return list;
    case "object": return dictionary;
    case "json": return z.union([z.string(), z.number(), z.boolean(), z.null(), list, dictionary]);
    case "string": return z.string().max(65536);
    case "integer": return z.number().int();
    case "number": return z.number().finite();
    case "boolean": return z.boolean();
  }
}

export function operationTool(connector: ConnectorConfig, operation: Operation) {
  const op = operationSchema.parse(operation);
  // Length-delimited JSON identity, full digest; names never carry authority.
  const identity = JSON.stringify([connector.id, connector.scheme, connector.host.toLowerCase(), connector.port,
    connector.authType ?? "bearer", connector.username ?? null, op.method, op.path]);
  const toolId = `operation.${createHash("sha256").update(identity).digest("hex")}`;
  const inputSchema: Record<string, z.ZodType> = {};
  for (const p of op.parameters) {
    let schema = valueSchema(p.type);
    if (p.in === "path") schema = schema.refine((value) => /^[A-Za-z0-9._~-]+$/.test(String(value)) && value !== "." && value !== "..");
    inputSchema[p.name] = p.required ? schema : schema.optional();
  }
  if (op.body) {
    const shape: Record<string, z.ZodType> = {};
    for (const p of op.body.properties) shape[p.name] = p.required ? valueSchema(p.type) : valueSchema(p.type).optional();
    const body = z.object(shape).strict();
    inputSchema.body = op.body.required ? body : body.optional();
  }
  return { name: `${connector.id}.${op.name}`, toolId, connectorId: connector.id,
    description: `${op.method} ${op.path}`, inputSchema,
    build(args: unknown) {
      const values = z.object(inputSchema).strict().parse(args);
      let path = op.path;
      const query = new URLSearchParams();
      for (const p of op.parameters) {
        const value = values[p.name];
        if (value === undefined) continue;
        if (typeof value !== "string" && typeof value !== "number" && typeof value !== "boolean") throw new Error("invalid parameter");
        if (p.in === "path") path = path.split(`{${p.name}}`).join(String(value));
        else query.set(p.name, String(value));
      }
      const search = query.toString();
      return { method: op.method, path: path + (search ? `?${search}` : ""),
        ...(values.body !== undefined ? { body: JSON.stringify(values.body) } : {}) };
    },
  };
}

export function connectorOperationTools(connector: ConnectorConfig) {
  return operationsSchema.parse(connector.operations ?? []).map((op) => operationTool(connector, op));
}
