import type { ZodRawShapeCompat } from "@modelcontextprotocol/sdk/server/zod-compat.js";
import { z } from "zod";
import { connectorOperationTools, type operationTool } from "./operations.js";
import type { ConnectorConfig } from "../proxy/allowlist.js";

/**
 * Registre des outils MCP exposés par Keso.
 *
 * Chaque outil possède un `tool_id` IMMUABLE : il ne change jamais, il est
 * indépendant du libellé affiché et il sert de scope (`tool:<tool_id>`) dans
 * `api_tokens.scopes`. Le nom MCP public est distinct et résolu explicitement
 * vers ce tool_id, sans ambiguïté.
 *
 * Ce module est la source unique pour le dashboard : tool_id, description,
 * scope requis et schéma d'entrée zod. Tous les outils viennent des
 * connecteurs configurés : `<id>.call` (tool_id `connector.<id>.call`) et un
 * outil par opération cochée (tool_id `operation.<empreinte>`). Aucun service
 * n'est intégré au code.
 */

export const TOOL_SCOPE_PREFIX = "tool:";

/** Scope exigé pour appeler un outil : `tool:<tool_id immuable>`. */
export function scopeForToolId(toolId: string): string {
  return `${TOOL_SCOPE_PREFIX}${toolId}`;
}

export type ToolRawShape = ZodRawShapeCompat;

export interface ToolDefinition<Shape extends ToolRawShape = ToolRawShape> {
  /** Identifiant immuable de l'outil, utilisé pour le scope et l'audit. */
  readonly toolId: string;
  readonly description: string;
  /** Schéma d'entrée zod (raw shape) exposé à tools/list et au dashboard. */
  readonly inputSchema: Shape;
}

export type ConnectorCallMethod = "GET" | "POST" | "PATCH" | "DELETE";

export const connectorCallInputSchema = {
  path: z.string().min(1).startsWith("/"),
  method: z.enum(["GET", "POST", "PATCH", "DELETE"]).default("GET"),
  body: z.union([z.record(z.string(), z.unknown()), z.string()]).optional(),
} satisfies ToolRawShape;

export interface ConnectorCallToolDefinition extends ToolDefinition<typeof connectorCallInputSchema> {
  readonly name: string;
  readonly connectorId: string;
}

/** tool_id stable d'un connecteur, indépendant de son libellé MCP. */
export function connectorCallToolId(connectorId: string): string {
  return `connector.${connectorId}.call`;
}

/** Définition MCP générique dérivée de la configuration effective. */
export function connectorCallTool(connector: Pick<ConnectorConfig, "id">): ConnectorCallToolDefinition {
  return {
    name: `${connector.id}.call`,
    toolId: connectorCallToolId(connector.id),
    connectorId: connector.id,
    description: `Appelle un chemin autorisé du connecteur ${connector.id}.`,
    inputSchema: connectorCallInputSchema,
  };
}

/**
 * Résout un nom d'outil MCP vers sa définition. Retourne undefined pour un
 * nom inconnu : aucun outil n'est jamais résolu par défaut.
 */
export function findToolDefinition(
  name: string,
  connectors: readonly ConnectorConfig[] = [],
): ConnectorCallToolDefinition | ReturnType<typeof operationTool> | undefined {
  const connector = connectors.find((candidate) => `${candidate.id}.call` === name);
  return connector === undefined ? connectors.flatMap(connectorOperationTools).find((tool) => tool.name === name) : connectorCallTool(connector);
}

export interface ToolCatalogEntry {
  name: string;
  toolId: string;
  description: string;
  /** Scope requis dans api_tokens.scopes : `tool:<tool_id>`. */
  requiredScope: string;
  inputSchema: ToolRawShape;
}

/**
 * Catalogue complet des outils (tool_id → description, scope requis, schéma),
 * source unique consommée par le dashboard.
 */
export function listToolCatalog(connectors: readonly ConnectorConfig[] = []): ToolCatalogEntry[] {
  const tools: readonly ToolDefinition[] = [
    ...connectors.map(connectorCallTool),
    ...connectors.flatMap(connectorOperationTools),
  ];
  return tools.map((tool) => ({
    name: "name" in tool ? String(tool.name) : tool.toolId,
    toolId: tool.toolId,
    description: tool.description,
    requiredScope: scopeForToolId(tool.toolId),
    inputSchema: tool.inputSchema,
  }));
}
