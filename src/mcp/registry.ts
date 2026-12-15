import type { ZodRawShapeCompat } from "@modelcontextprotocol/sdk/server/zod-compat.js";
import { z } from "zod";
import { connectorOperationTools, type operationTool } from "./operations.js";
import type { ConnectorConfig } from "../proxy/allowlist.js";

/**
 * Registre des outils MCP exposés par Keso.
 *
 * Chaque outil possède un `tool_id` IMMUABLE : il ne change jamais, il est
 * indépendant du libellé affiché et il sert de scope (`tool:<tool_id>`) dans
 * `api_tokens.scopes`. Les outils historiques gardent ce même identifiant
 * comme nom MCP ; les outils génériques ont un nom public distinct résolu
 * explicitement vers leur tool_id, sans ambiguïté.
 *
 * Ce module est la source unique pour le dashboard : tool_id, description,
 * scope requis et schéma d'entrée zod. Les outils génériques de connecteur
 * ont un nom MCP lisible (`<id>.call`) distinct de leur tool_id immuable
 * (`connector.<id>.call`).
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

/* ------------------------------------------------------------------ */
/* Schémas d'entrée zod (paramètres transmis limités à une liste connue) */
/* ------------------------------------------------------------------ */

/** Segment de chemin Gitea (owner, repo) : charset restreint, jamais `.`/`..`. */
const PATH_SEGMENT_PATTERN = /^[A-Za-z0-9_.-]+$/;

function nameSchema(label: string) {
  return z
    .string()
    .min(1)
    .max(255)
    .regex(PATH_SEGMENT_PATTERN, `invalid ${label}`)
    .refine((value) => value !== "." && value !== "..", `invalid ${label}`);
}

const ownerSchema = nameSchema("owner");
const repoSchema = nameSchema("repo");
const indexSchema = z.number().int().min(1);
const pageSchema = z.number().int().min(1).max(1000).optional();
const limitSchema = z.number().int().min(1).max(50).optional();
const stateSchema = z.enum(["open", "closed", "all"]).optional();
const titleSchema = z.string().min(1).max(255);
const issueBodySchema = z.string().max(65_536).optional();
const commentBodySchema = z.string().min(1).max(65_536);

/* ------------------------------------------------------------------ */
/* Définitions des outils Gitea (tool_id immuables)                    */
/* ------------------------------------------------------------------ */

export const giteaUserGetTool = {
  toolId: "gitea.user.get",
  description: "Lit le profil de l'utilisateur Gitea authentifié par le secret du serveur.",
  inputSchema: {},
} satisfies ToolDefinition;

export const giteaOrgsListTool = {
  toolId: "gitea.orgs.list",
  description: "Liste les organisations de l'utilisateur Gitea authentifié.",
  inputSchema: { page: pageSchema, limit: limitSchema },
} satisfies ToolDefinition;

export const giteaReposListTool = {
  toolId: "gitea.repos.list",
  description: "Liste les dépôts de l'utilisateur Gitea authentifié.",
  inputSchema: { page: pageSchema, limit: limitSchema },
} satisfies ToolDefinition;

export const giteaReposGetTool = {
  toolId: "gitea.repos.get",
  description: "Lit les métadonnées d'un dépôt Gitea (owner, repo).",
  inputSchema: { owner: ownerSchema, repo: repoSchema },
} satisfies ToolDefinition;

export const giteaBranchesListTool = {
  toolId: "gitea.branches.list",
  description: "Liste les branches d'un dépôt Gitea (owner, repo).",
  inputSchema: { owner: ownerSchema, repo: repoSchema, page: pageSchema, limit: limitSchema },
} satisfies ToolDefinition;

export const giteaIssuesListTool = {
  toolId: "gitea.issues.list",
  description: "Liste les issues d'un dépôt Gitea (owner, repo, state, pagination).",
  inputSchema: {
    owner: ownerSchema,
    repo: repoSchema,
    state: stateSchema,
    page: pageSchema,
    limit: limitSchema,
  },
} satisfies ToolDefinition;

export const giteaIssuesCreateTool = {
  toolId: "gitea.issues.create",
  description: "Crée une issue dans un dépôt Gitea (owner, repo, title, body optionnel).",
  inputSchema: { owner: ownerSchema, repo: repoSchema, title: titleSchema, body: issueBodySchema },
} satisfies ToolDefinition;

export const giteaIssuesCommentTool = {
  toolId: "gitea.issues.comment",
  description: "Ajoute un commentaire à une issue Gitea (owner, repo, index, body).",
  inputSchema: { owner: ownerSchema, repo: repoSchema, index: indexSchema, body: commentBodySchema },
} satisfies ToolDefinition;

export const giteaPrsListTool = {
  toolId: "gitea.prs.list",
  description: "Liste les pull requests d'un dépôt Gitea (owner, repo, state, pagination).",
  inputSchema: {
    owner: ownerSchema,
    repo: repoSchema,
    state: stateSchema,
    page: pageSchema,
    limit: limitSchema,
  },
} satisfies ToolDefinition;

export const giteaPrsGetTool = {
  toolId: "gitea.prs.get",
  description: "Lit une pull request Gitea (owner, repo, index).",
  inputSchema: { owner: ownerSchema, repo: repoSchema, index: indexSchema },
} satisfies ToolDefinition;

/** Tous les outils Gitea, dans un ordre stable. */
export const GITEA_TOOLS = [
  giteaUserGetTool,
  giteaOrgsListTool,
  giteaReposListTool,
  giteaReposGetTool,
  giteaBranchesListTool,
  giteaIssuesListTool,
  giteaIssuesCreateTool,
  giteaIssuesCommentTool,
  giteaPrsListTool,
  giteaPrsGetTool,
] as const;

export type GiteaToolDefinition = (typeof GITEA_TOOLS)[number];

/** tool_id immuables de tous les outils Gitea. */
export const GITEA_TOOL_IDS: readonly string[] = GITEA_TOOLS.map((tool) => tool.toolId);

const TOOLS_BY_ID = new Map<string, GiteaToolDefinition>(
  GITEA_TOOLS.map((tool) => [tool.toolId, tool]),
);

/**
 * Résout un nom d'outil MCP vers sa définition. Retourne undefined pour un
 * nom inconnu : aucun outil n'est jamais résolu par défaut.
 */
export function findToolDefinition(
  name: string,
  connectors: readonly ConnectorConfig[] = [],
): GiteaToolDefinition | ConnectorCallToolDefinition | ReturnType<typeof operationTool> | undefined {
  const historical = TOOLS_BY_ID.get(name);
  if (historical !== undefined) {
    return historical;
  }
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
    ...GITEA_TOOLS,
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
