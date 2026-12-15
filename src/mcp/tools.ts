import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import type { CallToolResult } from "@modelcontextprotocol/sdk/types.js";
import { createHash } from "node:crypto";
import { z } from "zod";
import { connectorOperationTools } from "./operations.js";
import type { Db } from "../db/client.js";
import { forwardToConnector, type ProxyContext } from "../proxy/client.js";
import { append } from "../security/audit.js";
import { ScopeDeniedError, requireScope, type ValidatedToken } from "../security/tokens.js";
import {
  giteaBranchesListTool,
  giteaIssuesCommentTool,
  giteaIssuesCreateTool,
  giteaIssuesListTool,
  giteaOrgsListTool,
  giteaPrsGetTool,
  giteaPrsListTool,
  giteaReposGetTool,
  giteaReposListTool,
  giteaUserGetTool,
  connectorCallTool,
  scopeForToolId,
} from "./registry.js";

/**
 * Outils MCP Gitea : chaque handler résout ses arguments validés par le schéma
 * zod, construit un chemin/query limités à une liste connue de paramètres,
 * puis appelle le proxy allowlisté (`forward`), unique point de sortie vers
 * Gitea. Avant toute requête réseau, le scope `tool:<tool_id>` du jeton est
 * exigé (REFUS PAR DÉFAUT) et chaque appel est audité.
 */

export const MCP_TOOL_CALL_ACTION = "mcp.tool_call";
export const MCP_TOOL_DENIED_ACTION = "mcp.tool_denied";
export const MCP_INLINE_MAX_BYTES = 256 * 1024;

export interface ToolHandlerDeps {
  db: Db;
  proxy: ProxyContext;
  /** Origin public de la requête MCP courante, sans chemin ni secret. */
  publicBaseUrl?: string;
}

/** Spécification d'un appel Gitea construit par un handler. */
interface GiteaRequestSpec {
  method: string;
  path: string;
  body?: string;
}

interface ExecuteOptions {
  operation?: boolean;
  connectorId: string;
  relayStatusAndBody?: boolean;
}

const GITEA_EXECUTE_OPTIONS: ExecuteOptions = { connectorId: "gitea" };

/** Segment de chemin : charset restreint, jamais `.` ni `..` (défense en profondeur). */
const PATH_SEGMENT_PATTERN = /^[A-Za-z0-9_.-]+$/;

function segment(value: string, label: string): string {
  if (!PATH_SEGMENT_PATTERN.test(value) || value === "." || value === "..") {
    throw new Error(`invalid ${label}`);
  }
  return value;
}

/** Query string construite uniquement depuis les paramètres nommés fournis. */
function queryString(params: Record<string, string | number | undefined>): string {
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value !== undefined) {
      search.set(key, String(value));
    }
  }
  const serialized = search.toString();
  return serialized === "" ? "" : `?${serialized}`;
}

function repoPath(owner: string, repo: string): string {
  return `/api/v1/repos/${segment(owner, "owner")}/${segment(repo, "repo")}`;
}

function textResult(text: string, isError = false): CallToolResult {
  return {
    content: [{ type: "text", text }],
    ...(isError ? { isError: true as const } : {}),
  };
}

function isInlineContentType(contentType: string | undefined): boolean {
  if (contentType === undefined) return true;
  const mediaType = contentType.split(";", 1)[0]?.trim().toLowerCase() ?? "";
  return mediaType === "application/json" || mediaType.endsWith("+json") || mediaType.startsWith("text/");
}

function statusAndBodyResult(
  status: number,
  headers: Record<string, string | string[] | undefined>,
  body: Buffer,
  isError: boolean,
  connectorId: string,
  method: string,
  path: string,
  publicBaseUrl: string,
  allowDownload = true,
): CallToolResult {
  const rawContentType = headers["content-type"];
  const contentType = Array.isArray(rawContentType) ? rawContentType[0] : rawContentType;
  if (body.length > MCP_INLINE_MAX_BYTES || !isInlineContentType(contentType)) {
    const downloadPath = `/stream/${encodeURIComponent(connectorId)}?path=${encodeURIComponent(path)}`;
    const downloadable = allowDownload && (method === "GET" || method === "POST");
    return textResult(JSON.stringify({
      status,
      body: null,
      contentType: contentType ?? null,
      contentLength: body.length,
      sha256: createHash("sha256").update(body).digest("hex"),
      download: downloadable ? {
        method,
        path: downloadPath,
        url: new URL(downloadPath, publicBaseUrl).toString(),
      } : null,
      ...(!downloadable ? { downloadUnavailable: allowDownload ? `method_${method.toLowerCase()}_cannot_be_replayed` : "operation_stream_unavailable" } : {}),
    }), isError);
  }
  const text = body.toString("utf8");
  let parsedBody: unknown = text;
  if (text === "") {
    parsedBody = null;
  } else {
    try {
      parsedBody = JSON.parse(text) as unknown;
    } catch {
      // Un connecteur peut répondre avec du texte ; il reste relayé sans
      // interprétation, sous le même contrat { status, body }.
    }
  }
  return textResult(JSON.stringify({ status, body: parsedBody }), isError);
}

/**
 * Exécute un outil : vérification du scope (refus par défaut) avant toute
 * requête réseau, appel via le proxy, puis audit du résultat. Les erreurs
 * externes restent génériques (ni secret, ni corps Gitea, ni politique).
 */
async function executeTool(
  deps: ToolHandlerDeps,
  auth: ValidatedToken,
  toolId: string,
  build: () => GiteaRequestSpec,
  options: ExecuteOptions = GITEA_EXECUTE_OPTIONS,
): Promise<CallToolResult> {
  const scope = scopeForToolId(toolId);
  try {
    requireScope(auth.scopes, scope);
  } catch (error) {
    if (error instanceof ScopeDeniedError) {
      await append(deps.db, auth.id, MCP_TOOL_DENIED_ACTION, toolId, { scope });
      return textResult("scope_denied", true);
    }
    throw error;
  }
  let spec: GiteaRequestSpec;
  try {
    spec = build();
  } catch {
    await append(deps.db, auth.id, MCP_TOOL_CALL_ACTION, toolId, {
      connectorId: options.connectorId,
      ok: false,
      status: 0,
    });
    return textResult("invalid_arguments", true);
  }
  try {
    const response = await forwardToConnector(
      deps.proxy,
      auth.id,
      options.connectorId,
      spec.method,
      spec.path,
      spec.body,
    );
    const ok = response.status >= 200 && response.status < 300;
    await append(deps.db, auth.id, MCP_TOOL_CALL_ACTION, toolId, {
      connectorId: options.connectorId,
      ok,
      status: response.status,
    });
    if (options.relayStatusAndBody === true) {
      return statusAndBodyResult(
        response.status,
        response.headers,
        response.body,
        !ok,
        options.connectorId,
        spec.method,
        spec.path,
        deps.publicBaseUrl ?? "http://localhost",
        options.operation !== true,
      );
    }
    if (!ok) {
      return textResult(`gitea_error_${response.status}`, true);
    }
    return textResult(response.body.toString("utf8"));
  } catch {
    await append(deps.db, auth.id, MCP_TOOL_CALL_ACTION, toolId, {
      connectorId: options.connectorId,
      ok: false,
      status: 0,
    });
    return textResult("upstream_error", true);
  }
}

/** Enregistre les outils Gitea historiques et un outil par connecteur actif. */
export function registerAllTools(server: McpServer, deps: ToolHandlerDeps, auth: ValidatedToken): void {
  server.registerTool(
    giteaUserGetTool.toolId,
    { description: giteaUserGetTool.description, inputSchema: giteaUserGetTool.inputSchema },
    () =>
      executeTool(deps, auth, giteaUserGetTool.toolId, () => ({
        method: "GET",
        path: "/api/v1/user",
      })),
  );

  server.registerTool(
    giteaOrgsListTool.toolId,
    { description: giteaOrgsListTool.description, inputSchema: giteaOrgsListTool.inputSchema },
    (args) =>
      executeTool(deps, auth, giteaOrgsListTool.toolId, () => ({
        method: "GET",
        path: `/api/v1/user/orgs${queryString({ page: args.page, limit: args.limit })}`,
      })),
  );

  server.registerTool(
    giteaReposListTool.toolId,
    { description: giteaReposListTool.description, inputSchema: giteaReposListTool.inputSchema },
    (args) =>
      executeTool(deps, auth, giteaReposListTool.toolId, () => ({
        method: "GET",
        path: `/api/v1/user/repos${queryString({ page: args.page, limit: args.limit })}`,
      })),
  );

  server.registerTool(
    giteaReposGetTool.toolId,
    { description: giteaReposGetTool.description, inputSchema: giteaReposGetTool.inputSchema },
    (args) =>
      executeTool(deps, auth, giteaReposGetTool.toolId, () => ({
        method: "GET",
        path: repoPath(args.owner, args.repo),
      })),
  );

  server.registerTool(
    giteaBranchesListTool.toolId,
    { description: giteaBranchesListTool.description, inputSchema: giteaBranchesListTool.inputSchema },
    (args) =>
      executeTool(deps, auth, giteaBranchesListTool.toolId, () => ({
        method: "GET",
        path: `${repoPath(args.owner, args.repo)}/branches${queryString({ page: args.page, limit: args.limit })}`,
      })),
  );

  server.registerTool(
    giteaIssuesListTool.toolId,
    { description: giteaIssuesListTool.description, inputSchema: giteaIssuesListTool.inputSchema },
    (args) =>
      executeTool(deps, auth, giteaIssuesListTool.toolId, () => ({
        method: "GET",
        path: `${repoPath(args.owner, args.repo)}/issues${queryString({
          state: args.state,
          page: args.page,
          limit: args.limit,
        })}`,
      })),
  );

  server.registerTool(
    giteaIssuesCreateTool.toolId,
    { description: giteaIssuesCreateTool.description, inputSchema: giteaIssuesCreateTool.inputSchema },
    (args) =>
      executeTool(deps, auth, giteaIssuesCreateTool.toolId, () => ({
        method: "POST",
        path: `${repoPath(args.owner, args.repo)}/issues`,
        body: JSON.stringify({
          title: args.title,
          ...(args.body !== undefined ? { body: args.body } : {}),
        }),
      })),
  );

  server.registerTool(
    giteaIssuesCommentTool.toolId,
    { description: giteaIssuesCommentTool.description, inputSchema: giteaIssuesCommentTool.inputSchema },
    (args) =>
      executeTool(deps, auth, giteaIssuesCommentTool.toolId, () => ({
        method: "POST",
        path: `${repoPath(args.owner, args.repo)}/issues/${args.index}/comments`,
        body: JSON.stringify({ body: args.body }),
      })),
  );

  server.registerTool(
    giteaPrsListTool.toolId,
    { description: giteaPrsListTool.description, inputSchema: giteaPrsListTool.inputSchema },
    (args) =>
      executeTool(deps, auth, giteaPrsListTool.toolId, () => ({
        method: "GET",
        path: `${repoPath(args.owner, args.repo)}/pulls${queryString({
          state: args.state,
          page: args.page,
          limit: args.limit,
        })}`,
      })),
  );

  server.registerTool(
    giteaPrsGetTool.toolId,
    { description: giteaPrsGetTool.description, inputSchema: giteaPrsGetTool.inputSchema },
    (args) =>
      executeTool(deps, auth, giteaPrsGetTool.toolId, () => ({
        method: "GET",
        path: `${repoPath(args.owner, args.repo)}/pulls/${args.index}`,
      })),
  );

  // Une requête MCP voit un instantané de la configuration effective. Le
  // serveur est recréé à chaque requête HTTP, donc tools/list reflète dès la
  // requête suivante tout ajout ou retrait de connecteur.
  for (const connector of [...(deps.proxy.connectors ?? [])]) {
    for (const operation of connectorOperationTools(connector)) {
      if (!auth.scopes.includes(scopeForToolId(operation.toolId))) continue;
      server.registerTool(operation.name,
        { title: operation.name, description: operation.description, inputSchema: z.object(operation.inputSchema).strict() },
        (args) => executeTool(deps, auth, operation.toolId, () => operation.build(args),
          { connectorId: connector.id, relayStatusAndBody: true, operation: true }));
    }
    const tool = connectorCallTool(connector);
    server.registerTool(
      tool.name,
      { title: tool.name, description: tool.description, inputSchema: tool.inputSchema },
      (args) => executeTool(
        deps,
        auth,
        tool.toolId,
        () => ({
          method: args.method,
          path: args.path,
          ...(args.body !== undefined
            ? { body: typeof args.body === "string" ? args.body : JSON.stringify(args.body) }
            : {}),
        }),
        { connectorId: connector.id, relayStatusAndBody: true },
      ),
    );
  }
}
