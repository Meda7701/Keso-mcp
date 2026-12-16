import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import type { CallToolResult } from "@modelcontextprotocol/sdk/types.js";
import { createHash } from "node:crypto";
import { z } from "zod";
import { connectorOperationTools } from "./operations.js";
import type { Db } from "../db/client.js";
import { forwardToConnector, type ProxyContext } from "../proxy/client.js";
import { append } from "../security/audit.js";
import type { ScopeProfile } from "../security/profiles.js";
import { ScopeDeniedError, requireScope, type ValidatedToken } from "../security/tokens.js";
import { connectorCallTool, scopeForToolId } from "./registry.js";

/**
 * Outils MCP des connecteurs : chaque handler valide ses arguments avec le
 * schéma zod, construit la requête, puis appelle le proxy allowlisté
 * (`forwardToConnector`), unique point de sortie réseau. Avant toute requête,
 * le scope `tool:<tool_id>` du jeton est exigé (REFUS PAR DÉFAUT) et chaque
 * appel est audité.
 */

export const MCP_TOOL_CALL_ACTION = "mcp.tool_call";
export const MCP_TOOL_DENIED_ACTION = "mcp.tool_denied";
export const MCP_INLINE_MAX_BYTES = 256 * 1024;

export interface ToolHandlerDeps {
  db: Db;
  proxy: ProxyContext;
  /** Profils de droits de la configuration courante (scopes `profile:<id>`). */
  profiles?: ScopeProfile[];
  /** Origin public de la requête MCP courante, sans chemin ni secret. */
  publicBaseUrl?: string;
}

/** Requête construite par un handler. */
interface RequestSpec {
  method: string;
  path: string;
  body?: string;
}

interface ExecuteOptions {
  /** Outil d'opération : pas de lien de téléchargement rejouable. */
  operation?: boolean;
  connectorId: string;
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
 * réseau restent génériques (ni secret, ni politique) ; une réponse du service
 * est relayée sous la forme `{ status, body }`.
 */
async function executeTool(
  deps: ToolHandlerDeps,
  auth: ValidatedToken,
  toolId: string,
  build: () => RequestSpec,
  options: ExecuteOptions,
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
  let spec: RequestSpec;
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
  } catch {
    await append(deps.db, auth.id, MCP_TOOL_CALL_ACTION, toolId, {
      connectorId: options.connectorId,
      ok: false,
      status: 0,
    });
    return textResult("upstream_error", true);
  }
}

/**
 * Enregistre, pour chaque connecteur actif, les outils que le jeton peut
 * appeler : ses opérations cochées et son outil générique, chacun seulement
 * si le jeton (profils compris) en a le droit. Un client ne voit donc dans
 * tools/list que ses propres outils.
 */
export function registerAllTools(server: McpServer, deps: ToolHandlerDeps, auth: ValidatedToken): void {
  // Une requête MCP voit un instantané de la configuration effective. Le
  // serveur est recréé à chaque requête HTTP, donc tools/list reflète dès la
  // requête suivante tout ajout ou retrait de connecteur, de droit ou de profil.
  for (const connector of [...(deps.proxy.connectors ?? [])]) {
    for (const operation of connectorOperationTools(connector)) {
      if (!auth.scopes.includes(scopeForToolId(operation.toolId))) continue;
      server.registerTool(operation.name,
        { title: operation.name, description: operation.description, inputSchema: z.object(operation.inputSchema).strict() },
        (args) => executeTool(deps, auth, operation.toolId, () => operation.build(args),
          { connectorId: connector.id, operation: true }));
    }
    const tool = connectorCallTool(connector);
    if (!auth.scopes.includes(scopeForToolId(tool.toolId))) continue;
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
        { connectorId: connector.id },
      ),
    );
  }
}
