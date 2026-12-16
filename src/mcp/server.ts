import type { IncomingMessage, ServerResponse } from "node:http";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { CallToolRequestSchema } from "@modelcontextprotocol/sdk/types.js";
import { findToolDefinition, scopeForToolId } from "./registry.js";
import { append } from "../security/audit.js";
import { expandScopes } from "../security/profiles.js";
import { validateToken, type ValidatedToken } from "../security/tokens.js";
import { MCP_TOOL_DENIED_ACTION, registerAllTools, type ToolHandlerDeps } from "./tools.js";

/**
 * Serveur MCP de Keso : transport Streamable HTTP en mode STATELESS (aucun
 * état de session conservé en mémoire : un serveur + un transport par
 * requête), monté sur /mcp par src/server/http.ts.
 *
 * Middleware d'auth : `Authorization: Bearer kes_...` → validation via
 * src/security/tokens.ts (empreinte SHA-256, refus indistinguable si jeton
 * inconnu, mal formé ou révoqué). Toute requête sans jeton valide reçoit un
 * 401 identique et est auditée. La vérification du scope `tool:<tool_id>`
 * a lieu à chaque appel d'outil, dans le handler (refus par défaut).
 */

export const MCP_SERVER_NAME = "keso";
export const MCP_SERVER_VERSION = "0.1.0";
export const MCP_PATH = "/mcp";
export const MCP_AUTH_FAILED_ACTION = "mcp.auth_failed";

export type McpDeps = ToolHandlerDeps;

/** `Bearer kes_` + 43 caractères base64url (32 octets), rien d'autre. */
const BEARER_PATTERN = /^Bearer (kes_[A-Za-z0-9_-]{43})$/;

/** Extrait le jeton présenté ; null si l'en-tête est absent ou mal formé. */
export function extractBearerToken(authorization: string | undefined): string | null {
  if (authorization === undefined) {
    return null;
  }
  const match = BEARER_PATTERN.exec(authorization);
  return match !== null ? (match[1] ?? null) : null;
}

/**
 * Valide le jeton de la requête ; null en cas de refus (indistinguable).
 * Les scopes renvoyés sont les droits effectifs : chaque `profile:<id>` est
 * remplacé par les scopes du profil de la configuration courante.
 */
export async function authenticate(deps: McpDeps, request: IncomingMessage): Promise<ValidatedToken | null> {
  const presented = extractBearerToken(request.headers.authorization);
  if (presented === null) {
    return null;
  }
  const token = await validateToken(deps.db, presented);
  return token === null ? null : { ...token, scopes: expandScopes(token.scopes, deps.profiles) };
}

/** Construit le serveur MCP de la requête, avec ses outils scopés par le jeton. */
export function createMcpServer(deps: McpDeps, auth: ValidatedToken): McpServer {
  // Capacité déclarée d'emblée : sans connecteur, tools/list répond une liste vide.
  const server = new McpServer({ name: MCP_SERVER_NAME, version: MCP_SERVER_VERSION }, { capabilities: { tools: {} } });
  registerAllTools(server, deps, auth);
  return server;
}

function sendUnauthorized(response: ServerResponse): void {
  response.writeHead(401, {
    "content-type": "application/json",
    "www-authenticate": 'Bearer realm="keso-mcp"',
  });
  response.end(JSON.stringify({ error: "unauthorized" }));
}

/**
 * Traite une requête /mcp : auth Bearer, puis transport Streamable HTTP
 * stateless (sessionIdGenerator: undefined). Le 401 est identique pour un
 * jeton absent, mal formé, inconnu ou révoqué, et journalisé.
 */
export async function handleMcpRequest(
  deps: McpDeps,
  request: IncomingMessage,
  response: ServerResponse,
  publicBaseUrl?: string,
): Promise<void> {
  const auth = await authenticate(deps, request);
  if (auth === null) {
    try {
      await append(deps.db, "anonymous", MCP_AUTH_FAILED_ACTION, null, { path: MCP_PATH });
    } catch {
      // Le refus est conservé même si le journal d'audit est indisponible.
    }
    sendUnauthorized(response);
    return;
  }
  const server = createMcpServer({
    ...deps,
    ...(publicBaseUrl !== undefined ? { publicBaseUrl } : {}),
  }, auth);
  // Sans sessionIdGenerator, le transport est stateless : aucun état de
  // session n'est conservé entre les requêtes.
  const transport = new StreamableHTTPServerTransport({});
  response.on("close", () => {
    void transport.close();
    void server.close();
  });
  await server.connect(transport);
  const onmessage = transport.onmessage;
  transport.onmessage = (message, extra) => {
    // Tools outside the token's rights are not registered, so they never reach
    // a handler. Audit their denial before letting the SDK return its usual
    // unknown-tool response.
    if ("id" in message && "method" in message && message.method === "tools/call") {
      const call = CallToolRequestSchema.safeParse(message);
      const tool = call.success ? findToolDefinition(call.data.params.name, deps.proxy.connectors) : undefined;
      if (tool !== undefined) {
        const scope = scopeForToolId(tool.toolId);
        if (!auth.scopes.includes(scope)) {
          void append(deps.db, auth.id, MCP_TOOL_DENIED_ACTION, tool.toolId, { scope })
            // Audit outages must not turn a refusal into an allowed call.
            .catch(() => undefined)
            .then(() => onmessage?.(message, extra));
          return;
        }
      }
    }
    onmessage?.(message, extra);
  };
  await transport.handleRequest(request, response);
}
