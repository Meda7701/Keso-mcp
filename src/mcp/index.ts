/** Frontière du transport MCP streamable HTTP et du registre d'outils. */
export {
  TOOL_SCOPE_PREFIX,
  connectorCallInputSchema,
  connectorCallTool,
  connectorCallToolId,
  findToolDefinition,
  listToolCatalog,
  scopeForToolId,
  type ConnectorCallMethod,
  type ConnectorCallToolDefinition,
  type ToolCatalogEntry,
  type ToolDefinition,
  type ToolRawShape,
} from "./registry.js";
export {
  MCP_TOOL_CALL_ACTION,
  MCP_TOOL_DENIED_ACTION,
  registerAllTools,
  type ToolHandlerDeps,
} from "./tools.js";
export {
  MCP_AUTH_FAILED_ACTION,
  MCP_PATH,
  MCP_SERVER_NAME,
  MCP_SERVER_VERSION,
  authenticate,
  createMcpServer,
  extractBearerToken,
  handleMcpRequest,
  type McpDeps,
} from "./server.js";
