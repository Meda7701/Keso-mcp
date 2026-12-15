import { validatePath } from "../proxy/allowlist.js";
import { forwardToConnector, type ProxyContext } from "../proxy/client.js";
import { MAX_DOCUMENT_BYTES, parseDocument, record, validPath, type DiscoveryResult } from "./parse.js";

export class DiscoveryError extends Error {
  constructor(message: string, readonly status = 400) { super(message); }
}
// The last one is Gitea's and Forgejo's.
const standardPaths = ["/openapi.json", "/swagger.json", "/v3/api-docs", "/swagger/v1/swagger.json", "/swagger.v1.json"];

export async function discover(ctx: ProxyContext, actor: string, input: unknown): Promise<DiscoveryResult> {
  if (!record(input) || typeof input.connectorId !== "string"
    || Object.keys(input).some((key) => !["connectorId", "path", "document"].includes(key))
    || (input.path !== undefined && (typeof input.path !== "string" || !validPath(input.path, false)))
    || (input.document !== undefined && !record(input.document))
    || (input.path !== undefined && input.document !== undefined)) {
    throw new DiscoveryError("invalid_discovery_request");
  }
  const connector = ctx.connectors?.find((candidate) => candidate.id === input.connectorId);
  if (connector === undefined) throw new DiscoveryError("connector_not_found", 404);
  const interpret = (document: unknown, source: string): DiscoveryResult => {
    return parseDocument(document, source, (path) => {
      try {
        validatePath([connector], connector.id, path);
        return true;
      } catch {
        return false;
      }
    });
  };
  if (input.document !== undefined) {
    try { return interpret(input.document, "document"); }
    catch { throw new DiscoveryError("invalid_discovery_document"); }
  }
  const [firstPrefix, ...otherPrefixes] = connector.pathPatterns.slice(0, 3).filter((path) => validPath(path, false))
    .map((path) => path.replace(/\/$/, ""));
  const under = (prefix: string): string[] => standardPaths.map((path) => prefix + path);
  // The root comes before the secondary prefixes so that the attempt cap never starves it.
  const candidates = typeof input.path === "string" ? [input.path]
    : [...new Set([...(firstPrefix === undefined ? [] : under(firstPrefix)), ...standardPaths, ...otherPrefixes.flatMap(under)])];
  // A private snapshot only tightens limits; destination and credentials are unchanged.
  const snapshot = {
    ...connector,
    timeoutMs: Math.min(connector.timeoutMs, 2000),
    maxBodyBytes: Math.min(connector.maxBodyBytes, MAX_DOCUMENT_BYTES),
  };
  const maxBodyBytes = Math.min(ctx.maxBodyBytes ?? MAX_DOCUMENT_BYTES, snapshot.maxBodyBytes);
  const deadline = Date.now() + 10_000;
  let attempts = 0;
  for (const path of candidates) {
    let pathPatterns = connector.pathPatterns;
    try { validatePath([connector], connector.id, path); }
    catch {
      // APIs served under /api/v1 commonly publish their description at the root.
      // Only these hard-coded documentation paths may leave the allowlist, for this
      // single GET: any other path and the resulting operations never do.
      if (!standardPaths.includes(path)) {
        if (input.path !== undefined) throw new DiscoveryError("discovery_path_not_allowed", 403);
        continue;
      }
      pathPatterns = [path];
    }
    if (++attempts > 2 * standardPaths.length || Date.now() >= deadline) break;
    const bounded: ProxyContext = { ...ctx, connectors: [{ ...snapshot, pathPatterns }], maxBodyBytes };
    let timer: ReturnType<typeof setTimeout> | undefined;
    try {
      const response = await Promise.race([
        forwardToConnector(bounded, actor, connector.id, "GET", path),
        new Promise<never>((_, reject) => {
          timer = setTimeout(() => reject(new DiscoveryError("discovery_timeout", 504)), deadline - Date.now());
        }),
      ]);
      if (response.status !== 200 || response.body.length > MAX_DOCUMENT_BYTES) continue;
      // JSON only. No YAML loader, remote refs, redirects, or service operation probes.
      return interpret(JSON.parse(response.body.toString("utf8")) as unknown, path);
    } catch (error) {
      if (error instanceof DiscoveryError) throw error;
      // Upstream errors can contain credentials or response content; never expose them.
    } finally { if (timer !== undefined) clearTimeout(timer); }
  }
  throw new DiscoveryError("discovery_document_not_found", 422);
}
