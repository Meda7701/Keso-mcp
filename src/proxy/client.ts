import { request as httpRequest, type IncomingMessage, type RequestOptions } from "node:http";
import { request as httpsRequest } from "node:https";
import type { Writable } from "node:stream";
import type { Db, DbClient } from "../db/client.js";
import { append } from "../security/audit.js";
import { GITEA_SECRET_CONTEXT, decryptSecret } from "../security/crypto.js";
import {
  AllowlistViolationError,
  assertRedirectLocationAllowed,
  connectorAllowlist,
  normalizeHostname,
  resolveTargetAddresses,
  resolveTargetUrl,
  validatePath,
  type ConnectorConfig,
  type LookupAllFn,
  type ProxyAllowlist,
} from "./allowlist.js";

/**
 * Client HTTP signé du proxy multi-connecteurs.
 *
 * `forward()` est l'unique point de sortie réseau : il construit l'URL
 * depuis la liste d'autorisation (jamais depuis une URL fournie par un
 * client), résout et épingle l'hôte (anti-SSRF), utilise le secret déchiffré
 * de la vue runtime et injecte `Authorization: Bearer …` ou `Basic …` selon
 * le mode du connecteur lorsqu'il existe.
 * Le chemin historique sans vue dynamique relit encore `gitea_token` afin de
 * préserver les appelants existants. Le client applique timeout et taille, ne
 * suit jamais les redirections, et écrit chaque appel dans le journal d'audit
 * chaîné (actor = id du jeton appelant, action = proxy.call, payload
 * method/path/status, expurgé de tout secret).
 */

export const GITEA_TOKEN_CONFIG_KEY = "gitea_token";
export const PROXY_AUDIT_ACTION = "proxy.call";
export const PROXY_STREAM_AUDIT_ACTION = "proxy.stream";

/** Erreur générique du proxy : ne révèle ni secret, ni corps Gitea non filtré. */
export class ProxyError extends Error {
  readonly status: number;
  readonly body: Buffer | undefined;
  constructor(message: string, status = 0, body?: Buffer) {
    super(message);
    this.name = "ProxyError";
    this.status = status;
    this.body = body;
  }
}

export interface ProxyContext {
  /** Vue canonique, remplacée à chaud après chaque rechargement de config. */
  connectors?: readonly ConnectorConfig[];
  /** Compatibilité des appelants historiques mono-Gitea. */
  allowlist: ProxyAllowlist;
  db: Db;
  /** Clé maître (KESO_MASTER_KEY) utilisée pour déchiffrer le secret Gitea. */
  masterKey: Buffer;
  /** Résolveur DNS injectable (tests) ; par défaut dns.promises.lookup. */
  lookup?: LookupAllFn;
  /** Limite de taille de la réponse ; par défaut allowlist.maxBodyBytes. */
  maxBodyBytes?: number;
}

export interface ProxyResponse {
  status: number;
  headers: Record<string, string | string[] | undefined>;
  body: Buffer;
}

const ALLOWED_METHODS = new Set(["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]);

/** Méthodes HTTP connues uniquement (refus par défaut, pas d'injection d'en-tête). */
export function normalizeMethod(method: string): string {
  const upper = method.toUpperCase();
  if (!ALLOWED_METHODS.has(upper)) {
    throw new ProxyError("method_not_allowed");
  }
  return upper;
}

/**
 * Lit le secret Gitea dans la table `config` (clé `gitea_token`) sous forme
 * d'enveloppe chiffrée, puis le déchiffre avec la clé maître et le contexte
 * d'usage `config:gitea_token`. Aucun secret en dur, aucune valeur de secours.
 */
export async function readGiteaToken(db: DbClient, masterKey: Buffer): Promise<string> {
  const rows = await db.query<{ value: unknown }>(
    "SELECT value FROM config WHERE key = $1",
    [GITEA_TOKEN_CONFIG_KEY],
  );
  const row = rows[0];
  const value = row?.value;
  const encrypted =
    typeof value === "string"
      ? value
      : typeof value === "object" && value !== null && "encrypted" in value
        ? value.encrypted
        : undefined;
  if (typeof encrypted !== "string" || encrypted === "") {
    throw new ProxyError("gitea_token_not_configured");
  }
  try {
    return decryptSecret(encrypted, masterKey, GITEA_SECRET_CONTEXT);
  } catch {
    throw new ProxyError("gitea_token_unavailable");
  }
}

/** En-tête `Authorization` d'un connecteur selon son mode (bearer ou basic). */
export function connectorAuthorization(connector: ConnectorConfig): string | null {
  if (connector.secret === null) return null;
  if (connector.authType === "basic") {
    return `Basic ${Buffer.from(`${connector.username ?? ""}:${connector.secret}`, "utf8").toString("base64")}`;
  }
  return `Bearer ${connector.secret}`;
}

/** Valeur canonique de Host : le port n'est présent que s'il n'est pas celui par défaut. */
export function targetHostHeader(target: URL): string {
  return target.host;
}

interface SendOptions {
  ctx: ProxyContext;
  target: URL;
  address: string;
  method: string;
  path: string;
  authorization: string | null;
  body: string | Buffer | undefined;
}

export interface ProxyStreamHead {
  status: number;
  headers: Record<string, string | string[] | undefined>;
}

function sendRequest(options: SendOptions): Promise<ProxyResponse> {
  return new Promise((resolve, reject) => {
    const { ctx, target } = options;
    const isHttps = target.protocol === "https:";
    const maxBodyBytes = ctx.maxBodyBytes ?? ctx.allowlist.maxBodyBytes;
    // En-têtes construits ici uniquement : aucun en-tête client n'est relayé.
    const headers: Record<string, string | number> = {
      host: targetHostHeader(target),
      accept: "application/json",
    };
    if (options.authorization !== null) {
      headers.authorization = options.authorization;
    }
    if (options.body !== undefined) {
      headers["content-type"] = "application/json";
      headers["content-length"] = Buffer.byteLength(options.body);
    }
    const baseOptions: RequestOptions = {
      host: options.address,
      port: Number(target.port),
      method: options.method,
      path: options.path,
      headers,
      agent: false,
      timeout: ctx.allowlist.timeoutMs,
    };
    // Connexion directe à l'adresse épinglée (re-vérification après DNS) ;
    // l'en-tête Host conserve la cible d'origine. Jamais de redirection suivie.
    const req = isHttps
      ? httpsRequest({ ...baseOptions, servername: normalizeHostname(target.hostname) })
      : httpRequest(baseOptions);

    let settled = false;
    const fail = (error: Error): void => {
      if (settled) {
        return;
      }
      settled = true;
      reject(error);
    };

    req.on("response", (response) => {
      const chunks: Buffer[] = [];
      let size = 0;
      response.on("data", (chunk: Buffer) => {
        if (settled) {
          return;
        }
        size += chunk.length;
        if (size > maxBodyBytes) {
          fail(new ProxyError("proxy_response_too_large"));
          response.destroy();
          return;
        }
        chunks.push(chunk);
      });
      response.on("end", () => {
        if (settled) {
          return;
        }
        settled = true;
        resolve({
          status: response.statusCode ?? 0,
          headers: response.headers,
          body: Buffer.concat(chunks),
        });
      });
      response.on("error", () => fail(new ProxyError("proxy_response_error")));
    });
    req.on("timeout", () => {
      req.destroy();
      fail(new ProxyError("proxy_timeout"));
    });
    req.on("error", () => fail(new ProxyError("proxy_request_failed")));

    if (options.body !== undefined) {
      req.write(options.body);
    }
    req.end();
  });
}

function sendStream(
  options: SendOptions,
  destination: Writable,
  onResponse: (head: ProxyStreamHead) => void,
): Promise<ProxyStreamHead> {
  return new Promise((resolve, reject) => {
    if (destination.destroyed || destination.writableEnded) {
      reject(new ProxyError("proxy_client_aborted"));
      return;
    }
    const { ctx, target } = options;
    const maxBodyBytes = ctx.maxBodyBytes ?? ctx.allowlist.maxBodyBytes;
    const headers: Record<string, string | number> = {
      host: targetHostHeader(target),
      accept: "*/*",
    };
    if (options.authorization !== null) headers.authorization = options.authorization;
    if (options.body !== undefined) {
      headers["content-type"] = "application/json";
      headers["content-length"] = Buffer.byteLength(options.body);
    }
    const baseOptions: RequestOptions = {
      host: options.address,
      port: Number(target.port),
      method: options.method,
      path: options.path,
      headers,
      agent: false,
      timeout: ctx.allowlist.timeoutMs,
    };
    const req = target.protocol === "https:"
      ? httpsRequest({ ...baseOptions, servername: normalizeHostname(target.hostname) })
      : httpRequest(baseOptions);
    let settled = false;
    let upstreamResponse: IncomingMessage | undefined;
    const onDestinationClose = (): void => {
      if (destination.writableFinished || settled) return;
      upstreamResponse?.destroy();
      req.destroy();
      fail(new ProxyError("proxy_client_aborted"));
    };
    const fail = (error: Error): void => {
      if (settled) return;
      settled = true;
      destination.off("close", onDestinationClose);
      reject(error);
    };
    req.on("timeout", () => {
      req.destroy();
      fail(new ProxyError("proxy_timeout"));
    });
    req.on("error", () => fail(new ProxyError("proxy_request_failed")));
    destination.once("close", onDestinationClose);
    if (destination.destroyed || destination.writableEnded) {
      onDestinationClose();
      return;
    }
    req.on("response", (response) => {
      upstreamResponse = response;
      if (destination.destroyed || destination.writableEnded) {
        response.destroy();
        req.destroy();
        fail(new ProxyError("proxy_client_aborted"));
        return;
      }
      const head = { status: response.statusCode ?? 0, headers: response.headers };
      const declaredLength = Number(response.headers["content-length"]);
      if (Number.isFinite(declaredLength) && declaredLength > maxBodyBytes) {
        response.destroy();
        fail(new ProxyError("proxy_response_too_large"));
        return;
      }
      try {
        onResponse(head);
      } catch (error) {
        response.destroy();
        fail(error instanceof Error ? error : new ProxyError("proxy_response_error"));
        return;
      }
      void (async () => {
        let size = 0;
        try {
          for await (const chunk of response) {
            const buffer = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk as Uint8Array);
            size += buffer.length;
            if (size > maxBodyBytes) throw new ProxyError("proxy_response_too_large");
            if (!destination.write(buffer)) {
              await new Promise<void>((drainResolve, drainReject) => {
                const onDrain = (): void => {
                  cleanup();
                  drainResolve();
                };
                const onClose = (): void => {
                  cleanup();
                  drainReject(new ProxyError("proxy_client_aborted"));
                };
                const cleanup = (): void => {
                  destination.off("drain", onDrain);
                  destination.off("close", onClose);
                };
                destination.once("drain", onDrain);
                destination.once("close", onClose);
              });
            }
          }
          destination.end();
          if (!settled) {
            settled = true;
            destination.off("close", onDestinationClose);
            resolve(head);
          }
        } catch (error) {
          response.destroy();
          destination.destroy();
          fail(error instanceof ProxyError ? error : new ProxyError("proxy_response_error"));
        }
      })();
    });
    if (options.body !== undefined) req.write(options.body);
    req.end();
  });
}

/**
 * Transfère un appel signé vers le connecteur Gitea par défaut.
 *
 * @param ctx contexte du proxy (allowlist, base, clé maître)
 * @param actor identité auditée : l'id du jeton Keso appelant
 * @param method méthode HTTP (liste connue)
 * @param path chemin + query, validé contre la liste d'autorisation
 * @param body corps optionnel de la requête
 *
 * Retourne la réponse Gitea (statut + en-têtes + corps) pour tout statut
 * HTTP, y compris les erreurs 4xx/5xx. Lève ProxyError pour un refus de la
 * liste d'autorisation, un refus anti-SSRF, un timeout ou une erreur réseau.
 * Chaque appel (y compris refusé) écrit une entrée d'audit `proxy.call`.
 */
export async function forward(
  ctx: ProxyContext,
  actor: string,
  method: string,
  path: string,
  body?: string | Buffer,
  connectorId = "gitea",
): Promise<ProxyResponse> {
  let auditedMethod = method;
  let status = 0;
  let refused: string | undefined;
  try {
    // Une requête conserve le même connecteur pendant tout son cycle, même si
    // le cache de configuration est rechargé en parallèle pour la suivante.
    const connector = ctx.connectors?.find((candidate) => candidate.id === connectorId);
    if (ctx.connectors !== undefined && connector === undefined) {
      throw new AllowlistViolationError("connector_not_allowed");
    }
    if (ctx.connectors !== undefined) validatePath(ctx.connectors, connectorId, path);
    const requestContext: ProxyContext = {
      ...ctx,
      allowlist: connector === undefined ? ctx.allowlist : connectorAllowlist(connector),
    };
    const httpMethod = normalizeMethod(method);
    auditedMethod = httpMethod;
    if (body !== undefined && Buffer.byteLength(body) > requestContext.allowlist.maxBodyBytes) {
      throw new ProxyError("proxy_request_too_large");
    }
    const target = resolveTargetUrl(requestContext.allowlist, path);
    const addresses = await resolveTargetAddresses(
      requestContext.allowlist,
      target.hostname,
      requestContext.lookup,
    );
    const address = addresses[0];
    if (address === undefined) {
      throw new AllowlistViolationError("dns");
    }
    const authorization = connector === undefined
      ? `token ${await readGiteaToken(requestContext.db, requestContext.masterKey)}`
      : connectorAuthorization(connector);
    const response = await sendRequest({
      ctx: requestContext,
      target,
      address,
      method: httpMethod,
      path: target.pathname + target.search,
      authorization,
      body,
    });
    // Redirection : jamais suivie aveuglément. Si une destination est annoncée,
    // elle repasse les mêmes contrôles ; hors liste d'autorisation, l'appel est
    // refusé (la réponse 3xx n'est pas suivie).
    status = response.status;
    const location = response.headers.location;
    if (status >= 300 && status < 400 && typeof location === "string") {
      assertRedirectLocationAllowed(requestContext.allowlist, location);
    }
    return response;
  } catch (error) {
    if (error instanceof AllowlistViolationError) {
      refused = error.reason;
    } else if (error instanceof ProxyError) {
      refused = error.message;
    }
    throw error;
  } finally {
    await append(ctx.db, actor, PROXY_AUDIT_ACTION, null, {
      method: auditedMethod,
      path,
      status,
      ...(refused !== undefined ? { refused } : {}),
    });
  }
}

/** API explicite pour les futurs outils rattachés à un connecteur donné. */
export function forwardToConnector(
  ctx: ProxyContext,
  actor: string,
  connectorId: string,
  method: string,
  path: string,
  body?: string | Buffer,
): Promise<ProxyResponse> {
  return forward(ctx, actor, method, path, body, connectorId);
}

/** Variante sans buffer : transfère un GET ou POST signé vers un Writable borné. */
export async function forwardStream(
  ctx: ProxyContext,
  actor: string,
  connectorId: string,
  path: string,
  method: string,
  body: string | Buffer | undefined,
  destination: Writable,
  onResponse: (head: ProxyStreamHead) => void,
): Promise<void> {
  method = normalizeMethod(method);
  if (method !== "GET" && method !== "POST") throw new ProxyError("method_not_allowed");
  let status = 0;
  let refused: string | undefined;
  try {
    if (destination.destroyed || destination.writableEnded) {
      throw new ProxyError("proxy_client_aborted");
    }
    const connector = ctx.connectors?.find((candidate) => candidate.id === connectorId);
    if (connector === undefined) throw new AllowlistViolationError("connector_not_allowed");
    validatePath(ctx.connectors ?? [], connectorId, path);
    const requestContext = { ...ctx, allowlist: connectorAllowlist(connector) };
    if (body !== undefined && Buffer.byteLength(body) > requestContext.allowlist.maxBodyBytes) {
      throw new ProxyError("proxy_request_too_large");
    }
    const target = resolveTargetUrl(requestContext.allowlist, path);
    const addresses = await resolveTargetAddresses(requestContext.allowlist, target.hostname, requestContext.lookup);
    if (destination.destroyed || destination.writableEnded) {
      throw new ProxyError("proxy_client_aborted");
    }
    const address = addresses[0];
    if (address === undefined) throw new AllowlistViolationError("dns");
    const authorization = connectorAuthorization(connector);
    const head = await sendStream({
      ctx: requestContext,
      target,
      address,
      method,
      path: target.pathname + target.search,
      authorization,
      body,
    }, destination, (responseHead) => {
      status = responseHead.status;
      const location = responseHead.headers.location;
      if (status >= 300 && status < 400 && typeof location === "string") {
        assertRedirectLocationAllowed(requestContext.allowlist, location);
      }
      onResponse(responseHead);
    });
    status = head.status;
  } catch (error) {
    if (error instanceof AllowlistViolationError) refused = error.reason;
    else if (error instanceof ProxyError) refused = error.message;
    throw error;
  } finally {
    await append(ctx.db, actor, PROXY_STREAM_AUDIT_ACTION, null, {
      method,
      path,
      status,
      ...(refused !== undefined ? { refused } : {}),
    });
  }
}
