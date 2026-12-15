import { validateConnector, type ConnectorConfig } from "../proxy/allowlist.js";
import { decryptSecret } from "../security/crypto.js";

/**
 * Migration des premières versions, où un seul service était géré.
 *
 * Elles enregistraient ce service sous des clés plates (`gitea_host`,
 * `gitea_token`…) ou le lisaient dans les variables `KESO_GITEA_*`. Tant
 * qu'aucune liste `connectors` n'est enregistrée, ces valeurs deviennent un
 * connecteur ordinaire nommé `gitea` ; le premier enregistrement de la
 * configuration écrit la liste canonique et ces clés ne sont plus lues.
 * Sans hôte connu, ou si une valeur est invalide, aucun connecteur n'est créé.
 */

export const LEGACY_DB_KEYS = [
  "gitea_scheme",
  "gitea_host",
  "gitea_port",
  "gitea_paths",
  "gitea_timeout_ms",
  "gitea_max_body_bytes",
  "gitea_token",
] as const;

const LEGACY_SECRET_CONTEXT = "config:gitea_token";

function envNumber(raw: string | undefined): number | undefined {
  return raw === undefined || raw === "" || !/^\d+$/.test(raw) ? undefined : Number(raw);
}

function envList(raw: string | undefined): string[] | undefined {
  if (raw === undefined || raw === "") return undefined;
  const entries = raw.split(",").map((entry) => entry.trim()).filter((entry) => entry !== "");
  return entries.length === 0 ? undefined : entries;
}

function encrypted(value: unknown): string | undefined {
  if (typeof value === "string") return value;
  if (typeof value === "object" && value !== null && "encrypted" in value && typeof value.encrypted === "string") {
    return value.encrypted;
  }
  return undefined;
}

export function legacyConnector(
  env: NodeJS.ProcessEnv,
  rows: ReadonlyMap<string, unknown>,
  masterKey: Buffer,
): ConnectorConfig | null {
  const host = rows.get("gitea_host") ?? env.KESO_GITEA_HOST;
  if (typeof host !== "string" || host === "") return null;
  try {
    const stored = encrypted(rows.get("gitea_token"));
    const secret = stored !== undefined
      ? decryptSecret(stored, masterKey, LEGACY_SECRET_CONTEXT)
      : env.KESO_GITEA_TOKEN ?? null;
    return validateConnector({
      id: "gitea",
      scheme: (rows.get("gitea_scheme") ?? env.KESO_GITEA_SCHEME ?? "http") as ConnectorConfig["scheme"],
      host,
      port: (rows.get("gitea_port") ?? envNumber(env.KESO_GITEA_PORT) ?? 3000) as number,
      pathPatterns: (rows.get("gitea_paths")
        ?? envList(env.KESO_GITEA_PATH_ALLOWLIST ?? env.KESO_PROXY_PATH_ALLOWLIST)
        ?? ["/api/v1/"]) as string[],
      timeoutMs: (rows.get("gitea_timeout_ms")
        ?? envNumber(env.KESO_GITEA_TIMEOUT_MS ?? env.KESO_PROXY_TIMEOUT_MS) ?? 10_000) as number,
      maxBodyBytes: (rows.get("gitea_max_body_bytes")
        ?? envNumber(env.KESO_GITEA_MAX_BODY_BYTES ?? env.KESO_PROXY_MAX_BODY_BYTES) ?? 10 * 1024 * 1024) as number,
      secret: secret === "" ? null : secret,
    });
  } catch {
    return null;
  }
}
