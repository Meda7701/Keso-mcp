import { createHash } from "node:crypto";
import type { Db, DbClient } from "../db/client.js";

/**
 * Journal d'audit chaîné (append-only).
 *
 * Chaque entrée de audit_log contient l'empreinte de l'entrée précédente :
 * hash = SHA-256(prev_hash | JSON canonique versionné de l'entrée), avec
 * prev_hash = NULL pour la genèse. L'écriture est sérialisée (verrou
 * transactionnel) et l'empreinte calculée depuis l'horodatage produit par
 * PostgreSQL, le tout dans une transaction. verifyChain() recalcule toute la
 * chaîne et signale les ruptures sans les réparer.
 */

export const HASH_LENGTH = 32;
const CANONICAL_VERSION = "v1";

export interface AuditEntry {
  actor: string;
  action: string;
  tool_id: string | null;
  payload: unknown;
  /** Horodatage ISO 8601 UTC, produit par PostgreSQL à l'insertion. */
  ts: string;
}

export interface ChainEntry extends AuditEntry {
  prev_hash: Buffer | null;
  hash: Buffer;
}

export interface AuditLogRow {
  id: string;
  prev_hash: Buffer | null;
  hash: Buffer;
  actor: string;
  action: string;
  tool_id: string | null;
  payload: unknown;
  ts: Date | string;
}

export interface ChainVerification {
  valid: boolean;
  entries: number;
  firstInvalidId: string | null;
}

/** JSON canonique versionné : clés triées, sans espace, types stricts. */
export function canonicalize(value: unknown): string {
  return `${CANONICAL_VERSION}:${canonicalJson(value)}`;
}

function canonicalJson(value: unknown): string {
  if (value === null) {
    return "null";
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalJson(item)).join(",")}]`;
  }
  switch (typeof value) {
    case "string":
      return JSON.stringify(value);
    case "boolean":
      return value ? "true" : "false";
    case "number":
      if (!Number.isFinite(value)) {
        throw new Error("canonicalize: non-finite number");
      }
      return JSON.stringify(value);
    case "object": {
      const entries = Object.entries(value as Record<string, unknown>)
        .filter(([, v]) => v !== undefined)
        .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
      return `{${entries
        .map(([k, v]) => `${JSON.stringify(k)}:${canonicalJson(v)}`)
        .join(",")}}`;
    }
    default:
      throw new Error("canonicalize: unsupported type");
  }
}

/**
 * Empreinte d'une entrée : SHA-256 de la concaténation non ambiguë de
 * prev_hash (32 octets, ou rien pour la genèse) et du JSON canonique versionné
 * de actor, action, tool_id, payload et ts.
 */
export function computeEntryHash(prevHash: Buffer | null, entry: AuditEntry): Buffer {
  if (prevHash !== null && prevHash.length !== HASH_LENGTH) {
    throw new Error("invalid prev_hash length");
  }
  const canonical = canonicalize({
    actor: entry.actor,
    action: entry.action,
    tool_id: entry.tool_id,
    payload: entry.payload ?? {},
    ts: entry.ts,
  });
  const hash = createHash("sha256");
  if (prevHash !== null) {
    hash.update(prevHash);
  }
  hash.update(canonical, "utf8");
  return hash.digest();
}

/**
 * Construit l'entrée suivante d'une chaîne (fonction pure, utilisée par
 * l'écriture en base et par les tests).
 */
export function appendEntry(
  chain: ChainEntry[],
  actor: string,
  action: string,
  toolId: string | null,
  payload: unknown,
  ts: string,
): ChainEntry {
  const last = chain.length > 0 ? chain[chain.length - 1] : undefined;
  const prevHash = last !== undefined ? last.hash : null;
  const entry: AuditEntry = { actor, action, tool_id: toolId, payload: payload ?? {}, ts };
  const hash = computeEntryHash(prevHash, entry);
  return { ...entry, prev_hash: prevHash, hash };
}

function normalizeTs(ts: Date | string): string {
  const date = ts instanceof Date ? ts : new Date(ts);
  return date.toISOString();
}

/**
 * Recalcule toute la chaîne à partir des lignes de audit_log (ordre id
 * croissant) et signale la première rupture : hash ou prev_hash incohérent,
 * horodatage illisible. Ne répare rien.
 */
export function verifyChain(rows: AuditLogRow[]): ChainVerification {
  let prev: Buffer | null = null;
  for (const row of rows) {
    try {
      if (row.hash.length !== HASH_LENGTH) {
        return { valid: false, entries: rows.length, firstInvalidId: row.id };
      }
      if (row.prev_hash === null) {
        if (prev !== null) {
          return { valid: false, entries: rows.length, firstInvalidId: row.id };
        }
      } else if (prev === null || !row.prev_hash.equals(prev)) {
        return { valid: false, entries: rows.length, firstInvalidId: row.id };
      }
      const expected = computeEntryHash(prev, {
        actor: row.actor,
        action: row.action,
        tool_id: row.tool_id,
        payload: row.payload ?? {},
        ts: normalizeTs(row.ts),
      });
      if (!expected.equals(row.hash)) {
        return { valid: false, entries: rows.length, firstInvalidId: row.id };
      }
      prev = row.hash;
    } catch {
      return { valid: false, entries: rows.length, firstInvalidId: row.id };
    }
  }
  return { valid: true, entries: rows.length, firstInvalidId: null };
}

/** Lit toute la chaîne en base, ordonnée par id. */
export async function fetchChain(db: DbClient): Promise<AuditLogRow[]> {
  return db.query<AuditLogRow>(
    `SELECT id, prev_hash, hash, actor, action, tool_id, payload, ts
     FROM audit_log ORDER BY id ASC`,
  );
}

/** Recalcule la chaîne complète stockée en base. */
export async function verifyChainInDb(db: DbClient): Promise<ChainVerification> {
  return verifyChain(await fetchChain(db));
}

function assertPayload(payload: unknown): asserts payload is Record<string, unknown> {
  if (typeof payload !== "object" || payload === null || Array.isArray(payload)) {
    throw new Error("audit payload must be a JSON object");
  }
}

/**
 * Ajoute une entrée à la chaîne. L'écriture est sérialisée par un verrou
 * transactionnel PostgreSQL (audit_log est append-only : aucun UPDATE n'est
 * possible sur la table) et validée dans la même transaction que l'insert :
 * deux événements concurrents ne peuvent pas partager le même prev_hash.
 * Le payload doit être un objet JSON expurgé de tout secret.
 */
export async function append(
  db: Db,
  actor: string,
  action: string,
  toolId: string | null,
  payload: Record<string, unknown> = {},
): Promise<Buffer> {
  assertPayload(payload);
  return db.withTransaction((client) => appendWithClient(client, actor, action, toolId, payload));
}

/**
 * Variante destinée aux mutations qui doivent être atomiques avec leur entrée
 * d'audit. L'appelant porte déjà la transaction PostgreSQL.
 */
export async function appendWithClient(
  client: DbClient,
  actor: string,
  action: string,
  toolId: string | null,
  payload: Record<string, unknown> = {},
): Promise<Buffer> {
  assertPayload(payload);
  await client.query("SELECT pg_advisory_xact_lock(hashtext('keso:audit_log')::bigint)");
  const last = await client.query<{ hash: Buffer }>(
    "SELECT hash FROM audit_log ORDER BY id DESC LIMIT 1",
  );
  const prevHash = last[0]?.hash ?? null;
  const nowRows = await client.query<{ ts: Date }>("SELECT now() AS ts");
  const now = nowRows[0];
  if (now === undefined) {
    throw new Error("SELECT now() returned no row");
  }
  const ts = now.ts.toISOString();
  const entry: AuditEntry = { actor, action, tool_id: toolId, payload, ts };
  const hash = computeEntryHash(prevHash, entry);
  await client.query(
    `INSERT INTO audit_log (prev_hash, hash, actor, action, tool_id, payload, ts)
     VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7)`,
    [prevHash, hash, actor, action, toolId, JSON.stringify(payload), ts],
  );
  return hash;
}
