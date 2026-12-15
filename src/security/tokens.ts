import { createHash, randomBytes } from "node:crypto";
import type { DbClient } from "../db/client.js";

/**
 * Jetons d'API Keso.
 *
 * Le jeton en clair (`kes_` + 32 octets aléatoires en base64url) n'est affiché
 * qu'une fois à la création. PostgreSQL ne conserve que son empreinte
 * SHA-256 binaire (32 octets) dans api_tokens.hash_sha256 : jamais le jeton
 * lui-même, ni dans les logs ni dans les erreurs. Tout refus (jeton inconnu,
 * mal formé ou révoqué) est indistinguable.
 */

export const TOKEN_PREFIX = "kes_";
export const TOKEN_RANDOM_BYTES = 32;
/** 32 octets en base64url sans remplissage = 43 caractères. */
const TOKEN_PATTERN = /^kes_[A-Za-z0-9_-]{43}$/;

export interface ApiTokenRow {
  id: string;
  name: string;
  hash_sha256: Buffer;
  scopes: unknown;
  created_at: Date;
  revoked_at: Date | null;
}

export interface IssuedToken {
  id: string;
  name: string;
  scopes: string[];
  /** Jeton en clair : à afficher une seule fois, jamais persisté ni loggé. */
  token: string;
}

export interface ValidatedToken {
  id: string;
  name: string;
  scopes: string[];
}

export class ScopeDeniedError extends Error {
  constructor(readonly toolId: string) {
    super("scope_denied");
    this.name = "ScopeDeniedError";
  }
}

/** Génère un jeton : `kes_` + base64url(32 octets CSPRNG), sans remplissage. */
export function generateToken(): string {
  return TOKEN_PREFIX + randomBytes(TOKEN_RANDOM_BYTES).toString("base64url");
}

/** Empreinte SHA-256 binaire (32 octets) du jeton complet. */
export function hashToken(token: string): Buffer {
  return createHash("sha256").update(token, "utf8").digest();
}

export function isWellFormedToken(token: string): boolean {
  return TOKEN_PATTERN.test(token);
}

/**
 * Valide une liste de scopes : tableau de tool_id non vides. Toute autre
 * forme (liste absente, non tableau, élément non chaîne) est rejetée.
 */
export function normalizeScopes(scopes: unknown): string[] | null {
  if (!Array.isArray(scopes)) {
    return null;
  }
  const normalized: string[] = [];
  for (const scope of scopes) {
    if (typeof scope !== "string" || scope.length === 0) {
      return null;
    }
    normalized.push(scope);
  }
  return normalized;
}

/**
 * Crée un jeton et insère uniquement son empreinte. Retourne le jeton en clair
 * (à usage unique) avec les métadonnées publiques.
 */
export async function createToken(
  db: DbClient,
  name: string,
  scopes: string[],
): Promise<IssuedToken> {
  const normalized = normalizeScopes(scopes);
  if (normalized === null) {
    throw new Error("scopes must be an array of non-empty tool ids");
  }
  const token = generateToken();
  const rows = await db.query<ApiTokenRow>(
    `INSERT INTO api_tokens (name, hash_sha256, scopes)
     VALUES ($1, $2, $3::jsonb)
     RETURNING id, name, scopes`,
    [name, hashToken(token), JSON.stringify(normalized)],
  );
  const row = rows[0];
  if (row === undefined) {
    throw new Error("api_tokens insert returned no row");
  }
  return { id: row.id, name: row.name, scopes: normalized, token };
}

/**
 * Valide un jeton présenté : lookup par empreinte, refus si inconnu, mal formé
 * ou révoqué (revoked_at non nul). Retourne null dans tous les cas de refus,
 * sans les distinguer.
 */
export async function validateToken(
  db: DbClient,
  presented: string,
): Promise<ValidatedToken | null> {
  if (!isWellFormedToken(presented)) {
    return null;
  }
  const rows = await db.query<ApiTokenRow>(
    `SELECT id, name, scopes, revoked_at FROM api_tokens WHERE hash_sha256 = $1`,
    [hashToken(presented)],
  );
  const row = rows[0];
  if (row === undefined || row.revoked_at !== null) {
    return null;
  }
  const scopes = normalizeScopes(row.scopes);
  if (scopes === null) {
    return null;
  }
  return { id: row.id, name: row.name, scopes };
}

/** Révoque un jeton (revoked_at = now()). Retourne false si inconnu ou déjà révoqué. */
export async function revokeToken(db: DbClient, presented: string): Promise<boolean> {
  if (!isWellFormedToken(presented)) {
    return false;
  }
  const rows = await db.query<{ id: string }>(
    `UPDATE api_tokens SET revoked_at = now()
     WHERE hash_sha256 = $1 AND revoked_at IS NULL
     RETURNING id`,
    [hashToken(presented)],
  );
  return rows.length > 0;
}

/**
 * Vérification de scope : correspondance exacte d'un tool_id dans la liste des
 * scopes du jeton. REFUS PAR DÉFAUT : liste absente ou mal formée, tool_id
 * vide ou absent → false. Aucun droit implicite, aucun joker.
 */
export function hasScope(scopes: unknown, toolId: string): boolean {
  const normalized = normalizeScopes(scopes);
  if (normalized === null || toolId.length === 0) {
    return false;
  }
  return normalized.includes(toolId);
}

/** Exige le scope : lève ScopeDeniedError en cas de refus par défaut. */
export function requireScope(scopes: unknown, toolId: string): void {
  if (!hasScope(scopes, toolId)) {
    throw new ScopeDeniedError(toolId);
  }
}
