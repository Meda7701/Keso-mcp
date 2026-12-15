import { readdir, readFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { query, withTransaction } from "./client.js";

/**
 * Runner de migrations : applique les fichiers SQL de db/migrations/ dans
 * l'ordre lexicographique, chacun dans une transaction atomique avec
 * l'enregistrement de sa version dans schema_migrations.
 *
 * Les migrations s'exécutent avec un rôle privilégié (création d'objets) ;
 * le rôle applicatif keso_app n'a aucun droit CREATE sur le schéma public.
 */

export const DEFAULT_MIGRATIONS_DIR = fileURLToPath(
  new URL("../../db/migrations/", import.meta.url),
);

const MIGRATIONS_TABLE = "schema_migrations";

export interface Migration {
  /** Nom du fichier sans l'extension .sql, ex. « 0001_init ». */
  version: string;
  sql: string;
}

export async function loadMigrations(
  dir: string = process.env.KESO_MIGRATIONS_DIR ?? DEFAULT_MIGRATIONS_DIR,
): Promise<Migration[]> {
  const entries = await readdir(dir);
  const files = entries.filter((entry) => entry.endsWith(".sql")).sort();
  return Promise.all(
    files.map(async (file) => ({
      version: file.replace(/\.sql$/, ""),
      sql: await readFile(path.join(dir, file), "utf8"),
    })),
  );
}

/**
 * Retire les lignes `BEGIN;` / `COMMIT;` autonomes du fichier : la transaction
 * est portée par le runner, qui valide la migration et sa version ensemble.
 */
export function stripTransactionStatements(sql: string): string {
  return sql
    .split("\n")
    .filter((line) => !/^\s*(BEGIN|COMMIT)\s*;?\s*$/i.test(line))
    .join("\n");
}

export async function ensureMigrationsTable(): Promise<void> {
  await query(
    `CREATE TABLE IF NOT EXISTS ${MIGRATIONS_TABLE} (
      version text PRIMARY KEY,
      applied_at timestamptz NOT NULL DEFAULT now()
    )`,
  );
}

export async function appliedVersions(): Promise<string[]> {
  const rows = await query<{ version: string }>(
    `SELECT version FROM ${MIGRATIONS_TABLE} ORDER BY version`,
  );
  return rows.map((row) => row.version);
}

export function selectPending(migrations: Migration[], applied: Set<string>): Migration[] {
  return migrations.filter((migration) => !applied.has(migration.version));
}

/**
 * Applique les migrations en attente et retourne leurs versions. Chaque
 * migration est exécutée dans une transaction unique qui insère aussi la
 * ligne de schema_migrations : jamais appliquée à moitié.
 */
export async function runMigrations(
  dir: string = process.env.KESO_MIGRATIONS_DIR ?? DEFAULT_MIGRATIONS_DIR,
): Promise<string[]> {
  const migrations = await loadMigrations(dir);
  await ensureMigrationsTable();
  const applied = new Set(await appliedVersions());
  const pending = selectPending(migrations, applied);

  const done: string[] = [];
  for (const migration of pending) {
    await withTransaction(async (tx) => {
      await tx.query(stripTransactionStatements(migration.sql));
      await tx.query(`INSERT INTO ${MIGRATIONS_TABLE} (version) VALUES ($1)`, [
        migration.version,
      ]);
    });
    done.push(migration.version);
  }
  return done;
}
