import { describe, expect, it } from "vitest";
import { loadMigrations } from "../../src/db/migrate.js";

describe("migrations SQL (loadMigrations)", () => {
  it("charge les fichiers .sql de db/migrations dans l'ordre lexicographique", async () => {
    const migrations = await loadMigrations();
    const versions = migrations.map((migration) => migration.version);
    expect(versions).toEqual([...versions].sort());
    expect(versions).toContain("0001_init");
    expect(versions).toContain("0002_roles");
    expect(versions).toContain("0003_audit_append_only");
    expect(versions).toContain("0004_api_tokens_delete");
    for (const migration of migrations) {
      expect(migration.sql.length).toBeGreaterThan(0);
    }
  });

  it("0003_audit_append_only rend audit_log append-only au niveau de la base", async () => {
    const migrations = await loadMigrations();
    const migration = migrations.find((m) => m.version === "0003_audit_append_only");
    expect(migration).toBeDefined();
    const sql = migration?.sql ?? "";

    // Une entrée ne peut être référencée comme précédente qu'une seule fois :
    // contrainte UNIQUE nommée sur prev_hash (les NULL de la genèse ne comptent
    // pas dans une contrainte UNIQUE en PostgreSQL).
    expect(sql).toMatch(
      /ALTER TABLE audit_log\s+ADD CONSTRAINT audit_log_prev_hash_unique UNIQUE \(prev_hash\)/i,
    );

    // Une seule genèse : index unique partiel sur la ligne prev_hash IS NULL.
    expect(sql).toMatch(
      /CREATE UNIQUE INDEX audit_log_single_genesis_idx\s+ON audit_log \(id\)\s+WHERE prev_hash IS NULL/i,
    );

    // Triggers append-only, tant qu'ils sont actifs : trigger combiné
    // BEFORE UPDATE OR DELETE FOR EACH STATEMENT et BEFORE TRUNCATE
    // FOR EACH STATEMENT, qui lèvent une exception.
    // Garantie bornée : le propriétaire/superutilisateur peut les désactiver
    // (ALTER TABLE ... DISABLE TRIGGER / DROP TRIGGER) et reste un acteur
    // d'administration de confiance ; la protection absolue ne vaut que pour
    // le rôle applicatif keso_app (REVOKE ALL de la migration 0002, puis
    // GRANT SELECT, INSERT uniquement).
    expect(sql).toMatch(/audit_log_append_only_guard/);
    expect(sql).toMatch(/BEFORE UPDATE OR DELETE ON audit_log\s+FOR EACH STATEMENT/i);
    expect(sql).toMatch(/BEFORE TRUNCATE ON audit_log\s+FOR EACH STATEMENT/i);
    expect(sql).toMatch(/RAISE EXCEPTION/i);
  });

  it("0004_api_tokens_delete autorise uniquement la suppression des jetons", async () => {
    const migrations = await loadMigrations();
    const migration = migrations.find((m) => m.version === "0004_api_tokens_delete");
    expect(migration).toBeDefined();
    const sql = migration?.sql ?? "";

    expect(sql).toMatch(/GRANT DELETE ON api_tokens TO keso_app/i);
    expect(sql).not.toMatch(/(?:GRANT|REVOKE)[^;]*audit_log/i);
  });
});
