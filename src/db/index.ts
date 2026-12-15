/** Frontière de l'accès à PostgreSQL et du journal d'audit. */
export {
  db,
  getPool,
  query,
  withTransaction,
  closePool,
  type Db,
  type DbClient,
} from "./client.js";
export {
  DEFAULT_MIGRATIONS_DIR,
  appliedVersions,
  ensureMigrationsTable,
  loadMigrations,
  runMigrations,
  selectPending,
  stripTransactionStatements,
  type Migration,
} from "./migrate.js";
