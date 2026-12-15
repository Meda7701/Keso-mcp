import pg from "pg";

/**
 * Client PostgreSQL de Keso. Toute la donnée durable vit dans PostgreSQL :
 * ce module ne conserve en mémoire que le pool de connexions, jamais de
 * résultat de requête ni de secret.
 */

/** Requêteur minimal : satisfait par pg.Pool, pg.Client et l'objet `db`. */
export interface DbClient {
  query<Row>(text: string, params?: unknown[]): Promise<Row[]>;
}

/** Frontière complète : requêtes simples + transactions. */
export interface Db extends DbClient {
  withTransaction<T>(fn: (client: DbClient) => Promise<T>): Promise<T>;
}

let pool: pg.Pool | null = null;

export function getPool(): pg.Pool {
  if (pool === null) {
    const connectionString = process.env.DATABASE_URL;
    if (connectionString === undefined || connectionString === "") {
      throw new Error("DATABASE_URL is required");
    }
    pool = new pg.Pool({ connectionString });
  }
  return pool;
}

export async function query<Row>(text: string, params?: unknown[]): Promise<Row[]> {
  const result = await getPool().query(text, params);
  return result.rows as Row[];
}

export async function withTransaction<T>(fn: (client: DbClient) => Promise<T>): Promise<T> {
  const client = await getPool().connect();
  const tx: DbClient = {
    query: async <Row>(text: string, params?: unknown[]): Promise<Row[]> => {
      const result = await client.query(text, params);
      return result.rows as Row[];
    },
  };
  try {
    await client.query("BEGIN");
    const value = await fn(tx);
    await client.query("COMMIT");
    return value;
  } catch (error) {
    await client.query("ROLLBACK");
    throw error;
  } finally {
    client.release();
  }
}

export async function closePool(): Promise<void> {
  if (pool !== null) {
    const current = pool;
    pool = null;
    await current.end();
  }
}

export const db: Db = { query, withTransaction };
