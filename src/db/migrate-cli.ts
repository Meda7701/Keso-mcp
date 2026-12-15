import { closePool } from "./client.js";
import { runMigrations } from "./migrate.js";

async function main(): Promise<void> {
  const applied = await runMigrations();
  console.info(JSON.stringify({ event: "migrations_complete", applied }));
}

void main()
  .catch((error: unknown) => {
    console.error(JSON.stringify({ event: "migrations_failed", error: error instanceof Error ? error.message : "unknown" }));
    process.exitCode = 1;
  })
  .finally(async () => closePool());
