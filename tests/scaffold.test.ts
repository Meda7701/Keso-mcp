import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { describe, expect, test } from "vitest";

const projectRoot = fileURLToPath(new URL("..", import.meta.url));

describe("scaffold", () => {
  test(
    "le projet TypeScript compile",
    () => {
      expect(() => {
        execFileSync(process.execPath, ["node_modules/typescript/bin/tsc", "-p", "tsconfig.json"], {
          cwd: projectRoot,
          encoding: "utf8",
          stdio: "pipe",
        });
      }).not.toThrow();
    },
    30_000,
  );
});
