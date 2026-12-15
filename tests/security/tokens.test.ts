import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import type { DbClient } from "../../src/db/client.js";
import {
  ScopeDeniedError,
  createToken,
  generateToken,
  hasScope,
  hashToken,
  isWellFormedToken,
  normalizeScopes,
  requireScope,
  revokeToken,
  validateToken,
} from "../../src/security/tokens.js";

interface StoredToken {
  id: string;
  name: string;
  hash_sha256: Buffer;
  scopes: string[];
  created_at: Date;
  revoked_at: Date | null;
}

/** Base en mémoire : ne stocke que l'empreinte, comme api_tokens. */
function createTokenStore() {
  const rows: StoredToken[] = [];
  let nextId = 1;
  const db: DbClient = {
    query: <Row>(text: string, params?: unknown[]): Promise<Row[]> => {
      if (text.startsWith("INSERT INTO api_tokens")) {
        const [name, hash, scopesJson] = params as [string, Buffer, string];
        const row: StoredToken = {
          id: String(nextId++),
          name,
          hash_sha256: hash,
          scopes: JSON.parse(scopesJson) as string[],
          created_at: new Date(),
          revoked_at: null,
        };
        rows.push(row);
        return Promise.resolve([{ id: row.id, name: row.name, scopes: row.scopes }] as unknown as Row[]);
      }
      if (text.includes("FROM api_tokens WHERE hash_sha256")) {
        const [hash] = params as [Buffer];
        return Promise.resolve(
          rows
            .filter((row) => row.hash_sha256.equals(hash))
            .map((row) => ({
              id: row.id,
              name: row.name,
              scopes: row.scopes,
              revoked_at: row.revoked_at,
            })) as unknown as Row[],
        );
      }
      if (text.startsWith("UPDATE api_tokens")) {
        const [hash] = params as [Buffer];
        const revoked: { id: string }[] = [];
        for (const row of rows) {
          if (row.hash_sha256.equals(hash) && row.revoked_at === null) {
            row.revoked_at = new Date();
            revoked.push({ id: row.id });
          }
        }
        return Promise.resolve(revoked as unknown as Row[]);
      }
      return Promise.reject(new Error(`unexpected query: ${text}`));
    },
  };
  return { db, rows };
}

describe("generateToken", () => {
  it("génère kes_ + 43 caractères base64url sans remplissage", () => {
    const token = generateToken();
    expect(token).toMatch(/^kes_[A-Za-z0-9_-]{43}$/);
  });

  it("génère des jetons uniques", () => {
    const tokens = new Set(Array.from({ length: 2000 }, () => generateToken()));
    expect(tokens.size).toBe(2000);
  });
});

describe("hashToken / isWellFormedToken", () => {
  it("produit une empreinte SHA-256 de 32 octets", () => {
    const token = generateToken();
    const hash = hashToken(token);
    expect(hash).toHaveLength(32);
    expect(hash.toString("hex")).toBe(createHash("sha256").update(token, "utf8").digest("hex"));
  });

  it("rejette les jetons mal formés", () => {
    expect(isWellFormedToken("")).toBe(false);
    expect(isWellFormedToken("kes_")).toBe(false);
    expect(isWellFormedToken("kes_abc")).toBe(false);
    expect(isWellFormedToken(`kes_${"A".repeat(43)}=`)).toBe(false);
    expect(isWellFormedToken(`xkes_${"A".repeat(43)}`)).toBe(false);
    expect(isWellFormedToken(generateToken())).toBe(true);
  });
});

describe("createToken / validateToken", () => {
  it("valide un jeton émis et ne stocke que son empreinte", async () => {
    const { db, rows } = createTokenStore();
    const issued = await createToken(db, "CI homelab", ["gitea:issues:read", "gitea:repo:read"]);

    expect(issued.token).toMatch(/^kes_/);
    expect(rows).toHaveLength(1);
    const stored = rows[0];
    expect(stored).toBeDefined();
    if (stored !== undefined) {
      expect(stored.hash_sha256.equals(hashToken(issued.token))).toBe(true);
      expect(JSON.stringify(rows)).not.toContain(issued.token);
    }

    const validated = await validateToken(db, issued.token);
    expect(validated).not.toBeNull();
    expect(validated?.id).toBe(issued.id);
    expect(validated?.scopes).toEqual(["gitea:issues:read", "gitea:repo:read"]);
  });

  it("refuse un jeton inconnu, même bien formé", async () => {
    const { db } = createTokenStore();
    expect(await validateToken(db, generateToken())).toBeNull();
  });

  it("refuse un jeton mal formé sans le rechercher", async () => {
    const { db } = createTokenStore();
    expect(await validateToken(db, "kes_pas-un-jeton")).toBeNull();
    expect(await validateToken(db, "")).toBeNull();
  });

  it("refuse un jeton révoqué de façon indistinguable d'un inconnu", async () => {
    const { db } = createTokenStore();
    const issued = await createToken(db, "révocable", ["gitea:issues:read"]);
    expect(await revokeToken(db, issued.token)).toBe(true);
    expect(await revokeToken(db, issued.token)).toBe(false);
    expect(await validateToken(db, issued.token)).toBeNull();
    expect(await validateToken(db, generateToken())).toBeNull();
  });

  it("rejette une liste de scopes mal formée à la création", async () => {
    const { db } = createTokenStore();
    await expect(createToken(db, "x", [""])).rejects.toThrow(/scopes/);
    await expect(createToken(db, "x", ["ok", 42] as unknown as string[])).rejects.toThrow(
      /scopes/,
    );
  });
});

describe("scopes", () => {
  it("accepte un tool_id présent, refuse tout le reste (refus par défaut)", () => {
    expect(hasScope(["a", "b"], "a")).toBe(true);
    expect(hasScope(["a", "b"], "c")).toBe(false);
    expect(hasScope([], "a")).toBe(false);
    expect(hasScope(null, "a")).toBe(false);
    expect(hasScope(undefined, "a")).toBe(false);
    expect(hasScope("a", "a")).toBe(false);
    expect(hasScope(["a"], "")).toBe(false);
    expect(hasScope(["*"], "a")).toBe(false);
  });

  it("requireScope lève ScopeDeniedError sauf correspondance exacte", () => {
    expect(() => requireScope(["gitea:issues:read"], "gitea:issues:read")).not.toThrow();
    expect(() => requireScope(["gitea:issues:read"], "gitea:issues:write")).toThrow(
      ScopeDeniedError,
    );
    try {
      requireScope([], "gitea:issues:read");
      expect.unreachable();
    } catch (error) {
      expect(error).toBeInstanceOf(ScopeDeniedError);
      expect((error as ScopeDeniedError).toolId).toBe("gitea:issues:read");
    }
  });

  it("normalizeScopes valide le tableau de tool_id", () => {
    expect(normalizeScopes(["a", "b"])).toEqual(["a", "b"]);
    expect(normalizeScopes([])).toEqual([]);
    expect(normalizeScopes("a")).toBeNull();
    expect(normalizeScopes(null)).toBeNull();
    expect(normalizeScopes(["a", 1])).toBeNull();
    expect(normalizeScopes([""])).toBeNull();
  });
});
