import { createHash, randomBytes } from "node:crypto";
import { describe, expect, it } from "vitest";
import type { Db, DbClient } from "../../src/db/client.js";
import {
  append,
  appendEntry,
  canonicalize,
  computeEntryHash,
  verifyChain,
  verifyChainInDb,
  type AuditLogRow,
  type ChainEntry,
} from "../../src/security/audit.js";

function toRow(entry: ChainEntry, id: string): AuditLogRow {
  return {
    id,
    prev_hash: entry.prev_hash,
    hash: entry.hash,
    actor: entry.actor,
    action: entry.action,
    tool_id: entry.tool_id,
    payload: entry.payload,
    ts: new Date(entry.ts),
  };
}

/** Base en mémoire qui émule audit_log et la transaction d'append. */
function createAuditStore() {
  const rows: AuditLogRow[] = [];
  let nextId = 1;
  const client: DbClient = {
    query: <Row>(text: string, params?: unknown[]): Promise<Row[]> => {
      if (text.includes("pg_advisory_xact_lock")) {
        return Promise.resolve([]);
      }
      if (text.startsWith("SELECT hash FROM audit_log")) {
        const last = rows.length > 0 ? rows[rows.length - 1] : undefined;
        return Promise.resolve(
          (last !== undefined ? [{ hash: last.hash }] : []) as unknown as Row[],
        );
      }
      if (text.startsWith("SELECT now()")) {
        return Promise.resolve([{ ts: new Date() }] as unknown as Row[]);
      }
      if (text.startsWith("INSERT INTO audit_log")) {
        const [prevHash, hash, actor, action, toolId, payloadJson, ts] = params as [
          Buffer | null,
          Buffer,
          string,
          string,
          string | null,
          string,
          string,
        ];
        rows.push({
          id: String(nextId++),
          prev_hash: prevHash,
          hash,
          actor,
          action,
          tool_id: toolId,
          payload: JSON.parse(payloadJson) as unknown,
          ts: new Date(ts),
        });
        return Promise.resolve([]);
      }
      if (text.includes("FROM audit_log ORDER BY id ASC")) {
        return Promise.resolve(rows as unknown as Row[]);
      }
      return Promise.reject(new Error(`unexpected query: ${text}`));
    },
  };
  const db: Db = {
    query: <Row>(text: string, params?: unknown[]): Promise<Row[]> => client.query<Row>(text, params),
    withTransaction: async <T>(fn: (c: DbClient) => Promise<T>): Promise<T> => fn(client),
  };
  return { db, rows };
}

describe("canonicalize", () => {
  it("est versionné et indépendant de l'ordre des clés", () => {
    const a = canonicalize({ b: 1, a: { d: [1, "x"], c: null } });
    const b = canonicalize({ a: { c: null, d: [1, "x"] }, b: 1 });
    expect(a).toBe(b);
    expect(a.startsWith("v1:")).toBe(true);
  });

  it("distingue les types et préserve l'ordre des tableaux", () => {
    expect(canonicalize({ a: [1, 2] })).not.toBe(canonicalize({ a: [2, 1] }));
    expect(canonicalize({ a: "1" })).not.toBe(canonicalize({ a: 1 }));
    expect(canonicalize({ a: null })).not.toBe(canonicalize({}));
  });
});

describe("computeEntryHash", () => {
  const entry = {
    actor: "agent:keso",
    action: "tool.call",
    tool_id: "gitea:issues:list",
    payload: { repo: "homelab/infra" },
    ts: "2026-01-01T00:00:00.000Z",
  };

  it("chaîne SHA-256(prev_hash | JSON canonique)", () => {
    const prev = randomBytes(32);
    const expected = createHash("sha256")
      .update(prev)
      .update(canonicalize(entry), "utf8")
      .digest();
    expect(computeEntryHash(prev, entry).equals(expected)).toBe(true);
  });

  it("genesis : prev_hash NULL, hash du seul JSON canonique", () => {
    const expected = createHash("sha256").update(canonicalize(entry), "utf8").digest();
    expect(computeEntryHash(null, entry).equals(expected)).toBe(true);
  });

  it("rejette un prev_hash qui ne fait pas 32 octets", () => {
    expect(() => computeEntryHash(randomBytes(16), entry)).toThrow(/prev_hash/);
  });
});

describe("appendEntry / verifyChain", () => {
  it("construit une chaîne valide et la vérifie", () => {
    const chain: ChainEntry[] = [];
    chain.push(appendEntry(chain, "agent:keso", "auth.ok", null, {}, "2026-01-01T00:00:00.000Z"));
    chain.push(
      appendEntry(chain, "agent:keso", "tool.call", "gitea:issues:list", { n: 3 }, "2026-01-01T00:00:01.000Z"),
    );
    chain.push(appendEntry(chain, "admin", "token.revoke", null, { id: "7" }, "2026-01-01T00:00:02.000Z"));

    expect(chain[0]?.prev_hash).toBeNull();
    expect(chain[1]?.prev_hash?.equals(chain[0]?.hash as Buffer)).toBe(true);

    const rows = chain.map((entry, index) => toRow(entry, String(index + 1)));
    const result = verifyChain(rows);
    expect(result).toEqual({ valid: true, entries: 3, firstInvalidId: null });
  });

  it("détecte un payload modifié (tamper)", () => {
    const chain: ChainEntry[] = [];
    chain.push(appendEntry(chain, "a", "e1", null, { v: 1 }, "2026-01-01T00:00:00.000Z"));
    chain.push(appendEntry(chain, "a", "e2", "tool:x", { v: 2 }, "2026-01-01T00:00:01.000Z"));
    chain.push(appendEntry(chain, "a", "e3", null, {}, "2026-01-01T00:00:02.000Z"));
    const rows = chain.map((entry, index) => toRow(entry, String(index + 1)));

    const tampered = rows.map((row) => ({ ...row }));
    const second = tampered[1];
    if (second !== undefined) {
      second.payload = { v: 999 };
    }
    const result = verifyChain(tampered);
    expect(result.valid).toBe(false);
    expect(result.firstInvalidId).toBe("2");
  });

  it("détecte un hash modifié ou un prev_hash rompu", () => {
    const chain: ChainEntry[] = [];
    chain.push(appendEntry(chain, "a", "e1", null, {}, "2026-01-01T00:00:00.000Z"));
    chain.push(appendEntry(chain, "a", "e2", null, {}, "2026-01-01T00:00:01.000Z"));
    const rows = chain.map((entry, index) => toRow(entry, String(index + 1)));

    const badHash = rows.map((row) => ({ ...row }));
    const first = badHash[0];
    if (first !== undefined) {
      first.hash = randomBytes(32);
    }
    expect(verifyChain(badHash).valid).toBe(false);

    const badPrev = rows.map((row) => ({ ...row }));
    const second = badPrev[1];
    if (second !== undefined) {
      second.prev_hash = randomBytes(32);
    }
    const result = verifyChain(badPrev);
    expect(result.valid).toBe(false);
    expect(result.firstInvalidId).toBe("2");
  });

  it("détecte une entrée supprimée au milieu de la chaîne", () => {
    const chain: ChainEntry[] = [];
    for (let i = 0; i < 3; i += 1) {
      chain.push(
        appendEntry(chain, "a", `e${i}`, null, {}, `2026-01-01T00:00:0${i}.000Z`),
      );
    }
    const rows = chain.map((entry, index) => toRow(entry, String(index + 1)));
    const shortened = [rows[0], rows[2]].map((row) => (row === undefined ? row : { ...row }));
    const result = verifyChain(shortened.filter((row) => row !== undefined));
    expect(result.valid).toBe(false);
    expect(result.firstInvalidId).toBe("3");
  });
});

describe("append / verifyChainInDb (base émulée)", () => {
  it("ajoute des entrées chaînées puis vérifie toute la chaîne en base", async () => {
    const { db, rows } = createAuditStore();
    await append(db, "agent:keso", "auth.ok", null, {});
    await append(db, "agent:keso", "tool.call", "gitea:issues:list", { repo: "infra" });
    await append(db, "admin", "token.revoke", null, { token_id: "7" });

    expect(rows).toHaveLength(3);
    expect(rows[0]?.prev_hash).toBeNull();
    expect(rows[1]?.prev_hash?.equals(rows[0]?.hash as Buffer)).toBe(true);

    const result = await verifyChainInDb(db);
    expect(result).toEqual({ valid: true, entries: 3, firstInvalidId: null });
  });

  it("signale la rupture après altération d'une ligne en base", async () => {
    const { db, rows } = createAuditStore();
    await append(db, "agent:keso", "auth.ok", null, {});
    await append(db, "agent:keso", "tool.call", "gitea:repo:read", { repo: "infra" });

    const target = rows[1];
    if (target !== undefined) {
      target.action = "tool.call.modified";
    }
    const result = await verifyChainInDb(db);
    expect(result.valid).toBe(false);
    expect(result.firstInvalidId).toBe("2");
  });

  it("rejette un payload qui n'est pas un objet JSON", async () => {
    const { db } = createAuditStore();
    await expect(
      append(db, "a", "e", null, ["pas", "un", "objet"] as unknown as Record<string, unknown>),
    ).rejects.toThrow(/payload/);
  });
});
