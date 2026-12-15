import { randomBytes } from "node:crypto";
import { describe, expect, it } from "vitest";
import {
  GITEA_SECRET_CONTEXT,
  MASTER_KEY_BYTES,
  decryptSecret,
  decryptSecretWithEnv,
  encryptSecret,
  encryptSecretWithEnv,
  loadMasterKey,
} from "../../src/security/crypto.js";

const CONTEXT = GITEA_SECRET_CONTEXT;

function testKey(): Buffer {
  return randomBytes(MASTER_KEY_BYTES);
}

describe("loadMasterKey", () => {
  it("lit une clé de 32 octets encodée en base64", () => {
    const key = testKey();
    const env = { KESO_MASTER_KEY: key.toString("base64") };
    expect(loadMasterKey(env).equals(key)).toBe(true);
  });

  it("refuse une clé absente, mal encodée ou de mauvaise taille", () => {
    expect(() => loadMasterKey({})).toThrow(/KESO_MASTER_KEY/);
    expect(() => loadMasterKey({ KESO_MASTER_KEY: "" })).toThrow(/KESO_MASTER_KEY/);
    expect(() => loadMasterKey({ KESO_MASTER_KEY: "!!!pas-base64!!!" })).toThrow(
      /KESO_MASTER_KEY/,
    );
    expect(() =>
      loadMasterKey({ KESO_MASTER_KEY: randomBytes(16).toString("base64") }),
    ).toThrow(/KESO_MASTER_KEY/);
  });

  it("ne divulgue jamais le matériel de clé dans l'erreur", () => {
    const raw = randomBytes(16).toString("base64");
    try {
      loadMasterKey({ KESO_MASTER_KEY: raw });
      expect.unreachable();
    } catch (error) {
      expect(error).toBeInstanceOf(Error);
      expect((error as Error).message).not.toContain(raw);
    }
  });
});

describe("encryptSecret / decryptSecret", () => {
  it("fait le round-trip AES-256-GCM", () => {
    const key = testKey();
    const plaintext = "gitea-access-token-123456";
    const stored = encryptSecret(plaintext, key, CONTEXT);
    expect(decryptSecret(stored, key, CONTEXT)).toBe(plaintext);
  });

  it("stocke base64(iv 12 | tag 16 | ciphertext)", () => {
    const key = testKey();
    const plaintext = "secret";
    const stored = encryptSecret(plaintext, key, CONTEXT);
    expect(stored).toMatch(/^[A-Za-z0-9+/]+={0,2}$/);
    const raw = Buffer.from(stored, "base64");
    expect(raw).toHaveLength(12 + 16 + Buffer.byteLength(plaintext, "utf8"));
  });

  it("utilise un nonce aléatoire unique par chiffrement", () => {
    const key = testKey();
    const first = encryptSecret("même clair", key, CONTEXT);
    const second = encryptSecret("même clair", key, CONTEXT);
    expect(first).not.toBe(second);
    expect(decryptSecret(first, key, CONTEXT)).toBe("même clair");
    expect(decryptSecret(second, key, CONTEXT)).toBe("même clair");
  });

  it("détecte toute altération du ciphertext (tag GCM)", () => {
    const key = testKey();
    const stored = encryptSecret("intègre", key, CONTEXT);
    const raw = Buffer.from(stored, "base64");
    const last = raw[raw.length - 1];
    if (last === undefined) {
      throw new Error("ciphertext unexpectedly empty");
    }
    raw[raw.length - 1] = last ^ 0xff;
    const tampered = raw.toString("base64");
    expect(() => decryptSecret(tampered, key, CONTEXT)).toThrow("decrypt_failed");
  });

  it("refuse un autre contexte d'usage (AAD)", () => {
    const key = testKey();
    const stored = encryptSecret("secret", key, CONTEXT);
    expect(() => decryptSecret(stored, key, "config:autre_secret")).toThrow("decrypt_failed");
  });

  it("refuse une autre clé maître", () => {
    const stored = encryptSecret("secret", testKey(), CONTEXT);
    expect(() => decryptSecret(stored, testKey(), CONTEXT)).toThrow("decrypt_failed");
  });

  it("refuse une entrée tronquée ou mal formée", () => {
    const key = testKey();
    expect(() => decryptSecret("aGVsbG8=", key, CONTEXT)).toThrow("decrypt_failed");
    expect(() => decryptSecret("!!!", key, CONTEXT)).toThrow("decrypt_failed");
  });

  it("refuse une clé de mauvaise taille", () => {
    expect(() => encryptSecret("x", randomBytes(16), CONTEXT)).toThrow(/master key/);
    expect(() => decryptSecret("aGVsbG8gd29ybGQgd29ybGQh", randomBytes(16), CONTEXT)).toThrow(
      /master key/,
    );
  });
});

describe("variantes avec KESO_MASTER_KEY en environnement", () => {
  it("round-trip via l'environnement, sans persister la clé", () => {
    const key = testKey();
    const env = { KESO_MASTER_KEY: key.toString("base64") };
    const stored = encryptSecretWithEnv("jeton-gitea", CONTEXT, env);
    expect(decryptSecretWithEnv(stored, CONTEXT, env)).toBe("jeton-gitea");
    expect(JSON.stringify({ stored })).not.toContain(key.toString("base64"));
  });

  it("échoue si la clé est absente de l'environnement", () => {
    expect(() => encryptSecretWithEnv("x", CONTEXT, {})).toThrow(/KESO_MASTER_KEY/);
    expect(() => decryptSecretWithEnv("aGVsbG8=", CONTEXT, {})).toThrow(/KESO_MASTER_KEY/);
  });
});
