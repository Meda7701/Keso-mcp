import { createCipheriv, createDecipheriv, randomBytes } from "node:crypto";

/**
 * Chiffrement AES-256-GCM des secrets (ex. le jeton Gitea dans config).
 *
 * La clé maître ne vient que de KESO_MASTER_KEY (32 octets encodés en base64) :
 * elle n'est jamais persistée en base, ni loggée, ni incluse dans une erreur.
 * Format stocké : base64(iv | tag | ciphertext) — nonce aléatoire de 96 bits,
 * tag de 128 bits. L'algorithme, la version de clé et le contexte d'usage sont
 * liés en AAD afin d'empêcher le déplacement d'un ciphertext vers un autre
 * usage ou une autre version de clé.
 */

export const ALGORITHM = "aes-256-gcm";
export const KEY_VERSION = 1;
export const MASTER_KEY_BYTES = 32;
const IV_LENGTH = 12; // nonce 96 bits, unique par chiffrement
const TAG_LENGTH = 16; // tag d'authentification 128 bits

/** Contexte d'usage du secret Gitea stocké dans la table config. */
export const GITEA_SECRET_CONTEXT = "config:gitea_token";

/** AAD canonique d'un secret de connecteur. L'id est validé par la config. */
export function connectorSecretContext(connectorId: string): string {
  return `config:connector.${connectorId}.secret`;
}

const BASE64_PATTERN = /^[A-Za-z0-9+/]+={0,2}$/;

function assertMasterKey(key: Buffer): void {
  if (key.length !== MASTER_KEY_BYTES) {
    throw new Error("invalid master key: 32 bytes required");
  }
}

/**
 * Lit la clé maître depuis l'environnement. Une clé absente, mal encodée ou
 * de mauvaise taille fait échouer la fonction (jamais un contournement).
 * Le message d'erreur ne contient aucun matériel de clé.
 */
export function loadMasterKey(env: NodeJS.ProcessEnv = process.env): Buffer {
  const raw = env.KESO_MASTER_KEY;
  if (raw === undefined || raw === "" || !BASE64_PATTERN.test(raw)) {
    throw new Error("KESO_MASTER_KEY is required (32 bytes, base64 encoded)");
  }
  const key = Buffer.from(raw, "base64");
  if (key.length !== MASTER_KEY_BYTES || key.toString("base64") !== raw) {
    throw new Error("KESO_MASTER_KEY is required (32 bytes, base64 encoded)");
  }
  return key;
}

/** AAD : lie algorithme, version de clé et contexte d'usage au ciphertext. */
function aad(context: string): Buffer {
  return Buffer.from(`${ALGORITHM}:v${KEY_VERSION}:${context}`, "utf8");
}

/**
 * Chiffre un secret. Retourne base64(iv | tag | ciphertext). Chaque appel
 * utilise un nonce aléatoire unique : deux chiffrements du même clair diffèrent.
 */
export function encryptSecret(plaintext: string, key: Buffer, context: string): string {
  assertMasterKey(key);
  const iv = randomBytes(IV_LENGTH);
  const cipher = createCipheriv(ALGORITHM, key, iv, { authTagLength: TAG_LENGTH });
  cipher.setAAD(aad(context));
  const ciphertext = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
  const tag = cipher.getAuthTag();
  return Buffer.concat([iv, tag, ciphertext]).toString("base64");
}

/**
 * Déchiffre un secret. Toute valeur invalide (format, tag, AAD, clé) lève une
 * erreur générique « decrypt_failed » qui ne révèle ni secret ni détail.
 */
export function decryptSecret(stored: string, key: Buffer, context: string): string {
  assertMasterKey(key);
  if (!BASE64_PATTERN.test(stored)) {
    throw new Error("decrypt_failed");
  }
  const raw = Buffer.from(stored, "base64");
  if (raw.length <= IV_LENGTH + TAG_LENGTH) {
    throw new Error("decrypt_failed");
  }
  const iv = raw.subarray(0, IV_LENGTH);
  const tag = raw.subarray(IV_LENGTH, IV_LENGTH + TAG_LENGTH);
  const ciphertext = raw.subarray(IV_LENGTH + TAG_LENGTH);
  const decipher = createDecipheriv(ALGORITHM, key, iv, { authTagLength: TAG_LENGTH });
  decipher.setAAD(aad(context));
  decipher.setAuthTag(tag);
  try {
    return Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString("utf8");
  } catch {
    throw new Error("decrypt_failed");
  }
}

/** Chiffre avec la clé maître de l'environnement (KESO_MASTER_KEY). */
export function encryptSecretWithEnv(
  plaintext: string,
  context: string,
  env: NodeJS.ProcessEnv = process.env,
): string {
  return encryptSecret(plaintext, loadMasterKey(env), context);
}

/** Déchiffre avec la clé maître de l'environnement (KESO_MASTER_KEY). */
export function decryptSecretWithEnv(
  stored: string,
  context: string,
  env: NodeJS.ProcessEnv = process.env,
): string {
  return decryptSecret(stored, loadMasterKey(env), context);
}
