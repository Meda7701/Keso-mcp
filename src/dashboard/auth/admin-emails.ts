/**
 * Liste des identités administrateur du dashboard (`KESO_DASHBOARD_ADMIN_EMAILS`
 * / clé de config dynamique `dashboardAdminEmails`).
 *
 * Une entrée est une adresse e-mail (comparaison `cloudflare-access`) ou un
 * identifiant proxy-trust — la valeur exacte de `Remote-User` /
 * `X-Forwarded-User`, typiquement le nom d'utilisateur transmis par Authelia :
 * chaîne non vide après trim, sans espace, sans virgule, sans caractère de
 * contrôle, de longueur bornée.
 *
 * Fail-closed : liste absente ou vide = aucun administrateur. Seule une identité
 * authentifiée dont la valeur, normalisée en minuscules, figure dans la liste
 * reçoit le rôle `admin`.
 */

/** Longueur maximale d'une entrée (borne d'une adresse e-mail complète). */
export const MAX_ADMIN_IDENTITY_LENGTH = 254;

/** Identifiant admin valide : non vide, sans espace, virgule ni caractère de contrôle. */
const IDENTITY_PATTERN = /^[^\s,\p{Cc}]+$/u;

function isValidAdminIdentity(entry: string): boolean {
  const trimmed = entry.trim();
  return trimmed.length > 0 && trimmed.length <= MAX_ADMIN_IDENTITY_LENGTH && IDENTITY_PATTERN.test(trimmed);
}

/** Normalise une liste d'identités admin : trim + minuscules, entrées vides retirées. */
export function normalizeAdminEmails(value: readonly string[]): string[] {
  return value
    .map((identity) => identity.trim().toLowerCase())
    .filter((identity) => identity !== "");
}

/** Valide strictement une liste d'identités admin (e-mail ou nom proxy-trust). */
export function validateAdminEmails(value: unknown, key = "dashboardAdminEmails"): string[] {
  if (!Array.isArray(value) || value.some((item) => typeof item !== "string" || !isValidAdminIdentity(item))) {
    throw new Error(`${key} must be an array of valid admin identities (email or proxy-trust username)`);
  }
  return normalizeAdminEmails(value as string[]);
}

/** Parse la variable d'environnement KESO_DASHBOARD_ADMIN_EMAILS (absente = aucun admin). */
export function parseAdminEmailsEnv(raw: string | undefined): ReadonlySet<string> {
  if (raw === undefined) {
    return new Set();
  }
  const entries = raw.split(",").map((entry) => entry.trim());
  for (const entry of entries) {
    if (entry !== "" && !isValidAdminIdentity(entry)) {
      throw new Error("KESO_DASHBOARD_ADMIN_EMAILS contains an invalid admin identity (email or proxy-trust username)");
    }
  }
  return new Set(normalizeAdminEmails(entries));
}
