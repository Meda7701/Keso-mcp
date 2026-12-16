/**
 * Profils de droits : un ensemble nommé de scopes d'outils, appliqué à
 * plusieurs jetons. Un jeton y fait référence par le scope `profile:<id>` ;
 * ses droits effectifs sont alors ses scopes directs plus ceux du profil, lus
 * à chaque requête : modifier un profil change tout de suite les droits de
 * ses jetons.
 *
 * Un profil ne contient que des scopes `tool:` : jamais `config:write`, jamais
 * un autre profil. Un profil supprimé n'ouvre plus rien (refus par défaut).
 */

export const PROFILE_SCOPE_PREFIX = "profile:";
export const PROFILE_ID_PATTERN = /^[a-z][a-z0-9-]{0,31}$/;
export const MAX_PROFILES = 50;
export const MAX_PROFILE_SCOPES = 500;

export interface ScopeProfile {
  id: string;
  name: string;
  scopes: string[];
}

export function profileScope(id: string): string {
  return `${PROFILE_SCOPE_PREFIX}${id}`;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/**
 * Valide une liste de profils. `knownScopes`, s'il est fourni, restreint les
 * scopes à ceux du catalogue courant (saisie) ; une liste stockée n'est
 * contrôlée que sur sa forme, car un connecteur retiré ne doit pas la rendre
 * illisible.
 */
export function validateProfiles(value: unknown, knownScopes?: ReadonlySet<string>): ScopeProfile[] {
  if (!Array.isArray(value) || value.length > MAX_PROFILES) {
    throw new Error(`profiles must be an array of at most ${MAX_PROFILES} profiles`);
  }
  const ids = new Set<string>();
  return value.map((item) => {
    if (!isRecord(item) || Object.keys(item).some((key) => !["id", "name", "scopes"].includes(key))) {
      throw new Error("profile must only contain id, name and scopes");
    }
    const { id, name, scopes } = item;
    if (typeof id !== "string" || !PROFILE_ID_PATTERN.test(id)) {
      throw new Error("profile id must match ^[a-z][a-z0-9-]{0,31}$");
    }
    if (ids.has(id)) throw new Error(`duplicate profile id: ${id}`);
    ids.add(id);
    if (typeof name !== "string" || name.trim() === "" || name.length > 80) {
      throw new Error("profile name must be a non-empty string of at most 80 characters");
    }
    if (!Array.isArray(scopes) || scopes.length > MAX_PROFILE_SCOPES) {
      throw new Error(`profile scopes must be an array of at most ${MAX_PROFILE_SCOPES} scopes`);
    }
    const unique = new Set<string>();
    for (const scope of scopes) {
      if (typeof scope !== "string" || !scope.startsWith("tool:") || scope.length <= "tool:".length) {
        throw new Error("profile scopes must be tool scopes");
      }
      if (knownScopes !== undefined && !knownScopes.has(scope)) {
        throw new Error(`unknown tool scope in profile ${id}`);
      }
      unique.add(scope);
    }
    return { id, name: name.trim(), scopes: [...unique] };
  });
}

/**
 * Droits effectifs d'un jeton : les scopes `profile:<id>` sont remplacés par
 * les scopes du profil ; un profil inconnu n'apporte rien.
 */
export function expandScopes(scopes: readonly string[], profiles: readonly ScopeProfile[] | undefined): string[] {
  const byId = new Map((profiles ?? []).map((profile) => [profile.id, profile]));
  const effective = new Set<string>();
  for (const scope of scopes) {
    if (scope.startsWith(PROFILE_SCOPE_PREFIX)) {
      for (const granted of byId.get(scope.slice(PROFILE_SCOPE_PREFIX.length))?.scopes ?? []) {
        effective.add(granted);
      }
    } else {
      effective.add(scope);
    }
  }
  return [...effective];
}
