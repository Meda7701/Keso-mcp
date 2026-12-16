import { describe, expect, it } from "vitest";
import { expandScopes, profileScope, validateProfiles } from "../../src/security/profiles.js";

const blender = { id: "blender-complet", name: "Blender complet", scopes: ["tool:connector.blender.call", "tool:operation.a"] };

describe("profils de droits", () => {
  it("remplace un profil par ses scopes et garde les scopes directs", () => {
    expect(expandScopes([profileScope("blender-complet"), "tool:operation.b", "config:write"], [blender]).sort())
      .toEqual(["config:write", "tool:connector.blender.call", "tool:operation.a", "tool:operation.b"]);
  });

  it("n'accorde rien pour un profil inconnu ou supprimé", () => {
    expect(expandScopes([profileScope("absent")], [blender])).toEqual([]);
    expect(expandScopes([profileScope("blender-complet")], undefined)).toEqual([]);
  });

  it("dédoublonne les scopes accordés deux fois", () => {
    expect(expandScopes([profileScope("blender-complet"), "tool:operation.a"], [blender])).toHaveLength(2);
  });

  it("valide la forme et normalise les profils", () => {
    expect(validateProfiles([{ ...blender, name: "  Blender  ", scopes: ["tool:operation.a", "tool:operation.a"] }]))
      .toEqual([{ id: "blender-complet", name: "Blender", scopes: ["tool:operation.a"] }]);
  });

  it.each([
    ["config:write dans un profil", [{ id: "x", name: "X", scopes: ["config:write"] }]],
    ["profil imbriqué", [{ id: "x", name: "X", scopes: ["profile:y"] }]],
    ["identifiant invalide", [{ id: "X Y", name: "X", scopes: [] }]],
    ["identifiant en double", [{ id: "x", name: "X", scopes: [] }, { id: "x", name: "Y", scopes: [] }]],
    ["nom vide", [{ id: "x", name: " ", scopes: [] }]],
    ["champ inconnu", [{ id: "x", name: "X", scopes: [], admin: true }]],
    ["liste attendue", { id: "x" }],
  ])("refuse : %s", (_label, value) => {
    expect(() => validateProfiles(value)).toThrow();
  });

  it("refuse à la saisie un outil absent du catalogue", () => {
    expect(() => validateProfiles([blender], new Set(["tool:operation.a"]))).toThrow(/unknown tool scope/);
    expect(validateProfiles([blender], new Set(blender.scopes))).toHaveLength(1);
  });
});
