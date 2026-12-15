import { randomBytes } from "node:crypto";
import { describe, expect, it } from "vitest";
import { legacyConnector } from "../../src/dashboard/legacy-gitea.js";
import { encryptSecret } from "../../src/security/crypto.js";

describe("reprise des premières versions (un seul service)", () => {
  const masterKey = randomBytes(32);

  it("ne crée aucun connecteur sans ancienne configuration", () => {
    expect(legacyConnector({}, new Map(), masterKey)).toBeNull();
    expect(legacyConnector({ KESO_GITEA_TOKEN: "orphan" }, new Map(), masterKey)).toBeNull();
  });

  it("reprend les variables KESO_GITEA_* en connecteur ordinaire", () => {
    expect(legacyConnector({
      KESO_GITEA_HOST: "FORGE.INTERNAL",
      KESO_GITEA_PORT: "8443",
      KESO_GITEA_SCHEME: "https",
      KESO_PROXY_PATH_ALLOWLIST: "/api/v1/, /healthz",
      KESO_GITEA_TOKEN: "long-secret",
    }, new Map(), masterKey)).toMatchObject({
      id: "gitea", scheme: "https", host: "forge.internal", port: 8443,
      pathPatterns: ["/api/v1/", "/healthz"], secret: "long-secret", authType: "bearer",
    });
  });

  it("préfère les clés plates enregistrées et déchiffre l'ancien secret", () => {
    const rows = new Map<string, unknown>([
      ["gitea_host", "stored.internal"],
      ["gitea_port", 3443],
      ["gitea_token", { encrypted: encryptSecret("stored-secret", masterKey, "config:gitea_token") }],
    ]);
    expect(legacyConnector({ KESO_GITEA_HOST: "env.internal" }, rows, masterKey)).toMatchObject({
      host: "stored.internal", port: 3443, secret: "stored-secret",
    });
  });

  it("n'ouvre aucune sortie si une valeur est invalide ou le secret illisible", () => {
    expect(legacyConnector({ KESO_GITEA_HOST: "http://bad/host" }, new Map(), masterKey)).toBeNull();
    const rows = new Map<string, unknown>([
      ["gitea_host", "stored.internal"],
      ["gitea_token", { encrypted: encryptSecret("x", randomBytes(32), "config:gitea_token") }],
    ]);
    expect(legacyConnector({}, rows, masterKey)).toBeNull();
  });
});
