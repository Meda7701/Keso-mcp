import type { IncomingHttpHeaders, IncomingMessage } from "node:http";
import { generateKeyPairSync, sign } from "node:crypto";
import { describe, expect, it } from "vitest";
import { parseAdminEmailsEnv, validateAdminEmails } from "../../src/dashboard/auth/admin-emails.js";
import {
  CloudflareAccessAuthenticator,
  loadCloudflareAccessConfig,
} from "../../src/dashboard/auth/cloudflare-access.js";
import { loadDashboardAuth } from "../../src/dashboard/auth/index.js";
import {
  loadProxyTrustConfig,
  ProxyTrustAuthenticator,
} from "../../src/dashboard/auth/proxy-trust.js";

function makeRequest(headers: IncomingHttpHeaders = {}, remoteAddress = "127.0.0.1"): IncomingMessage {
  return { headers, socket: { remoteAddress } } as unknown as IncomingMessage;
}

function makeJwt(
  privateKey: ReturnType<typeof generateKeyPairSync>["privateKey"],
  kid: string,
  payload: Record<string, unknown>,
): string {
  const header = Buffer.from(JSON.stringify({ alg: "RS256", kid })).toString("base64url");
  const encodedPayload = Buffer.from(JSON.stringify(payload)).toString("base64url");
  const signature = sign("RSA-SHA256", Buffer.from(`${header}.${encodedPayload}`, "ascii"), privateKey)
    .toString("base64url");
  return `${header}.${encodedPayload}.${signature}`;
}

describe("ProxyTrustAuthenticator", () => {
  const secret = "a-private-proxy-secret-with-32-chars";
  const authenticator = new ProxyTrustAuthenticator({
    sharedSecret: secret,
    trustedIps: ["10.0.0.0/24", "127.0.0.1"],
    adminEmails: new Set(["alice", "bob@example.test"]),
  });

  it("accepte une IP autorisée, le secret exact et remote-user", async () => {
    await expect(authenticator.authenticate(makeRequest({
      "remote-user": "alice",
      "x-keso-proxy-secret": secret,
    }, "10.0.0.100"))).resolves.toEqual({ name: "alice", provider: "proxy-trust", roles: ["admin"] });
  });

  it("accepte x-forwarded-user en fallback et une adresse IPv4 mappée", async () => {
    await expect(authenticator.authenticate(makeRequest({
      "remote-user": "  ",
      "x-forwarded-user": "bob@example.test",
      "x-keso-proxy-secret": secret,
    }, "::ffff:127.0.0.1"))).resolves.toEqual({ name: "bob@example.test", provider: "proxy-trust", roles: ["admin"] });
  });

  it("refuse une IP hors allowlist", async () => {
    await expect(authenticator.authenticate(makeRequest({
      "remote-user": "alice",
      "x-keso-proxy-secret": secret,
    }, "192.168.21.100"))).resolves.toBeNull();
  });

  it("refuse un secret incorrect ou absent", async () => {
    await expect(authenticator.authenticate(makeRequest({
      "remote-user": "alice",
      "x-keso-proxy-secret": `${secret}-wrong`,
    }, "10.0.0.100"))).resolves.toBeNull();
    await expect(authenticator.authenticate(makeRequest({
      "remote-user": "alice",
    }, "10.0.0.100"))).resolves.toBeNull();
  });

  it("refuse une identité absente", async () => {
    await expect(authenticator.authenticate(makeRequest({
      "x-keso-proxy-secret": secret,
    }, "10.0.0.100"))).resolves.toBeNull();
  });

  it("accorde roles:[] à une identité authentifiée hors liste admin", async () => {
    await expect(authenticator.authenticate(makeRequest({
      "remote-user": "mallory",
      "x-keso-proxy-secret": secret,
    }, "10.0.0.100"))).resolves.toEqual({ name: "mallory", provider: "proxy-trust", roles: [] });
  });

  it("compare l'identité admin en minuscules et refuse tout admin si la liste est vide", async () => {
    const caseInsensitive = new ProxyTrustAuthenticator({
      sharedSecret: secret,
      trustedIps: ["127.0.0.1"],
      adminEmails: new Set(["alice@example.test"]),
    });
    await expect(caseInsensitive.authenticate(makeRequest({
      "remote-user": "Alice@Example.TEST",
      "x-keso-proxy-secret": secret,
    }))).resolves.toEqual({ name: "Alice@Example.TEST", provider: "proxy-trust", roles: ["admin"] });
    const failClosed = new ProxyTrustAuthenticator({
      sharedSecret: secret,
      trustedIps: ["127.0.0.1"],
      adminEmails: new Set(),
    });
    await expect(failClosed.authenticate(makeRequest({
      "remote-user": "alice",
      "x-keso-proxy-secret": secret,
    }))).resolves.toEqual({ name: "alice", provider: "proxy-trust", roles: [] });
  });

  it("rejette une configuration absente ou invalide sans exposer le secret", () => {
    expect(() => loadProxyTrustConfig({})).toThrow("KESO_PROXY_TRUST_IPS");
    expect(() => loadProxyTrustConfig({
      KESO_PROXY_TRUST_IPS: "not-an-ip",
      KESO_PROXY_SHARED_SECRET: secret,
    })).toThrow("KESO_PROXY_TRUST_IPS");
    let error: unknown;
    try {
      loadProxyTrustConfig({
        KESO_PROXY_TRUST_IPS: "127.0.0.1",
        KESO_PROXY_SHARED_SECRET: "too-short-and-sensitive",
      });
    } catch (caught) {
      error = caught;
    }
    expect(error).toBeInstanceOf(Error);
    expect((error as Error).message).not.toContain("too-short-and-sensitive");
  });

  it("charge KESO_DASHBOARD_ADMIN_EMAILS normalisée (e-mails et noms proxy-trust), vide par défaut, et refuse une identité invalide", () => {
    const base = { KESO_PROXY_TRUST_IPS: "127.0.0.1", KESO_PROXY_SHARED_SECRET: secret };
    expect(loadProxyTrustConfig(base).adminEmails).toEqual(new Set());
    expect(loadProxyTrustConfig({ ...base, KESO_DASHBOARD_ADMIN_EMAILS: " Alice@Example.Test , bob@example.test ,, " }).adminEmails)
      .toEqual(new Set(["alice@example.test", "bob@example.test"]));
    // En proxy-trust, l'identité comparée est la valeur exacte de Remote-User (ex. nom d'utilisateur Authelia), pas forcément un e-mail.
    expect(loadProxyTrustConfig({ ...base, KESO_DASHBOARD_ADMIN_EMAILS: " Alice , ops@example.test " }).adminEmails)
      .toEqual(new Set(["alice", "ops@example.test"]));
    expect(() => loadProxyTrustConfig({ ...base, KESO_DASHBOARD_ADMIN_EMAILS: "bad entry" })).toThrow("KESO_DASHBOARD_ADMIN_EMAILS");
    expect(() => loadProxyTrustConfig({ ...base, KESO_DASHBOARD_ADMIN_EMAILS: "x".repeat(255) })).toThrow("KESO_DASHBOARD_ADMIN_EMAILS");
  });
});

describe("CloudflareAccessAuthenticator", () => {
  const now = 1_800_000_000_000;
  const nowSeconds = now / 1000;
  const { privateKey, publicKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const kid = "dashboard-test-key";
  const issuer = "https://team.cloudflareaccess.com";
  const audience = "dashboard-audience";
  const email = "admin@example.test";
  const authenticator = new CloudflareAccessAuthenticator(
    { issuer, audience, jwksUrl: "https://jwks.invalid/certs", allowedEmails: new Set([email]), adminEmails: new Set([email]) },
    () => Promise.resolve({
      ok: true,
      json: () => Promise.resolve({ keys: [{ ...publicKey.export({ format: "jwk" }), kid, alg: "RS256" }] }),
    }),
    () => now,
  );

  function requestWithClaims(overrides: Record<string, unknown> = {}): IncomingMessage {
    const jwt = makeJwt(privateKey, kid, {
      iss: issuer,
      aud: audience,
      email,
      exp: nowSeconds + 60,
      nbf: nowSeconds - 60,
      ...overrides,
    });
    return makeRequest({
      "cf-access-authenticated-user-email": email,
      "cf-access-jwt-assertion": jwt,
    });
  }

  it("accepte un JWT RS256 valide et l'identité allowlistée", async () => {
    await expect(authenticator.authenticate(requestWithClaims())).resolves.toEqual({
      name: email,
      email,
      provider: "cloudflare-access",
      roles: ["admin"],
    });
  });

  it("refuse les en-têtes manquants", async () => {
    await expect(authenticator.authenticate(makeRequest())).resolves.toBeNull();
  });

  it("refuse précisément les fenêtres exp et nbf invalides", async () => {
    await expect(authenticator.authenticate(requestWithClaims({ exp: nowSeconds }))).resolves.toBeNull();
    await expect(authenticator.authenticate(requestWithClaims({ nbf: nowSeconds + 1 }))).resolves.toBeNull();
  });

  it("accorde roles:[] à un e-mail authentifié mais hors liste admin", async () => {
    const nonAdmin = new CloudflareAccessAuthenticator(
      { issuer, audience, jwksUrl: "https://jwks.invalid/certs", allowedEmails: new Set([email]), adminEmails: new Set() },
      () => Promise.resolve({
        ok: true,
        json: () => Promise.resolve({ keys: [{ ...publicKey.export({ format: "jwk" }), kid, alg: "RS256" }] }),
      }),
      () => now,
    );
    await expect(nonAdmin.authenticate(requestWithClaims())).resolves.toEqual({
      name: email,
      email,
      provider: "cloudflare-access",
      roles: [],
    });
  });

  it("charge les variables KESO_CF_* historiques et KESO_DASHBOARD_ADMIN_EMAILS", () => {
    expect(loadCloudflareAccessConfig({
      KESO_CF_ACCESS_TEAM_DOMAIN: "team",
      KESO_CF_ACCESS_AUD: audience,
      KESO_CF_ALLOWED_EMAILS: email,
      KESO_DASHBOARD_ADMIN_EMAILS: "Admin@Example.Test, ops@example.test",
    })).toMatchObject({
      issuer,
      audience,
      jwksUrl: `${issuer}/cdn-cgi/access/certs`,
      adminEmails: new Set(["admin@example.test", "ops@example.test"]),
    });
    expect(loadCloudflareAccessConfig({
      KESO_CF_ACCESS_TEAM_DOMAIN: "team",
      KESO_CF_ACCESS_AUD: audience,
      KESO_CF_ALLOWED_EMAILS: email,
    }).adminEmails).toEqual(new Set());
  });
});

describe("helpers admin-emails", () => {
  it("parseAdminEmailsEnv : absente = ensemble vide (fail-closed) ; accepte e-mails et noms proxy-trust", () => {
    expect(parseAdminEmailsEnv(undefined)).toEqual(new Set());
    expect(parseAdminEmailsEnv("")).toEqual(new Set());
    expect(parseAdminEmailsEnv("alice, Admin@Example.Test")).toEqual(new Set(["alice", "admin@example.test"]));
    expect(() => parseAdminEmailsEnv("a@b.test,bad entry")).toThrow("KESO_DASHBOARD_ADMIN_EMAILS");
    expect(() => parseAdminEmailsEnv("a".repeat(255))).toThrow("KESO_DASHBOARD_ADMIN_EMAILS");
  });

  it("validateAdminEmails : exige un tableau d'identités valides (e-mail ou nom proxy-trust), normalisé en minuscules", () => {
    expect(validateAdminEmails([" Admin@Example.Test ", "Ops", "ops@example.test"])).toEqual(["admin@example.test", "ops", "ops@example.test"]);
    expect(validateAdminEmails([])).toEqual([]);
    expect(() => validateAdminEmails("admin@example.test")).toThrow("dashboardAdminEmails");
    expect(() => validateAdminEmails([""])).toThrow("dashboardAdminEmails");
    expect(() => validateAdminEmails(["bad entry"])).toThrow("dashboardAdminEmails");
    expect(() => validateAdminEmails(["a,b"])).toThrow("dashboardAdminEmails");
    expect(() => validateAdminEmails(["x".repeat(255)])).toThrow("dashboardAdminEmails");
    expect(() => validateAdminEmails([42])).toThrow("dashboardAdminEmails");
  });
});

describe("loadDashboardAuth", () => {
  it("refuse tout par défaut", async () => {
    const authenticator = loadDashboardAuth({});
    await expect(authenticator.authenticate(makeRequest())).resolves.toBeNull();
  });

  it("sélectionne proxy-trust explicitement", async () => {
    const secret = "another-private-proxy-secret-value";
    const authenticator = loadDashboardAuth({
      KESO_DASHBOARD_AUTH: "proxy-trust",
      KESO_PROXY_TRUST_IPS: "127.0.0.1",
      KESO_PROXY_SHARED_SECRET: secret,
      KESO_DASHBOARD_ADMIN_EMAILS: "alice@example.test",
    });
    await expect(authenticator.authenticate(makeRequest({
      "remote-user": "Alice@Example.Test",
      "x-keso-proxy-secret": secret,
    }))).resolves.toEqual({ name: "Alice@Example.Test", provider: "proxy-trust", roles: ["admin"] });
    // Sans KESO_DASHBOARD_ADMIN_EMAILS, aucun admin (fail-closed).
    const failClosed = loadDashboardAuth({
      KESO_DASHBOARD_AUTH: "proxy-trust",
      KESO_PROXY_TRUST_IPS: "127.0.0.1",
      KESO_PROXY_SHARED_SECRET: secret,
    });
    await expect(failClosed.authenticate(makeRequest({
      "remote-user": "alice@example.test",
      "x-keso-proxy-secret": secret,
    }))).resolves.toEqual({ name: "alice@example.test", provider: "proxy-trust", roles: [] });
  });

  it("accorde admin à un nom d'utilisateur proxy-trust listé (Remote-User sans @, déploiement Authelia)", async () => {
    const secret = "yet-another-private-proxy-secret";
    const authenticator = loadDashboardAuth({
      KESO_DASHBOARD_AUTH: "proxy-trust",
      KESO_PROXY_TRUST_IPS: "127.0.0.1",
      KESO_PROXY_SHARED_SECRET: secret,
      KESO_DASHBOARD_ADMIN_EMAILS: "Alice",
    });
    await expect(authenticator.authenticate(makeRequest({
      "remote-user": "alice",
      "x-keso-proxy-secret": secret,
    }))).resolves.toEqual({ name: "alice", provider: "proxy-trust", roles: ["admin"] });
    await expect(authenticator.authenticate(makeRequest({
      "remote-user": "mallory",
      "x-keso-proxy-secret": secret,
    }))).resolves.toEqual({ name: "mallory", provider: "proxy-trust", roles: [] });
  });

  it("rejette tout mode inconnu", () => {
    expect(() => loadDashboardAuth({ KESO_DASHBOARD_AUTH: "disabled" })).toThrow("KESO_DASHBOARD_AUTH");
  });
});
