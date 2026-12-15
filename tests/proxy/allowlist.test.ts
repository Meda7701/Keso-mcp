import { describe, expect, it } from "vitest";
import type { LookupAddress } from "node:dns";
import {
  AllowlistViolationError,
  connectorAllowlist,
  isBlockedIp,
  resolveTargetAddresses,
  resolveTargetUrl,
  validateConnector,
  validatePath,
  validateTargetUrl,
  type ProxyAllowlist,
  type ConnectorConfig,
} from "../../src/proxy/allowlist.js";

const baseConnector: ConnectorConfig = {
  id: "forge",
  scheme: "http",
  host: "10.0.0.30",
  port: 3000,
  pathPatterns: ["/api/v1/"],
  timeoutMs: 10_000,
  maxBodyBytes: 10 * 1024 * 1024,
  secret: null,
};

function allowlistFor(overrides: Partial<ConnectorConfig>): ProxyAllowlist {
  return connectorAllowlist({ ...baseConnector, ...overrides });
}

const defaultAllowlist = (): ProxyAllowlist => allowlistFor({});

describe("connectorAllowlist", () => {
  it("compile un connecteur en cible exacte et préfixes de chemin", () => {
    const allowlist = allowlistFor({ host: "Forge.Example.LAN", port: 8443, scheme: "https", pathPatterns: ["/api/v1/", "/explore/"] });
    expect(allowlist.host).toBe("forge.example.lan");
    expect(allowlist.port).toBe(8443);
    expect(allowlist.scheme).toBe("https");
    expect(allowlist.pathPatterns[0]?.test("/api/v1/repos")).toBe(true);
    expect(allowlist.pathPatterns[0]?.test("/other")).toBe(false);
    expect(allowlist.pathPatterns[1]?.test("/explore/abc")).toBe(true);
    expect(allowlist.timeoutMs).toBe(10_000);
  });

  it("rejette une configuration invalide (refus par défaut)", () => {
    expect(() => allowlistFor({ host: "http://10.0.0.30" })).toThrow(/host/);
    expect(() => allowlistFor({ host: "forge.lan:3000" })).toThrow(/host/);
    expect(() => allowlistFor({ host: "" })).toThrow(/host/);
    expect(() => allowlistFor({ port: 0 })).toThrow(/port/);
    expect(() => allowlistFor({ port: 70_000 })).toThrow(/port/);
    expect(() => allowlistFor({ scheme: "ftp" as ConnectorConfig["scheme"] })).toThrow(/scheme/);
    expect(() => allowlistFor({ pathPatterns: ["api"] })).toThrow(/pathPatterns/);
    expect(() => allowlistFor({ timeoutMs: -5 })).toThrow(/timeoutMs/);
  });
});

describe("connecteurs multiples", () => {
  const connectors: ConnectorConfig[] = [
    {
      id: "gitea",
      scheme: "http",
      host: "gitea.internal",
      port: 3000,
      pathPatterns: ["/api/v1/"],
      timeoutMs: 5000,
      maxBodyBytes: 4096,
      secret: null,
    },
    {
      id: "n8n",
      scheme: "https",
      host: "n8n.internal",
      port: 443,
      pathPatterns: ["/webhook/"],
      timeoutMs: 7000,
      maxBodyBytes: 8192,
      authType: "basic",
      username: "automation",
      secret: "n8n-secret",
    },
  ];

  it("valide strictement les variantes Bearer et Basic", () => {
    const base = connectors[0];
    if (base === undefined) throw new Error("missing fixture connector");
    expect(validateConnector({ ...base, secret: "bearer-secret" })).toMatchObject({
      authType: "bearer",
      secret: "bearer-secret",
    });
    expect(validateConnector({ ...base, authType: "basic", username: "svc-keso", secret: "basic-secret" })).toMatchObject({
      authType: "basic",
      username: "svc-keso",
      secret: "basic-secret",
    });
    expect(() => validateConnector({ ...base, authType: "basic", username: "", secret: "basic-secret" })).toThrow(/username/);
    expect(() => validateConnector({ ...base, authType: "basic", username: "user:name", secret: "basic-secret" })).toThrow(/username/);
    expect(() => validateConnector({ ...base, secret: "" })).toThrow(/secret/);
    expect(() => validateConnector({ ...base, secret: "line\nbreak" })).toThrow(/secret/);
  });

  it("résout l'id puis applique uniquement les chemins de ce connecteur", () => {
    expect(validatePath(connectors, "n8n", "/webhook/run").normalized).toBe("/webhook/run");
    expect(() => validatePath(connectors, "n8n", "/api/v1/user")).toThrow(AllowlistViolationError);
    expect(() => validatePath(connectors, "gitea", "/webhook/run")).toThrow(AllowlistViolationError);
    expect(() => validatePath(connectors, "missing", "/api/v1/user")).toThrow(AllowlistViolationError);
  });

  it("conserve les refus de traversée et de double encodage par connecteur", () => {
    expect(() => validatePath(connectors, "n8n", "/webhook/%2e%2e/admin")).toThrow(AllowlistViolationError);
    expect(() => validatePath(connectors, "n8n", "/webhook/%252e%252e/admin")).toThrow(AllowlistViolationError);
    expect(() => validatePath(connectors, "n8n", "/webhook/a\\b")).toThrow(AllowlistViolationError);
  });
});

describe("validateTargetUrl", () => {
  const allowlist = defaultAllowlist();

  it("accepte l'URL exacte de la cible allowlistée", () => {
    const url = validateTargetUrl(allowlist, "http://10.0.0.30:3000/api/v1/user");
    expect(url.hostname).toBe("10.0.0.30");
    expect(url.port).toBe("3000");
    expect(url.pathname).toBe("/api/v1/user");
  });

  it("accepte http et https avec query string", () => {
    expect(validateTargetUrl(allowlist, "http://10.0.0.30:3000/api/v1/repos?page=2").pathname).toBe("/api/v1/repos");
    expect(validateTargetUrl(allowlist, "https://10.0.0.30:3000/api/v1/version").protocol).toBe("https:");
  });

  it("rejette tout autre hôte, y compris les SSRF classiques", () => {
    expect(() => validateTargetUrl(allowlist, "http://169.254.169.254/latest/meta-data/")).toThrow(AllowlistViolationError);
    expect(() => validateTargetUrl(allowlist, "http://127.0.0.1:3000/api/v1/user")).toThrow(AllowlistViolationError);
    expect(() => validateTargetUrl(allowlist, "http://localhost:3000/api/v1/user")).toThrow(AllowlistViolationError);
    expect(() => validateTargetUrl(allowlist, "http://evil.example.com/api/v1/user")).toThrow(AllowlistViolationError);
    expect(() => validateTargetUrl(allowlist, "http://10.0.0.30.evil.com:3000/api/v1/user")).toThrow(AllowlistViolationError);
  });

  it("rejette les mauvais ports, ports implicites et schémas non http/https", () => {
    expect(() => validateTargetUrl(allowlist, "http://10.0.0.30:3001/api/v1/user")).toThrow(AllowlistViolationError);
    expect(() => validateTargetUrl(allowlist, "http://10.0.0.30/api/v1/user")).toThrow(AllowlistViolationError);
    expect(() => validateTargetUrl(allowlist, "ftp://10.0.0.30:3000/api/v1/user")).toThrow(AllowlistViolationError);
    expect(() => validateTargetUrl(allowlist, "file:///etc/passwd")).toThrow(AllowlistViolationError);
  });

  it("rejette userinfo, fragment et notations déguisées", () => {
    expect(() => validateTargetUrl(allowlist, "http://user:pass@10.0.0.30:3000/api/v1/user")).toThrow(AllowlistViolationError);
    expect(() => validateTargetUrl(allowlist, "http://10.0.0.30:3000/api/v1/user#frag")).toThrow(AllowlistViolationError);
    expect(() => validateTargetUrl(allowlist, "http://10.0.0.30:3000\\@evil.com/api/v1/")).toThrow(AllowlistViolationError);
  });

  it("rejette les chemins hors allowlist et les traversées", () => {
    expect(() => validateTargetUrl(allowlist, "http://10.0.0.30:3000/admin")).toThrow(AllowlistViolationError);
    expect(() => validateTargetUrl(allowlist, "http://10.0.0.30:3000/")).toThrow(AllowlistViolationError);
    expect(() => validateTargetUrl(allowlist, "http://10.0.0.30:3000/api/v1/../admin")).toThrow(AllowlistViolationError);
    expect(() => validateTargetUrl(allowlist, "http://10.0.0.30:3000/api/v1/%2e%2e/admin")).toThrow(AllowlistViolationError);
    expect(() => validateTargetUrl(allowlist, "http://10.0.0.30:3000/api/v1/%252e%252e/admin")).toThrow(AllowlistViolationError);
    expect(() => validateTargetUrl(allowlist, "http://10.0.0.30:3000/api/v1//x")).toThrow(AllowlistViolationError);
    expect(() => validateTargetUrl(allowlist, "http://10.0.0.30:3000/api/v1/./x")).toThrow(AllowlistViolationError);
    expect(() => validateTargetUrl(allowlist, "not a url")).toThrow(AllowlistViolationError);
  });
});

describe("validatePath / resolveTargetUrl", () => {
  const allowlist = defaultAllowlist();

  it("valide et conserve le chemin + query", () => {
    const validated = validatePath(allowlist, "/api/v1/repos?page=2&per_page=30");
    expect(validated.normalized).toBe("/api/v1/repos");
    expect(validated.search).toBe("?page=2&per_page=30");
    expect(validated.raw).toBe("/api/v1/repos?page=2&per_page=30");
  });

  it("rejette les chemins non allowlistés ou malformés", () => {
    expect(() => validatePath(allowlist, "/admin/system")).toThrow(AllowlistViolationError);
    expect(() => validatePath(allowlist, "api/v1/x")).toThrow(AllowlistViolationError);
    expect(() => validatePath(allowlist, "")).toThrow(AllowlistViolationError);
    expect(() => validatePath(allowlist, "/api/v1/%zz")).toThrow(AllowlistViolationError);
    expect(() => validatePath(allowlist, "/api/v1/a\\b")).toThrow(AllowlistViolationError);
    expect(() => validatePath(allowlist, "/api/v1/%2e%2e/x")).toThrow(AllowlistViolationError);
    expect(() => validatePath(allowlist, "/api/v1/%252e/x")).toThrow(AllowlistViolationError);
  });

  it("construit l'URL cible depuis la config puis la re-valide", () => {
    const url = resolveTargetUrl(allowlist, "/api/v1/user");
    expect(url.href).toBe("http://10.0.0.30:3000/api/v1/user");
    expect(() => resolveTargetUrl(allowlist, "/api/v1/../admin")).toThrow(AllowlistViolationError);
    expect(() => resolveTargetUrl(allowlist, "/hooks")).toThrow(AllowlistViolationError);
  });

  it("accepte plusieurs préfixes de chemins configurés", () => {
    const custom = allowlistFor({ pathPatterns: ["/api/v1/", "/public/"] });
    expect(resolveTargetUrl(custom, "/public/health").href).toBe("http://10.0.0.30:3000/public/health");
    expect(() => resolveTargetUrl(custom, "/private/x")).toThrow(AllowlistViolationError);
  });
});

describe("isBlockedIp", () => {
  it("bloque loopback, privées, lien-local, réservées et multicast", () => {
    const blocked = [
      "127.0.0.1",
      "127.255.0.1",
      "0.0.0.0",
      "10.0.0.5",
      "172.16.0.1",
      "172.31.255.255",
      "10.0.0.30",
      "169.254.169.254",
      "100.64.0.1",
      "192.0.2.1",
      "198.51.100.7",
      "203.0.113.9",
      "224.0.0.1",
      "255.255.255.255",
      "::1",
      "::",
      "fe80::1",
      "fc00::1",
      "fd12:3456::1",
      "ff02::1",
      "::ffff:127.0.0.1",
      "::ffff:169.254.169.254",
      "64:ff9b::127.0.0.1",
      "2001:db8::1",
      "2001::1",
      "not-an-ip",
    ];
    for (const ip of blocked) {
      expect(isBlockedIp(ip), ip).toBe(true);
    }
  });

  it("laisse passer les adresses publiques", () => {
    const allowed = ["8.8.8.8", "1.1.1.1", "172.32.0.1", "11.0.0.1", "192.169.0.1", "2606:4700:4700::1111"];
    for (const ip of allowed) {
      expect(isBlockedIp(ip), ip).toBe(false);
    }
  });
});

describe("resolveTargetAddresses (anti-SSRF)", () => {
  const allowlist = defaultAllowlist();
  const lookupReturning =
    (addresses: string[]) =>
    (): Promise<LookupAddress[]> =>
      Promise.resolve(addresses.map((address) => ({ address, family: 4 })));

  it("admet le littéral IP de la cible allowlistée même privée", async () => {
    const addresses = await resolveTargetAddresses(allowlist, "10.0.0.30");
    expect(addresses).toEqual(["10.0.0.30"]);
  });

  it("admet la cible allowlistée résolue en IP privée (homelab)", async () => {
    const nameAllowlist = allowlistFor({ host: "gitea.example.lan" });
    const addresses = await resolveTargetAddresses(nameAllowlist, "gitea.example.lan", lookupReturning(["10.0.0.30"]));
    expect(addresses).toEqual(["10.0.0.30"]);
  });

  it("refuse une résolution vers une IP bloquée hors cible allowlistée", async () => {
    await expect(resolveTargetAddresses(allowlist, "169.254.169.254", lookupReturning(["169.254.169.254"]))).rejects.toThrow(AllowlistViolationError);
    await expect(resolveTargetAddresses(allowlist, "metadata.google.internal", lookupReturning(["169.254.169.254"]))).rejects.toThrow(AllowlistViolationError);
    await expect(resolveTargetAddresses(allowlist, "rebind.evil.com", lookupReturning(["127.0.0.1"]))).rejects.toThrow(AllowlistViolationError);
    await expect(resolveTargetAddresses(allowlist, "rebind.evil.com", lookupReturning(["10.0.0.8"]))).rejects.toThrow(AllowlistViolationError);
    await expect(resolveTargetAddresses(allowlist, "rebind.evil.com", lookupReturning(["::1"]))).rejects.toThrow(AllowlistViolationError);
  });

  it("refuse une résolution vide ou en échec", async () => {
    await expect(resolveTargetAddresses(allowlist, "gone.lan", lookupReturning([]))).rejects.toThrow(AllowlistViolationError);
    await expect(
      resolveTargetAddresses(allowlist, "gone.lan", () => Promise.reject(new Error("ENOTFOUND"))),
    ).rejects.toThrow(AllowlistViolationError);
  });
});
