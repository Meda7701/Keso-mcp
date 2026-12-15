import vm from "node:vm";
import { describe, expect, it } from "vitest";
import { configHtml, configScript, DASHBOARD_SECTIONS, dashboardHtml, dashboardScript, dashboardStyles } from "../../src/dashboard/ui/index.js";
import { createBrowser, FakeEvent, type Browser, type FakeElement, type FetchCall, type FetchRoute } from "./fake-dom.js";

const SECTION_IDS = DASHBOARD_SECTIONS.map((section) => section.id);

describe("Découverte OpenAPI", () => {
  const op = { name: "update", method: "PATCH", path: "/v1/items/{id}",
    parameters: [{ name: "id", in: "path", type: "integer", required: true }],
    body: { required: true, properties: [{ name: "done", type: "boolean", required: false }] } };
  const result = { title: "Items", version: "1", source: "/openapi.json", warnings: ["<script>alerte</script>"], operations: [op] };
  const endpoint = "POST /api/connectors/discover";
  it("propose la recherche après création, active sur choix, actualise les deux sélecteurs puis retire", async () => {
    let active = false;
    const b = await openDashboard("/#/connecteurs", {
      [endpoint]: () => ({ status: 200, body: result }),
      "GET /api/tools": () => ({ status: 200, body: { tools: active ? [
        { name: "items.update", requiredScope: "opaque", description: "Modifier un article", toolId: "internal" },
      ] : [] } }),
    });
    const card = () => b.document.byId("connectors").querySelectorAll(".connector-card")[2]!;
    const save = async () => { b.document.byId("connectors-form").dispatchEvent(new FakeEvent("submit")); await b.settle(); };
    b.document.byId("add-connector").dispatchEvent(new FakeEvent("click"));
    for (const [field, value] of Object.entries({ id: "items", host: "items.example.test", secret: "example" })) {
      card().querySelector('[data-field="' + field + '"]')!.value = value;
    }
    card().querySelector("[data-auto]")!.checked = true;
    expect(b.calls.some(c => c.path.endsWith("/discover"))).toBe(false);
    await save();
    expect(b.calls.find(c => c.path.endsWith("/discover"))?.body).toEqual({ connectorId: "items" });
    expect(card().querySelector(".discovery")?.hidden).toBe(false);
    expect(card().textContent).toContain("<script>alerte</script>");
    expect(card().querySelector("script")).toBeNull();
    expect(card().textContent).toContain("ÉCRITURE");
    expect(card().textContent).toContain("done (boolean, facultatif)");
    const filter = card().querySelector("[data-filter]")!;
    filter.value = "absent";
    filter.dispatchEvent(new FakeEvent("input"));
    expect(card().querySelector(".operation")?.hidden).toBe(true);
    filter.value = "patch";
    filter.dispatchEvent(new FakeEvent("input"));
    expect(card().querySelector(".operation")?.hidden).toBe(false);
    const box = () => card().querySelector(".operation")!.querySelector("input")!;
    expect(box().checked).toBe(false);
    active = true;
    box().checked = true;
    box().dispatchEvent(new FakeEvent("change"));
    await save();
    expect((puts(b)[1]?.body as { connectors: unknown[] }).connectors[2]).toMatchObject({ operations: [op] });
    expect(box().checked).toBe(true);
    const row = b.document.byId("tokens").querySelector("tr")!;
    row.querySelectorAll("button")[1]!.dispatchEvent(new FakeEvent("click"));
    for (const picker of [row, b.document.byId("scopes")]) {
      expect(picker.textContent).toContain("items.update — PATCH /v1/items/{id}");
      expect(picker.querySelector("input")?.value).toBe("opaque");
    }
    active = false;
    box().checked = false;
    box().dispatchEvent(new FakeEvent("change"));
    await save();
    expect((puts(b)[2]?.body as { connectors: unknown[] }).connectors[2]).toMatchObject({ operations: [] });
    expect(card().querySelector(".operation")).toBeNull();
  });

  it("préserve les opérations lors des erreurs, omissions et collisions de nom", async () => {
    const config = publicConfig();
    Object.assign((config.connectors as object[])[1]!, { operations: [op] });
    const b = await openDashboard("/#/connecteurs", {
      "GET /api/config": () => ({ status: 200, body: { config } }),
      [endpoint]: call => (call.body as { path?: string }).path
        ? { status: 403, body: { error: "refus" } }
        : { status: 200, body: { ...result, operations: [{ ...op, method: "DELETE", body: undefined }] } },
    });
    const card = b.document.byId("connectors").querySelectorAll(".connector-card")[1]!;
    const run = async () => { card.querySelector("[data-discover]")!.dispatchEvent(new FakeEvent("click")); await b.settle(); };
    card.querySelector("[data-path]")!.value = "/spec";
    await run();
    expect(card.textContent).toContain("refus");
    card.querySelector("[data-path]")!.value = "";
    card.querySelector("[data-document]")!.value = "{";
    await run();
    expect(card.textContent).toContain("JSON invalide");
    card.querySelector("[data-document]")!.value = '{"paths":{}}';
    await run();
    expect(b.calls.filter(c => c.path.endsWith("/discover")).map(c => c.body)).toEqual([
      { connectorId: "n8n", path: "/spec" }, { connectorId: "n8n", document: { paths: {} } },
    ]);
    expect(card.textContent).toContain("Définition conservée");
    card.querySelector('[data-field="timeoutMs"]')!.value = "6000";
    b.document.byId("connectors-form").dispatchEvent(new FakeEvent("submit"));
    await b.settle();
    expect((puts(b)[0]?.body as { connectors: unknown[] }).connectors[1]).toMatchObject({ operations: [op] });
  });

  const savedWith = (operations: unknown[], routes: Record<string, FetchRoute>) => {
    const config = publicConfig();
    Object.assign((config.connectors as object[])[1]!, { operations });
    return openDashboard("/#/connecteurs", { "GET /api/config": () => ({ status: 200, body: { config } }), ...routes });
  };
  const runOn = async (b: Browser, card: FakeElement) => { card.querySelector("[data-discover]")!.dispatchEvent(new FakeEvent("click")); await b.settle(); };

  it.each<[string, FetchRoute, string]>([
    ["session expirée", () => ({ status: 0, body: null, type: "opaqueredirect" }), "Votre session a expiré"],
    ["réseau coupé", () => { throw new TypeError("Failed to fetch"); }, "Keso ne répond pas"],
    ["description absente", () => ({ status: 422, body: { error: "discovery_document_not_found" } }), "aucune description OpenAPI"],
    ["chemin interdit", () => ({ status: 403, body: { error: "discovery_path_not_allowed" } }), "chemins autorisés"],
    ["refus du proxy", () => ({ status: 413, body: {} }), "trop volumineuse"],
  ])("explique l'échec de la recherche : %s", async (_name, route, expected) => {
    const b = await savedWith([], { [endpoint]: route });
    const card = b.document.byId("connectors").querySelectorAll(".connector-card")[1]!;
    await runOn(b, card);
    const status = card.querySelector("[data-status]")!.textContent;
    expect(status).toContain(expected);
    expect(status).not.toMatch(/Failed to fetch|discovery_/);
  });

  it("regroupe les opérations écartées par raison", async () => {
    const warnings = ["operation_1_ignored: unsupported_body_media_type", "operation_2_ignored: unsupported_body_media_type",
      "operation_3_ignored: unsupported_parameter_location", "operation_ignored: path_not_allowed"];
    const b = await savedWith([], { [endpoint]: () => ({ status: 200, body: { ...result, warnings } }) });
    const card = b.document.byId("connectors").querySelectorAll(".connector-card")[1]!;
    await runOn(b, card);
    expect(Array.from(card.querySelector("[data-warnings]")!.querySelectorAll("p")).map((note) => note.textContent)).toEqual([
      "2 opérations écartées : envoi de fichier ou format autre que JSON.", "1 opération écartée : en-tête ou cookie obligatoire.",
      "Des opérations sont hors des chemins autorisés du connecteur et ne sont pas proposées.",
    ]);
  });

  it("compare les opérations sans dépendre de l'ordre des clés ni des paramètres", async () => {
    const two = { ...op, parameters: [op.parameters[0], { name: "q", in: "query", type: "string", required: false }] };
    const reordered = { body: { properties: [{ required: false, type: "boolean", name: "done" }], required: true }, path: op.path, name: op.name, method: op.method,
      parameters: [{ name: "q", type: "string", required: false, in: "query" }, { name: "id", type: "integer", required: true, in: "path" }] };
    const b = await savedWith([reordered], { [endpoint]: () => ({ status: 200, body: { ...result, warnings: [], operations: [two] } }) });
    const card = b.document.byId("connectors").querySelectorAll(".connector-card")[1]!;
    await runOn(b, card);
    expect(card.querySelector("[data-warnings]")!.textContent).toBe("");
  });

  it("refuse un operationId renommé sur une route déjà sélectionnée", async () => {
    const renamed = { ...op, name: "patch_item" };
    const other = { ...op, name: "edit_item" };
    const b = await savedWith([op], { [endpoint]: () => ({ status: 200, body: { ...result, warnings: [], operations: [renamed] } }) });
    const card = b.document.byId("connectors").querySelectorAll(".connector-card")[1]!;
    await runOn(b, card);
    expect(card.querySelectorAll(".operation").length).toBe(1);
    expect(card.textContent).toContain("sous le nom n8n.update");
    expect(card.textContent).not.toContain("n8n.patch_item —");

    const fresh = await savedWith([], { [endpoint]: () => ({ status: 200, body: { ...result, warnings: [], operations: [renamed, other] } }) });
    const card2 = fresh.document.byId("connectors").querySelectorAll(".connector-card")[1]!;
    await runOn(fresh, card2);
    const boxes = Array.from(card2.querySelectorAll(".operation")).map(row => row.querySelector("input")!);
    for (const box of boxes) { box.checked = true; box.dispatchEvent(new FakeEvent("change")); }
    expect(boxes.map(box => box.checked)).toEqual([true, false]);
    expect(card2.textContent).toContain("Décochez-la avant de choisir n8n.edit_item");
  });

  it("invalide la recherche quand la destination change sans effacer la sélection", async () => {
    const b = await savedWith([op], { [endpoint]: () => ({ status: 200, body: { ...result, warnings: [], operations: [{ ...op, name: "other", path: "/v1/other" }] } }) });
    const card = b.document.byId("connectors").querySelectorAll(".connector-card")[1]!;
    await runOn(b, card);
    expect(card.querySelectorAll(".operation").length).toBe(2);
    const host = card.querySelector('[data-field="host"]')!;
    host.value = "autre.example.test";
    host.dispatchEvent(new FakeEvent("input"));
    const alert = card.querySelector("[data-destination]")!;
    expect(alert.hidden).toBe(false);
    expect(alert.textContent).toContain("réaccordez les droits des jetons");
    expect(card.querySelector("[data-discover]")!.disabled).toBe(true);
    expect(card.querySelectorAll(".operation").length).toBe(1);
    const calls = b.calls.length;
    await runOn(b, card);
    expect(b.calls.length).toBe(calls);
    host.value = "n8n.example.test";
    host.dispatchEvent(new FakeEvent("input"));
    expect(alert.hidden).toBe(true);
    expect(card.querySelector("[data-discover]")!.disabled).toBe(false);
  });

  it("affiche les libellés lisibles des scopes dans la table des jetons", async () => {
    let tools: unknown[] = [];
    const b = await savedWith([op], {
      "GET /api/tools": () => ({ status: 200, body: { tools } }),
      "GET /api/tokens": () => ({ status: 200, body: { tokens: [{ id: "t1", name: "bot", scopes: ["opaque"], createdAt: null, revokedAt: null }] } }),
    });
    const chip = () => b.document.byId("tokens").querySelector(".chip")!;
    expect(chip().textContent).toBe("opaque");
    tools = [{ name: "n8n.update", requiredScope: "opaque", description: "x", toolId: "i" }];
    card(b).querySelector('[data-field="timeoutMs"]')!.value = "6000";
    b.document.byId("connectors-form").dispatchEvent(new FakeEvent("submit"));
    await b.settle();
    expect(chip().textContent).toBe("n8n.update");
    expect(chip().title).toBe("PATCH /v1/items/{id} · opaque");
  });
  const card = (b: Browser) => b.document.byId("connectors").querySelectorAll(".connector-card")[1]!;
});

function publicConfig(): Record<string, unknown> {
  return {
    dashboardAuthProvider: "cloudflare-access",
    proxyTrustIps: [],
    proxySharedSecret: "********",
    cloudflareTeamDomain: "team",
    cloudflareAudience: "aud",
    cloudflareAllowedEmails: ["admin@example.test"],
    dashboardAdminEmails: ["admin@example.test"],
    corsAllowedOrigin: null,
    connectors: [
      { id: "gitea", scheme: "https", host: "gitea.example.test", port: 443, pathPatterns: ["/api/v1/"], timeoutMs: 10000, maxBodyBytes: 10485760, auth: { type: "bearer", secret: "********" } },
      { id: "n8n", scheme: "http", host: "n8n.example.test", port: 5678, pathPatterns: ["/webhook/"], timeoutMs: 5000, maxBodyBytes: 4096, auth: { type: "basic", username: "bot", secret: "********" } },
    ],
    giteaScheme: "https",
    giteaHost: "gitea.example.test",
    giteaPort: 443,
    giteaPaths: ["/api/v1/"],
    giteaTimeoutMs: 10000,
    giteaMaxBodyBytes: 10485760,
    giteaToken: "********",
    mcpRateLimit: 60,
    mcpRateWindowMs: 60000,
    apiRateLimit: 120,
    apiRateWindowMs: 60000,
  };
}

function apiRoutes(overrides: Record<string, FetchRoute> = {}): Record<string, FetchRoute> {
  return {
    "GET /api/config": () => ({ status: 200, body: { config: publicConfig() } }),
    "PUT /api/config": (call: FetchCall) => ({
      status: 200,
      body: { config: { ...publicConfig(), ...(call.body as Record<string, unknown>) }, audit: { action: "config.update", changedKeys: Object.keys(call.body as object) } },
    }),
    "GET /api/me": () => ({
      status: 200,
      body: { identity: { name: "admin@example.test", email: "admin@example.test", provider: "cloudflare-access", actor: "admin@example.test", roles: ["admin"], scopes: [], permissions: ["dashboard:read", "tokens:manage", "audit:read", "config:write"] } },
    }),
    "GET /api/tools": () => ({ status: 200, body: { tools: [{ toolId: "gitea.repos.list", requiredScope: "gitea:read" }, { toolId: "gitea.issues.create", requiredScope: "gitea:write" }] } }),
    "GET /api/tokens": () => ({
      status: 200,
      body: { tokens: [
        { id: "1", name: "ci", scopes: ["gitea:read"], createdAt: "2026-11-01T10:00:00.000Z", revokedAt: null },
        { id: "2", name: "old", scopes: [], createdAt: "2026-10-01T10:00:00.000Z", revokedAt: "2026-10-02T10:00:00.000Z" },
      ] },
    }),
    "PATCH /api/tokens/1": (call: FetchCall) => ({ status: 200, body: { token: { id: "1", name: "ci", ...(call.body as object) } } }),
    "DELETE /api/tokens/2": () => ({ status: 200, body: { deleted: true } }),
    "GET /api/audit?limit=100": () => ({
      status: 200,
      body: { verification: { valid: true, entries: 3, firstInvalidId: null }, entries: [
        { id: "3", actor: "admin@example.test", action: "config.read", toolId: null, payload: {}, ts: "2026-11-29T10:00:00.000Z" },
        { id: "2", actor: "token:1", action: "tool.call", toolId: "gitea.repos.list", payload: { ok: true }, ts: "2026-11-29T09:00:00.000Z" },
      ] },
    }),
    "GET /api/config/proxy": () => ({ status: 200, body: { proxy: { scheme: "https", host: "gitea.example.test", port: 443, paths: ["^/api/v1/"] } } }),
    ...overrides,
  };
}

async function openDashboard(url = "/", overrides: Record<string, FetchRoute> = {}): Promise<Browser> {
  const browser = createBrowser(dashboardHtml, url, apiRoutes(overrides));
  browser.run(dashboardScript);
  browser.run(configScript);
  await browser.settle();
  return browser;
}

function visibleSections(browser: Browser): string[] {
  return Array.from(browser.document.querySelectorAll("[data-section]")).filter((panel) => !panel.hidden).map((panel) => panel.dataset.section ?? "");
}

function currentNav(browser: Browser): string[] {
  return Array.from(browser.document.querySelectorAll("[data-nav]")).filter((link) => link.getAttribute("aria-current") === "page").map((link) => link.dataset.nav ?? "");
}

function puts(browser: Browser): FetchCall[] {
  return browser.calls.filter((call) => call.method === "PUT");
}

describe("coquille HTML du dashboard", () => {
  it("ne contient ni script, ni style, ni gestionnaire inline", () => {
    expect(configHtml).toBe(dashboardHtml);
    expect(dashboardHtml).not.toMatch(/<style(?:\s|>)/i);
    expect(dashboardHtml).not.toMatch(/\sstyle\s*=/i);
    expect(dashboardHtml).not.toMatch(/\son[a-z]+\s*=/i);
    expect(dashboardHtml).not.toMatch(/javascript:/i);
    const scripts = dashboardHtml.match(/<script\b[^>]*>[\s\S]*?<\/script>/gi) ?? [];
    expect(scripts).toEqual(['<script src="/dashboard.js"></script>', '<script src="/config.js"></script>']);
    expect(dashboardHtml).toContain('<link rel="stylesheet" href="/dashboard.css">');
  });

  it("liste chaque section dans le menu latéral avec son panneau", () => {
    expect(SECTION_IDS).toEqual(["vue-ensemble", "connecteurs", "jetons", "audit", "securite", "identite", "configuration"]);
    for (const section of DASHBOARD_SECTIONS) {
      expect(dashboardHtml).toMatch(new RegExp(`<a href="#/${section.id}" data-nav="${section.id}"><svg [^>]*aria-hidden="true">.*?</svg><span>${section.label}</span></a>`));
      expect(dashboardHtml).toMatch(new RegExp(`<section id="section-${section.id}" class="panel" data-section="${section.id}"`));
      expect(dashboardHtml).toContain(`id="title-${section.id}" class="panel-title" tabindex="-1"`);
    }
    const browser = createBrowser(dashboardHtml, "/", {});
    expect(visibleSections(browser)).toEqual(["vue-ensemble"]);
    expect(browser.document.byId("nav-toggle").getAttribute("aria-controls")).toBe("sidebar");
  });

  it("place les blocs attendus dans chaque section", () => {
    const browser = createBrowser(dashboardHtml, "/", {});
    const blocks: Record<string, string[]> = {
      "vue-ensemble": ["overview-provider", "overview-tokens", "overview-connectors", "overview-audit"],
      securite: ["config-form", "dashboardAuthProvider", "proxyTrustIps", "dashboardAdminEmails", "corsAllowedOrigin", "mcpRateLimit", "provider-warning", "security-checks"],
      identite: ["identity", "refresh-identity"],
      connecteurs: ["connectors-form", "connectors", "add-connector", "connector-template"],
      jetons: ["token-form", "scopes", "tokens", "new-token"],
      audit: ["audit", "integrity", "refresh-audit"],
      configuration: ["legacy-form", "giteaHost", "giteaPaths", "bootstrap-card", "bootstrap-form", "flat-config", "proxy"],
    };
    for (const [section, ids] of Object.entries(blocks)) {
      const panel = browser.document.byId(`section-${section}`);
      for (const id of ids) expect(panel.querySelector(`#${id}`), `${section} → #${id}`).not.toBeNull();
    }
  });

  it("garde le thème sombre et une sidebar repliable en CSS", () => {
    expect(dashboardStyles).toContain("prefers-color-scheme:dark");
    expect(dashboardStyles).toContain(".sidebar.is-open");
    expect(dashboardStyles).toMatch(/@media \(max-width:900px\)\{(?:(?!@media)[\s\S])*\.sidebar\{position:fixed/);
  });

  it("fournit des scripts syntaxiquement valides, isolés dans une IIFE", () => {
    for (const script of [dashboardScript, configScript]) {
      expect(() => new vm.Script(script)).not.toThrow();
      expect(script.trim()).toMatch(/^'use strict';\n\(\(\)=>\{[\s\S]*\}\)\(\);$/);
    }
  });
});

describe("navigation par fragment", () => {
  it("ouvre la vue d'ensemble par défaut et Sécurité sur /config", async () => {
    const home = await openDashboard("/");
    expect(visibleSections(home)).toEqual(["vue-ensemble"]);
    expect(currentNav(home)).toEqual(["vue-ensemble"]);
    expect(home.document.title).toBe("Vue d’ensemble — Keso");

    const config = await openDashboard("/config");
    expect(visibleSections(config)).toEqual(["securite"]);
    expect(currentNav(config)).toEqual(["securite"]);
  });

  it("affiche la section ciblée au clic sans rechargement et reste liable", async () => {
    const browser = await openDashboard("/#/connecteurs");
    expect(visibleSections(browser)).toEqual(["connecteurs"]);

    for (const section of SECTION_IDS) {
      await browser.navigate(`#/${section}`);
      expect(visibleSections(browser)).toEqual([section]);
      expect(currentNav(browser)).toEqual([section]);
      expect(browser.document.activeElement?.id).toBe(`title-${section}`);
      expect(browser.document.byId("section-title").textContent).toBe(browser.document.byId(`title-${section}`).textContent);
    }
  });

  it("remplace une section inconnue par la section par défaut et ignore les ancres internes", async () => {
    const browser = await openDashboard("/");
    await browser.navigate("#/inconnue");
    expect(browser.location.hash).toBe("#/vue-ensemble");
    expect(visibleSections(browser)).toEqual(["vue-ensemble"]);

    await browser.navigate("#/jetons");
    await browser.navigate("#main-content");
    expect(visibleSections(browser)).toEqual(["jetons"]);
  });

  it("replie la sidebar mobile au clic, à la navigation et sur Échap", async () => {
    const browser = await openDashboard("/");
    const sidebar = browser.document.byId("sidebar");
    const toggle = browser.document.byId("nav-toggle");
    toggle.dispatchEvent(new FakeEvent("click"));
    expect(sidebar.classList.contains("is-open")).toBe(true);
    expect(toggle.getAttribute("aria-expanded")).toBe("true");
    expect(browser.document.byId("sidebar-backdrop").hidden).toBe(false);

    await browser.navigate("#/audit");
    expect(sidebar.classList.contains("is-open")).toBe(false);
    expect(toggle.getAttribute("aria-expanded")).toBe("false");

    toggle.dispatchEvent(new FakeEvent("click"));
    browser.document.dispatchEvent(new FakeEvent("keydown", { key: "Escape" }));
    expect(sidebar.classList.contains("is-open")).toBe(false);
    expect(browser.document.activeElement).toBe(toggle);
  });

  it("charge l'audit et l'allowlist à la première ouverture de leur section seulement", async () => {
    const browser = await openDashboard("/");
    const count = (path: string): number => browser.calls.filter((call) => call.path === path).length;
    expect(count("/api/audit?limit=100")).toBe(0);
    await browser.navigate("#/audit");
    await browser.navigate("#/vue-ensemble");
    await browser.navigate("#/audit");
    expect(count("/api/audit?limit=100")).toBe(1);
    expect(count("/api/config/proxy")).toBe(0);
    await browser.navigate("#/configuration");
    expect(count("/api/config/proxy")).toBe(1);
  });
});

describe("rendu des sections", () => {
  it("vue d'ensemble : provider, jetons actifs, connecteurs et audit", async () => {
    const browser = await openDashboard("/");
    const text = (id: string): string => browser.document.byId(id).textContent;
    expect(text("overview-provider")).toBe("cloudflare-access");
    expect(text("overview-tokens")).toBe("1");
    expect(text("overview-connectors")).toBe("2");
    expect(text("auth-mode")).toBe("cloudflare-access");
    await browser.navigate("#/audit");
    expect(text("overview-audit")).toBe("intègre");
    expect(text("overview-alerts")).toContain("n8n utilise HTTP en clair");
    expect(text("overview-alerts")).not.toContain("Quota");
  });

  it("panneau de brassage : un câble par couple jeton actif / service", async () => {
    const catalog = [
      { name: "gitea.repos.list", toolId: "gitea.repos.list", requiredScope: "tool:gitea.repos.list", description: "Liste" },
      { name: "n8n.call", toolId: "connector.n8n.call", requiredScope: "tool:connector.n8n.call", description: "Appel" },
    ];
    const token = (id: string, name: string, scopes: string[], revokedAt: string | null = null) => ({ id, name, scopes, createdAt: null, revokedAt });
    const browser = await openDashboard("/", {
      "GET /api/tools": () => ({ status: 200, body: { tools: catalog } }),
      "GET /api/tokens": () => ({ status: 200, body: { tokens: [
        token("1", "<b>agent</b>", ["tool:gitea.repos.list", "tool:connector.n8n.call"]),
        token("2", "admin", ["config:write"]),
        token("3", "ancien", ["tool:gitea.repos.list"], "2026-10-02T10:00:00.000Z"),
        token("4", "orphelin", ["retiré"]),
      ] } }),
    });
    const bay = browser.document.byId("patchbay");
    const ends = Array.from(bay.querySelectorAll(".bay-end"), (end) => end.textContent);
    expect(ends).toEqual(["<b>agent</b>2 outils", "admin1 outil", "orphelinaucun outil", "giteagitea.example.test:443 · 1 jeton", "n8nn8n.example.test:5678 · 1 jeton", "Administration de KesoConfiguration · 1 jeton"]);
    expect(bay.querySelector("b")).toBeNull();
    const wires = Array.from(bay.querySelectorAll("path"), (wire) => wire.getAttribute("class"));
    expect(wires).toEqual(["cable-0 wire-1", "cable-1 wire-1", "cable-admin wire-1"]);

    bay.querySelectorAll(".bay-end")[1]?.dispatchEvent(new FakeEvent("focus"));
    expect(Array.from(bay.querySelectorAll("path"), (wire) => wire.classList.contains("is-dim"))).toEqual([true, true, false]);
    bay.querySelectorAll(".bay-end")[1]?.dispatchEvent(new FakeEvent("blur"));
    expect(Array.from(bay.querySelectorAll("path"), (wire) => wire.getAttribute("class"))).toEqual(wires);
  });

  it("connecteurs : fiches repliées, rouvertes sur champ invalide et conservées ouvertes après enregistrement", async () => {
    const browser = await openDashboard("/#/connecteurs");
    const card = (index: number) => browser.document.byId("connectors").querySelectorAll(".connector-card")[index]!;
    const open = () => [0, 1].map((index) => card(index).querySelector("[data-connector-body]")?.hidden === false);
    expect(open()).toEqual([false, false]);
    card(1).querySelector("[data-toggle-connector]")?.dispatchEvent(new FakeEvent("click"));
    expect(open()).toEqual([false, true]);
    expect(card(1).querySelector("[data-toggle-connector]")?.getAttribute("aria-expanded")).toBe("true");

    const form = browser.document.byId("connectors-form");
    card(1).querySelector("[data-filter]")!.dispatchEvent(new FakeEvent("input"));
    expect(form.classList.contains("is-dirty")).toBe(false);
    const timeout = card(1).querySelector('[data-field="timeoutMs"]')!;
    timeout.value = "6000";
    timeout.dispatchEvent(new FakeEvent("input"));
    expect(form.classList.contains("is-dirty")).toBe(true);
    form.dispatchEvent(new FakeEvent("submit"));
    await browser.settle();
    expect(form.classList.contains("is-dirty")).toBe(false);
    expect(open()).toEqual([false, true]);

    card(0).querySelector('[data-field="host"]')!.dispatchEvent(new FakeEvent("invalid"));
    expect(open()).toEqual([true, true]);
  });

  it("audit : masque les consultations du dashboard, nomme les jetons et signale les refus", async () => {
    const entry = (id: string, actor: string, action: string, toolId: string | null = null) => ({ id, actor, action, toolId, payload: { ok: true }, ts: "2026-11-29T10:00:00.000Z", hash: id.repeat(64), prevHash: null });
    const browser = await openDashboard("/#/audit", {
      "GET /api/audit?limit=100": () => ({ status: 200, body: { verification: { valid: true, entries: 4, firstInvalidId: null }, entries: [
        entry("4", "admin@example.test", "dashboard.access"), entry("3", "admin@example.test", "dashboard.audit_read"),
        entry("2", "1", "mcp.tool_denied", "gitea.issues.create"), entry("1", "admin@example.test", "dashboard.token_created"),
      ] } }),
    });
    const rows = () => Array.from(browser.document.byId("audit").querySelectorAll(".audit-row"));
    expect(rows().map((row) => row.hidden)).toEqual([true, true, false, false]);
    expect(rows()[2]?.textContent).toContain("ci");
    expect(rows()[2]?.querySelector(".refused")?.textContent).toBe("Appel refusé : droit manquant");
    expect(rows()[2]?.querySelector("code")?.textContent).toBe("22222222");
    const toggle = browser.document.byId("audit-reads");
    toggle.checked = true;
    toggle.dispatchEvent(new FakeEvent("change"));
    expect(rows().map((row) => row.hidden)).toEqual([false, false, false, false]);
  });

  it("jetons : révocation, édition des scopes et suppression confirmée", async () => {
    const browser = await openDashboard("/#/jetons");
    expect(Array.from(browser.document.byId("scopes").querySelectorAll("input"), (input) => input.value)).toEqual(["gitea:read", "gitea:write", "config:write"]);
    const rows = browser.document.byId("tokens").querySelectorAll("tr");
    expect(rows).toHaveLength(2);
    expect(Array.from(rows[0]?.querySelectorAll("button") ?? [], (button) => button.textContent)).toEqual(["Révoquer", "Éditer les scopes"]);
    expect(rows[1]?.querySelector("button")?.textContent).toBe("Supprimer");
    expect(rows[1]?.classList.contains("revoked")).toBe(true);

    rows[0]?.querySelectorAll("button")[1]?.dispatchEvent(new FakeEvent("click"));
    const scopeInputs = rows[0]?.querySelectorAll("input") ?? [];
    expect(Array.from(scopeInputs, (input) => [input.value, input.checked])).toEqual([["gitea:read", true], ["gitea:write", false], ["config:write", false]]);
    if (scopeInputs[0] !== undefined) scopeInputs[0].checked = false;
    if (scopeInputs[1] !== undefined) scopeInputs[1].checked = true;
    rows[0]?.querySelector("button")?.dispatchEvent(new FakeEvent("click"));
    await browser.settle();
    expect(browser.calls.filter((call) => call.method === "PATCH").map((call) => call.body)).toEqual([{ scopes: ["gitea:write"] }]);

    const deleteButton = browser.document.byId("tokens").querySelectorAll("tr")[1]?.querySelector("button");
    browser.window.confirmAnswer = false;
    deleteButton?.dispatchEvent(new FakeEvent("click"));
    await browser.settle();
    expect(browser.calls.filter((call) => call.method === "DELETE")).toHaveLength(0);
    browser.window.confirmAnswer = true;
    deleteButton?.dispatchEvent(new FakeEvent("click"));
    await browser.settle();
    expect(browser.calls.filter((call) => call.method === "DELETE").map((call) => call.path)).toEqual(["/api/tokens/2"]);
  });

  it("jetons : conserve config:write lors de l'édition", async () => {
    const browser = await openDashboard("/#/jetons", {
      "GET /api/tokens": () => ({
        status: 200,
        body: { tokens: [{ id: "1", name: "admin", scopes: ["gitea:read", "config:write", "legacy:removed"], createdAt: "2026-11-01T10:00:00.000Z", revokedAt: null }] },
      }),
    });
    const row = browser.document.byId("tokens").querySelector("tr");
    row?.querySelectorAll("button")[1]?.dispatchEvent(new FakeEvent("click"));
    expect(Array.from(row?.querySelectorAll("input") ?? [], (input) => [input.value, input.checked])).toEqual([
      ["gitea:read", true],
      ["gitea:write", false],
      ["config:write", true],
    ]);
    expect(row?.textContent).toContain("Scopes hors catalogue non modifiables : legacy:removed");
    row?.querySelector("button")?.dispatchEvent(new FakeEvent("click"));
    await browser.settle();
    expect(browser.calls.filter((call) => call.method === "PATCH").map((call) => call.body)).toEqual([
      { scopes: ["gitea:read", "config:write"] },
    ]);
  });

  it("jetons : session non admin — les jetons config:write sont protégés", async () => {
    const nonAdminMe = {
      status: 200,
      body: { identity: { name: "user@example.test", email: "user@example.test", provider: "cloudflare-access", actor: "user@example.test", roles: [], scopes: [], permissions: ["dashboard:read", "tokens:manage"] } },
    };
    const browser = await openDashboard("/#/jetons", {
      "GET /api/me": () => nonAdminMe,
      "GET /api/tokens": () => ({
        status: 200,
        body: { tokens: [
          { id: "1", name: "admin", scopes: ["gitea:read", "config:write", "legacy:removed"], createdAt: "2026-11-01T10:00:00.000Z", revokedAt: null },
          { id: "2", name: "ordinaire", scopes: ["gitea:read"], createdAt: "2026-11-02T10:00:00.000Z", revokedAt: null },
          { id: "3", name: "admin-révoqué", scopes: ["config:write"], createdAt: "2026-11-03T10:00:00.000Z", revokedAt: "2026-11-04T10:00:00.000Z" },
        ] },
      }),
    });
    // Création : config:write absent du picker.
    expect(Array.from(browser.document.byId("scopes").querySelectorAll("input"), (input) => input.value)).toEqual(["gitea:read", "gitea:write"]);
    // Le serveur reste la source de vérité, mais l'UI n'offre aucune mutation
    // d'un jeton d'administration à une session non admin.
    const rows = browser.document.byId("tokens").querySelectorAll("tr");
    expect(rows[0]?.querySelectorAll("button")).toHaveLength(0);
    expect(rows[0]?.textContent).toContain("Réservé aux administrateurs");
    expect(Array.from(rows[1]?.querySelectorAll("button") ?? [], (button) => button.textContent)).toEqual(["Révoquer", "Éditer les scopes"]);
    expect(rows[2]?.querySelectorAll("button")).toHaveLength(0);
    expect(rows[2]?.textContent).toContain("Réservé aux administrateurs");
    expect(browser.calls.filter((call) => ["PATCH", "POST", "DELETE"].includes(call.method) && call.path.startsWith("/api/tokens/"))).toHaveLength(0);
  });

  it("continue de charger les jetons et les scopes si l'identité échoue", async () => {
    const browser = await openDashboard("/#/jetons", {
      "GET /api/me": () => ({ status: 500, body: { error: "identity_unavailable" } }),
    });
    expect(browser.calls.some((call) => call.path === "/api/tools")).toBe(true);
    expect(browser.calls.some((call) => call.path === "/api/tokens")).toBe(true);
    expect(browser.document.byId("tokens").querySelectorAll("tr")).toHaveLength(2);
    expect(Array.from(browser.document.byId("scopes").querySelectorAll("input"), (input) => input.value)).toEqual(["gitea:read", "gitea:write"]);
    expect(browser.document.byId("page-error").hidden).toBe(false);
    expect(browser.document.byId("page-error").textContent).toBe("Erreur 500 : identity_unavailable");
  });

  it("jetons : interdit l'édition si le catalogue des scopes échoue", async () => {
    const browser = await openDashboard("/#/jetons", {
      "GET /api/tools": () => ({ status: 503, body: { error: "catalogue_unavailable" } }),
    });
    const edit = browser.document.byId("tokens").querySelectorAll("tr")[0]?.querySelectorAll("button")[1];
    expect(edit?.disabled).toBe(true);
    expect(edit?.title).toBe("Catalogue des scopes indisponible.");
    edit?.dispatchEvent(new FakeEvent("click"));
    await browser.settle();
    expect(browser.calls.filter((call) => call.method === "PATCH")).toHaveLength(0);
  });

  it("identité : utilisateur, provider, rôles et permissions effectives", async () => {
    const browser = await openDashboard("/#/identite");
    const identity = browser.document.byId("identity");
    expect(Array.from(identity.querySelectorAll("dt"), (term) => term.textContent)).toEqual(["Utilisateur", "E-mail", "Provider", "Acteur d’audit", "Rôles", "Scopes déclarés", "Permissions effectives"]);
    expect(identity.textContent).toContain("cloudflare-access");
    expect(Array.from(identity.querySelectorAll(".chip"), (chip) => chip.textContent)).toEqual(["admin", "dashboard:read", "tokens:manage", "audit:read", "config:write"]);
    expect(browser.document.byId("sidebar-user").textContent).toBe("admin@example.test");
  });

  it("audit : intégrité de la chaîne et entrées récentes", async () => {
    const browser = await openDashboard("/#/audit");
    expect(browser.document.byId("integrity").textContent).toBe("Chaîne intègre · 3 entrées vérifiées");
    expect(browser.document.byId("integrity").classList.contains("ok")).toBe(true);
    const rows = browser.document.byId("audit").querySelectorAll("tr");
    expect(rows).toHaveLength(2);
    expect(rows[1]?.textContent).toContain("gitea.repos.list");
  });

  it("connecteurs : une carte par connecteur, auth bearer/basic, gitea verrouillé", async () => {
    const browser = await openDashboard("/#/connecteurs");
    const cards = browser.document.byId("connectors").querySelectorAll(".connector-card");
    expect(cards).toHaveLength(2);
    const [gitea, n8n] = cards;
    expect(gitea?.querySelector('[data-field="id"]')?.readOnly).toBe(true);
    expect(gitea?.querySelector("[data-basic-field]")?.hidden).toBe(true);
    expect(n8n?.querySelector("[data-basic-field]")?.hidden).toBe(false);
    expect(n8n?.querySelector('[data-field="username"]')?.value).toBe("bot");
    expect(n8n?.querySelector('[data-label="secret"]')?.textContent).toBe("Nouveau mot de passe");
    expect(n8n?.querySelector('[data-field="secret"]')?.value).toBe("");

    browser.document.byId("connectors-form").dispatchEvent(new FakeEvent("submit"));
    await browser.settle();
    expect(puts(browser)).toHaveLength(0);
    expect(browser.document.byId("connectors-result").textContent).toBe("Aucune modification à appliquer.");
  });

  it("sécurité : champs remplis, avertissements et envoi des seules clés modifiées", async () => {
    const browser = await openDashboard("/#/securite");
    expect(browser.document.byId("dashboardAuthProvider").value).toBe("cloudflare-access");
    expect(browser.document.byId("cloudflareAllowedEmails").value).toBe("admin@example.test");
    expect(browser.document.byId("dashboardAdminEmails").value).toBe("admin@example.test");
    const checks = browser.document.byId("security-checks").querySelectorAll("li");
    expect(checks.length).toBeGreaterThan(0);
    expect(Array.from(checks).some((check) => check.textContent.includes("n8n utilise HTTP en clair"))).toBe(true);

    browser.document.byId("mcpRateLimit").value = "30";
    browser.document.byId("config-form").dispatchEvent(new FakeEvent("submit"));
    await browser.settle();
    expect(puts(browser).map((call) => call.body)).toEqual([{ mcpRateLimit: 30 }]);
    expect(browser.document.byId("result").textContent).toContain("Diff audité : mcpRateLimit.");
  });

  it("configuration : clés plates historiques, vue effective et allowlist", async () => {
    const browser = await openDashboard("/#/configuration");
    expect(browser.document.byId("giteaHost").value).toBe("gitea.example.test");
    expect(browser.document.byId("giteaPaths").value).toBe("/api/v1/");
    const flatKeys = Array.from(browser.document.byId("flat-config").querySelectorAll("tr"), (row) => row.children[0]?.textContent);
    expect(flatKeys).toContain("giteaToken");
    expect(flatKeys).not.toContain("connectors");
    expect(browser.document.byId("flat-config").textContent).toContain('"********"');
    expect(browser.document.byId("proxy").textContent).toContain("https://gitea.example.test:443");

    browser.document.byId("giteaPort").value = "8443";
    browser.document.byId("legacy-form").dispatchEvent(new FakeEvent("submit"));
    await browser.settle();
    expect(puts(browser).map((call) => call.body)).toEqual([{ giteaPort: 8443 }]);
  });

  it("configuration : formulaire de bootstrap du secret Gitea réservé à la session admin", async () => {
    // Session admin (permission config:write de /api/me) : la carte est visible et le POST part.
    const admin = await openDashboard("/#/configuration", {
      "POST /api/bootstrap/secret-gitea": () => ({ status: 201, body: { initialized: true } }),
    });
    expect(admin.document.byId("bootstrap-card").hidden).toBe(false);
    admin.document.byId("bootstrap-token").value = "gitea-bootstrap-secret";
    admin.document.byId("bootstrap-form").dispatchEvent(new FakeEvent("submit"));
    await admin.settle();
    expect(admin.calls.filter((call) => call.method === "POST" && call.path === "/api/bootstrap/secret-gitea").map((call) => call.body)).toEqual([{ token: "gitea-bootstrap-secret" }]);
    expect(admin.document.byId("bootstrap-result").textContent).toContain("Secret Gitea initialisé");
    expect(admin.document.byId("bootstrap-result").className).toBe("notice success");

    // Session non admin : la carte reste cachée, aucun appel bootstrap.
    const nonAdminMe = {
      status: 200,
      body: { identity: { name: "user@example.test", email: "user@example.test", provider: "cloudflare-access", actor: "user@example.test", roles: [], scopes: [], permissions: ["dashboard:read", "tokens:manage"] } },
    };
    const nonAdmin = await openDashboard("/#/configuration", { "GET /api/me": () => nonAdminMe });
    expect(nonAdmin.document.byId("bootstrap-card").hidden).toBe(true);
    expect(nonAdmin.calls.filter((call) => call.path === "/api/bootstrap/secret-gitea")).toHaveLength(0);
  });

  it("configuration : après bootstrap du secret Gitea, le PUT des connecteurs envoie le secret masqué (jamais null)", async () => {
    const sansSecret = (): Record<string, unknown> => ({
      ...publicConfig(),
      giteaToken: null,
      connectors: (publicConfig().connectors as Array<Record<string, unknown>>).map((connector) =>
        connector.id === "gitea" ? { ...connector, auth: { type: "bearer", secret: null } } : connector
      ),
    });
    let config: Record<string, unknown> = sansSecret();
    const routes: Record<string, FetchRoute> = {
      "GET /api/config": () => ({ status: 200, body: { config } }),
      "POST /api/bootstrap/secret-gitea": () => {
        config = publicConfig();
        return { status: 201, body: { initialized: true } };
      },
    };
    const cardOf = (browser: Browser, id: string): FakeElement | undefined =>
      Array.from(browser.document.byId("connectors").querySelectorAll(".connector-card")).find(
        (card) => card.querySelector('[data-field="id"]')?.value === id
      );
    const giteaSecretOf = (body: unknown): unknown =>
      (body as { connectors: Array<{ id: string; auth: { secret: unknown } }> }).connectors.find((entry) => entry.id === "gitea")?.auth.secret;
    const setN8nTimeout = (browser: Browser, value: string): void => {
      const field = cardOf(browser, "n8n")?.querySelector('[data-field="timeoutMs"]');
      if (!field) throw new Error("champ timeoutMs du connecteur n8n introuvable");
      field.value = value;
    };
    const lastConnectorsPut = (browser: Browser): unknown =>
      puts(browser).map((call) => call.body).find((body) => Array.isArray((body as { connectors?: unknown }).connectors));

    // Cas 1 : aucune modification non enregistrée → rechargement complet de la config après le bootstrap.
    const clean = await openDashboard("/#/configuration", routes);
    clean.document.byId("bootstrap-token").value = "gitea-bootstrap-secret";
    clean.document.byId("bootstrap-form").dispatchEvent(new FakeEvent("submit"));
    await clean.settle();
    expect(clean.calls.filter((call) => call.method === "GET" && call.path === "/api/config")).toHaveLength(2);
    setN8nTimeout(clean, "6000");
    clean.document.byId("connectors-form").dispatchEvent(new FakeEvent("input"));
    clean.document.byId("connectors-form").dispatchEvent(new FakeEvent("submit"));
    await clean.settle();
    expect(giteaSecretOf(lastConnectorsPut(clean))).toBe("********");

    // Cas 2 : modifications non enregistrées → pas de rechargement, currentConfig patché (secret masqué + indice de la carte).
    config = sansSecret();
    const dirty = await openDashboard("/#/configuration", routes);
    setN8nTimeout(dirty, "7000");
    dirty.document.byId("connectors-form").dispatchEvent(new FakeEvent("input"));
    dirty.document.byId("bootstrap-token").value = "gitea-bootstrap-secret";
    dirty.document.byId("bootstrap-form").dispatchEvent(new FakeEvent("submit"));
    await dirty.settle();
    expect(dirty.calls.filter((call) => call.method === "GET" && call.path === "/api/config")).toHaveLength(1);
    expect(cardOf(dirty, "gitea")?.querySelector("[data-secret-hint]")?.textContent).toContain("Secret configuré");
    dirty.document.byId("connectors-form").dispatchEvent(new FakeEvent("submit"));
    await dirty.settle();
    expect(giteaSecretOf(lastConnectorsPut(dirty))).toBe("********");

    // Cas 3 : le bootstrap répond 409 (déjà initialisé) → synchronisation identique au succès.
    config = sansSecret();
    const conflict = await openDashboard("/#/configuration", {
      ...routes,
      "POST /api/bootstrap/secret-gitea": () => {
        config = publicConfig();
        return { status: 409, body: { error: "already_initialized" } };
      },
    });
    conflict.document.byId("bootstrap-token").value = "gitea-bootstrap-secret";
    conflict.document.byId("bootstrap-form").dispatchEvent(new FakeEvent("submit"));
    await conflict.settle();
    expect(conflict.calls.filter((call) => call.method === "GET" && call.path === "/api/config")).toHaveLength(2);
    expect(conflict.document.byId("bootstrap-result").textContent).toContain("Erreur 409");
    setN8nTimeout(conflict, "8000");
    conflict.document.byId("connectors-form").dispatchEvent(new FakeEvent("input"));
    conflict.document.byId("connectors-form").dispatchEvent(new FakeEvent("submit"));
    await conflict.settle();
    expect(giteaSecretOf(lastConnectorsPut(conflict))).toBe("********");

    // Cas 4 : le rechargement échoue → le patch local empêche un PUT avec secret null.
    config = sansSecret();
    let configReads = 0;
    const reloadFailure = await openDashboard("/#/configuration", {
      ...routes,
      "GET /api/config": () => ++configReads === 1
        ? { status: 200, body: { config } }
        : { status: 429, body: { error: "too_many_requests" } },
    });
    reloadFailure.document.byId("bootstrap-token").value = "gitea-bootstrap-secret";
    reloadFailure.document.byId("bootstrap-form").dispatchEvent(new FakeEvent("submit"));
    await reloadFailure.settle();
    expect(reloadFailure.document.byId("connectors-result").textContent).toContain("Rechargement après bootstrap : erreur 429");
    expect(cardOf(reloadFailure, "gitea")?.querySelector("[data-secret-hint]")?.textContent).toContain("Secret configuré");
    setN8nTimeout(reloadFailure, "9000");
    reloadFailure.document.byId("connectors-form").dispatchEvent(new FakeEvent("input"));
    reloadFailure.document.byId("connectors-form").dispatchEvent(new FakeEvent("submit"));
    await reloadFailure.settle();
    expect(giteaSecretOf(lastConnectorsPut(reloadFailure))).toBe("********");

    // Cas 5 : sans configuration initiale, l'événement reste sans effet et sans appel supplémentaire.
    const unloaded = await openDashboard("/#/configuration", {
      "GET /api/config": () => ({ status: 503, body: { error: "unavailable" } }),
      "POST /api/bootstrap/secret-gitea": () => ({ status: 201, body: { initialized: true } }),
    });
    unloaded.document.byId("connectors-form").dispatchEvent(new FakeEvent("input"));
    unloaded.document.byId("bootstrap-token").value = "gitea-bootstrap-secret";
    unloaded.document.byId("bootstrap-form").dispatchEvent(new FakeEvent("submit"));
    await unloaded.settle();
    expect(unloaded.calls.filter((call) => call.method === "GET" && call.path === "/api/config")).toHaveLength(1);
    expect(unloaded.document.byId("bootstrap-result").textContent).toContain("Secret Gitea initialisé");
  });

  it("demande confirmation avant d'écraser les modifications d'une autre section", async () => {
    const browser = await openDashboard("/#/configuration");
    browser.document.byId("mcpRateLimit").value = "30";
    browser.document.byId("config-form").dispatchEvent(new FakeEvent("input"));
    browser.document.byId("giteaPort").value = "8443";
    browser.window.confirmAnswer = false;
    browser.document.byId("legacy-form").dispatchEvent(new FakeEvent("submit"));
    await browser.settle();
    expect(puts(browser)).toHaveLength(0);
  });
});
