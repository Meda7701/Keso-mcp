/**
 * Coquille HTML unique, servie sur `/` et `/config` : un menu latéral liste les
 * sections, le routeur de `/dashboard.js` affiche celle désignée par le
 * fragment `#/<section>` sans rechargement. La CSP stricte du serveur
 * s'applique : aucun script ni style inline, aucun attribut `style` ou `on*`.
 */

/** Sections du dashboard, dans l'ordre du menu : usage courant, puis réglages. */
export const DASHBOARD_SECTIONS = [
  { id: "vue-ensemble", label: "Vue d’ensemble" },
  { id: "connecteurs", label: "Connecteurs" },
  { id: "jetons", label: "Jetons" },
  { id: "audit", label: "Audit" },
  { id: "securite", label: "Sécurité" },
  { id: "identite", label: "Identité" },
  { id: "configuration", label: "Configuration" },
] as const;

export type DashboardSectionId = (typeof DASHBOARD_SECTIONS)[number]["id"];

/** Icônes au trait (24×24), décoratives : le libellé reste toujours écrit. */
const ICONS: Record<DashboardSectionId, string> = {
  "vue-ensemble": '<rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/>',
  connecteurs: '<path d="M9 2v5M15 2v5M6 7h12v4a6 6 0 0 1-12 0zM12 17v5"/>',
  jetons: '<circle cx="7.5" cy="15.5" r="4.5"/><path d="m10.7 12.3 9.8-9.8M16.5 6.5l3 3M14 9l2 2"/>',
  audit: '<path d="M9 6h12M9 12h12M9 18h12"/><circle cx="4.5" cy="6" r="1"/><circle cx="4.5" cy="12" r="1"/><circle cx="4.5" cy="18" r="1"/>',
  securite: '<path d="M12 3 4.5 6v5.5c0 4.6 3.2 8.5 7.5 9.5 4.3-1 7.5-4.9 7.5-9.5V6z"/>',
  identite: '<circle cx="12" cy="8" r="4"/><path d="M4.5 21c.6-4 3.8-6.5 7.5-6.5s6.9 2.5 7.5 6.5"/>',
  configuration: '<path d="M4 6h9M17 6h3M4 12h3M11 12h9M4 18h11M19 18h1"/><circle cx="15" cy="6" r="2"/><circle cx="9" cy="12" r="2"/><circle cx="17" cy="18" r="2"/>',
};

/** Usage courant d'abord (les quatre premières sections), réglages ensuite. */
function navGroup(label: string, sections: readonly (typeof DASHBOARD_SECTIONS)[number][]): string {
  const links = sections.map((section) => `<li><a href="#/${section.id}" data-nav="${section.id}"><svg viewBox="0 0 24 24" aria-hidden="true">${ICONS[section.id]}</svg><span>${section.label}</span></a></li>`).join("");
  const id = `nav-${label.toLowerCase()}`;
  return `<div class="nav-group"><p id="${id}" class="nav-label">${label}</p><ul aria-labelledby="${id}">${links}</ul></div>`;
}
const navLinks = navGroup("Pilotage", DASHBOARD_SECTIONS.slice(0, 4)) + navGroup("Réglages", DASHBOARD_SECTIONS.slice(4));

function panel(id: DashboardSectionId, title: string, intro: string, body: string): string {
  return `<section id="section-${id}" class="panel" data-section="${id}" aria-labelledby="title-${id}"${id === "vue-ensemble" ? "" : " hidden"}>
<header class="panel-header"><h1 id="title-${id}" class="panel-title" tabindex="-1">${title}</h1>${intro}</header>
${body}
</section>`;
}

function intro(text: string): string {
  return `<p class="panel-intro">${text}</p>`;
}

function saveBar(resultId: string, buttonId: string, label: string): string {
  return `<div class="save-bar"><span class="dirty-note">Modifications non enregistrées</span><p id="${resultId}" class="notice" role="status" aria-live="polite" hidden></p><button id="${buttonId}" class="button primary" type="submit">${label}</button></div>`;
}

const overviewPanel = panel(
  "vue-ensemble",
  "Vue d’ensemble",
  `<dl class="state">
<div><dt>jetons actifs</dt><dd id="overview-tokens">…</dd></div>
<div><dt>connecteurs</dt><dd id="overview-connectors">…</dd></div>
<div class="text"><dt>Journal d’audit</dt><dd id="overview-audit">non vérifié</dd></div>
<div class="text"><dt>Accès par</dt><dd id="overview-provider">…</dd></div>
</dl>`,
  `<section class="patchbay" aria-labelledby="bay-title">
<h2 id="bay-title">Qui accède à quoi</h2>
<div id="patchbay" class="bay" aria-live="polite"><p class="bay-empty">Chargement des branchements…</p></div>
<p class="bay-note">Un câble relie un jeton à un service qu’il peut appeler. Plus il est épais, plus le jeton y dispose d’outils.</p>
</section>
<section class="block split" aria-labelledby="alerts-title"><div class="block-head"><div><h2 id="alerts-title">Alertes</h2><p>Points relevés dans la configuration active. <a href="#/securite">Régler la sécurité</a></p></div></div>
<ul id="overview-alerts" class="check-list"><li class="muted">Chargement…</li></ul></section>`,
);

const securityPanel = panel(
  "securite",
  "Sécurité",
  intro("Chaque changement s’applique aussitôt, sans redémarrage, et laisse une trace dans l’audit."),
  `<section class="block split" aria-labelledby="checks-title"><div class="block-head"><div><h2 id="checks-title">Contrôles</h2><p>Calculés sur la configuration active.</p></div></div>
<ul id="security-checks" class="check-list" aria-live="polite"><li class="muted">Chargement de la configuration…</li></ul></section>
<form id="config-form" class="config-form">
<section class="block split" aria-labelledby="access-title"><div class="block-head"><div><h2 id="access-title">Accès au dashboard</h2><p>Qui vérifie l’identité des visiteurs, et depuis quelles adresses.</p></div></div><div><div class="form-grid">
<div class="field"><label for="dashboardAuthProvider">Provider d’authentification</label><select id="dashboardAuthProvider" name="dashboardAuthProvider" required><option value="deny">deny — accès fermé</option><option value="proxy-trust">proxy-trust — proxy privé</option><option value="cloudflare-access">cloudflare-access — accès public protégé</option></select></div>
<div class="field"><label for="proxySharedSecret">Nouveau secret du proxy</label><input id="proxySharedSecret" name="proxySharedSecret" type="password" minlength="32" autocomplete="new-password"><span id="proxySecretHint" class="hint">Laisser vide pour conserver le secret actuel.</span></div>
<div class="field field-span-2"><label for="proxyTrustIps">IPs/CIDR du proxy de confiance</label><textarea id="proxyTrustIps" name="proxyTrustIps" placeholder="10.0.0.100&#10;10.0.0.0/24"></textarea><span class="hint">Une entrée par ligne.</span></div>
<div class="field field-span-2"><label for="dashboardAdminEmails">Identités administrateur</label><textarea id="dashboardAdminEmails" name="dashboardAdminEmails" placeholder="admin@example.test"></textarea><span class="hint">Une identité par ligne : un e-mail ou, en proxy-trust, la valeur exacte de Remote-User (par exemple le nom d’utilisateur Authelia). Liste vide : plus aucun administrateur, et le scope config:write ne peut plus être émis.</span></div>
<div class="field field-span-2"><label for="corsAllowedOrigin">Origine CORS autorisée</label><input id="corsAllowedOrigin" name="corsAllowedOrigin" type="url" placeholder="https://keso.example.test"><span class="hint">Origine HTTPS exacte, sans joker ni chemin.</span></div>
</div><div id="provider-warning" class="notice warning" role="alert"></div></div></section>
<section class="block split" aria-labelledby="cloudflare-title"><div class="block-head"><div><h2 id="cloudflare-title">Cloudflare Access</h2><p>Nécessaire seulement si ce provider est choisi.</p></div></div><div class="form-grid">
<div class="field"><label for="cloudflareTeamDomain">Domaine de l’équipe</label><input id="cloudflareTeamDomain" name="cloudflareTeamDomain" placeholder="my-team"></div>
<div class="field"><label for="cloudflareAudience">Audience Access</label><input id="cloudflareAudience" name="cloudflareAudience"></div>
<div class="field field-span-2"><label for="cloudflareAllowedEmails">E-mails autorisés</label><textarea id="cloudflareAllowedEmails" name="cloudflareAllowedEmails" placeholder="admin@example.test"></textarea><span class="hint">Une adresse par ligne.</span></div>
</div></section>
<section class="block split" aria-labelledby="limits-title"><div class="block-head"><div><h2 id="limits-title">Limites de débit</h2><p>Nombre de requêtes acceptées par client et par fenêtre de temps.</p></div></div><div class="form-grid">
<div class="field"><label for="mcpRateLimit">Requêtes MCP / fenêtre</label><input id="mcpRateLimit" name="mcpRateLimit" type="number" min="1" max="100000" required></div>
<div class="field"><label for="mcpRateWindowMs">Fenêtre MCP (ms)</label><input id="mcpRateWindowMs" name="mcpRateWindowMs" type="number" min="1000" max="3600000" required></div>
<div class="field"><label for="apiRateLimit">Requêtes API / fenêtre</label><input id="apiRateLimit" name="apiRateLimit" type="number" min="1" max="100000" required></div>
<div class="field"><label for="apiRateWindowMs">Fenêtre API (ms)</label><input id="apiRateWindowMs" name="apiRateWindowMs" type="number" min="1000" max="3600000" required></div>
</div></section>
${saveBar("result", "apply", "Appliquer les changements")}
</form>`,
);

const identityPanel = panel(
  "identite",
  "Identité",
  intro("Votre session, telle que le provider d’authentification l’a transmise à Keso."),
  `<section class="block" aria-labelledby="identity-title"><div class="block-head"><h2 id="identity-title">Session en cours</h2><button id="refresh-identity" class="button ghost" type="button">Actualiser</button></div>
<dl id="identity" class="definition-grid"><div><dt>État</dt><dd class="muted">Chargement de l’identité…</dd></div></dl></section>`,
);

const connectorsPanel = panel(
  "connecteurs",
  "Connecteurs",
  intro("Les services que Keso peut appeler, et les outils MCP qu’il en tire."),
  `<form id="connectors-form" class="config-form">
<div id="connectors" class="connector-list" aria-live="polite"></div>
<div><button id="add-connector" class="button secondary" type="button">Ajouter un connecteur</button></div>
<template id="connector-template"><fieldset class="connector-card"><legend class="sr-only">Connecteur</legend><div class="connector-heading"><button class="connector-toggle" type="button" data-toggle-connector aria-expanded="false"><span class="jack" aria-hidden="true"></span><strong data-connector-title>Nouveau connecteur</strong><span class="mono" data-connector-address></span><span class="tools" data-connector-tools></span></button></div><div class="connector-body" data-connector-body hidden><div class="form-grid">
<div class="field"><label data-label="id">Identifiant</label><input data-field="id" required maxlength="63" pattern="[a-z0-9-]+" autocomplete="off"><span class="hint">Minuscules, chiffres et tirets. Il préfixe le nom des outils MCP.</span></div>
<div class="field"><label data-label="scheme">Schéma</label><select data-field="scheme" required><option value="http">http</option><option value="https">https</option></select></div>
<div class="field"><label data-label="host">Hôte</label><input data-field="host" required autocomplete="off"></div>
<div class="field"><label data-label="port">Port</label><input data-field="port" type="number" min="1" max="65535" required></div>
<div class="field"><label data-label="authType">Authentification</label><select data-field="authType" required><option value="bearer">Bearer token</option><option value="basic">Login + mot de passe</option></select></div>
<div class="field" data-basic-field><label data-label="username">Login</label><input data-field="username" maxlength="255" autocomplete="username"></div>
<div class="field"><label data-label="secret">Nouveau secret</label><input data-field="secret" type="password" maxlength="4096" autocomplete="new-password"><span class="hint" data-secret-hint>Le secret n’est jamais réaffiché.</span></div>
<div class="field field-span-2"><label data-label="pathPatterns">Chemins autorisés</label><textarea data-field="pathPatterns" required></textarea><span class="hint">Un préfixe commençant par / par ligne. Tout autre chemin est refusé.</span></div>
<div class="field"><label data-label="timeoutMs">Timeout (ms)</label><input data-field="timeoutMs" type="number" min="1" max="600000" required></div>
<div class="field"><label data-label="maxBodyBytes">Taille maximale du corps (octets)</label><input data-field="maxBodyBytes" type="number" min="1024" max="1073741824" required></div>
</div>
<section class="discovery" hidden>
<h3>Outils MCP du service</h3>
<label data-new><input type="checkbox" data-auto> Rechercher la description OpenAPI après l’enregistrement</label>
<div data-saved>
<p>Keso lit la description OpenAPI du service et en propose les opérations. Laissez les deux champs vides pour la détection automatique, ou indiquez une seule source.</p>
<div class="form-grid">
<label class="field">Chemin de la description<input data-path placeholder="/openapi.json"></label>
<label class="field">Description JSON collée<textarea data-document placeholder="{ &quot;openapi&quot;: … }"></textarea></label>
</div>
<button type="button" class="button secondary" data-discover>Rechercher les opérations</button>
<p role="status" data-status></p><p class="notice warning" role="alert" data-destination hidden></p><div data-warnings></div>
<div data-preview hidden>
<p>Cochez les opérations à publier comme outils MCP, puis enregistrez. Relisez celles marquées « écriture ». Chaque outil s’accorde ensuite à un jeton dans <a href="#/jetons">Jetons</a>.</p>
<label class="field">Filtrer par nom, méthode ou chemin<input type="search" data-filter></label>
<strong data-count></strong><div data-operations></div>
</div></div></section>
<div class="connector-end"><button class="button danger small" type="button" data-remove-connector>Supprimer ce connecteur</button></div></div></fieldset></template>
${saveBar("connectors-result", "apply-connectors", "Enregistrer les connecteurs")}
</form>`,
);

const tokensPanel = panel(
  "jetons",
  "Jetons",
  intro("Un jeton par agent ou par usage, avec seulement les outils dont il a besoin."),
  `<section class="block" aria-labelledby="tokens-title"><div class="block-head"><h2 id="tokens-title">Jetons émis</h2><button id="refresh-tokens" class="button ghost" type="button">Actualiser</button></div>
<div class="table-wrap"><table class="responsive"><thead><tr><th>Nom</th><th>Accès</th><th>Créé le</th><th>Statut</th><th><span class="sr-only">Actions</span></th></tr></thead><tbody id="tokens"><tr><td colspan="5" class="empty-state">Chargement des jetons…</td></tr></tbody></table></div><p id="tokens-status" class="sr-only" role="status" aria-live="polite"></p></section>
<section class="block" aria-labelledby="new-token-title"><div class="block-head"><h2 id="new-token-title">Créer un jeton</h2></div>
<form id="token-form" class="token-form"><div class="field"><label for="token-name">Nom du jeton</label><input id="token-name" name="name" required maxlength="255" autocomplete="off" placeholder="Intégration CI"></div>
<fieldset class="scope-picker"><legend>Outils autorisés</legend><div id="scopes" class="scope-grid" aria-live="polite"><span class="empty-inline">Chargement des scopes…</span></div></fieldset>
<div class="form-actions"><button id="create-token" class="button primary" type="submit">Créer le jeton</button></div></form>
<div id="new-token" class="issued-token" role="status" aria-live="assertive" hidden><div><strong>Copiez ce jeton maintenant</strong><p>Il ne sera plus jamais affiché.</p></div><div class="token-secret"><code id="new-token-value"></code><button id="copy-token" class="button secondary" type="button">Copier</button></div><span id="copy-status" class="hint" aria-live="polite"></span></div></section>`,
);

const auditPanel = panel(
  "audit",
  "Audit",
  intro("Chaque opération est scellée par l’empreinte de la précédente : une ligne modifiée ou retirée casse la chaîne."),
  `<div class="integrity"><span id="integrity" class="status-badge neutral" role="status" aria-live="polite">Non vérifiée</span><button id="refresh-audit" class="button ghost" type="button">Actualiser</button></div>
<section class="block" aria-labelledby="audit-title"><div class="block-head"><div><h2 id="audit-title">Dernières opérations</h2><p id="audit-scope">Parmi les 100 entrées les plus récentes.</p></div><label class="check"><input id="audit-reads" type="checkbox"> Afficher les consultations du dashboard</label></div>
<div class="table-wrap"><table class="responsive"><thead><tr><th>Empreinte</th><th>Date</th><th>Acteur</th><th>Opération</th><th>Détails</th></tr></thead><tbody id="audit"><tr><td colspan="5" class="empty-state">Chargement de l’audit…</td></tr></tbody></table></div><p id="audit-empty" class="empty-state" hidden>Rien d’autre que des consultations du dashboard dans les entrées récentes.</p></section>`,
);

const configurationPanel = panel(
  "configuration",
  "Configuration",
  intro("Anciennes clés plates de /api/config, conservées pour compatibilité. Pour gérer Gitea au quotidien, passez par Connecteurs."),
  `<form id="legacy-form" class="config-form">
<section class="block split" aria-labelledby="legacy-title"><div class="block-head"><div><h2 id="legacy-title">Clés gitea*</h2><p>Chaque clé modifiée met à jour le connecteur gitea.</p></div></div><div class="form-grid">
<div class="field"><label for="giteaScheme">giteaScheme</label><select id="giteaScheme" name="giteaScheme" required><option value="http">http</option><option value="https">https</option></select></div>
<div class="field"><label for="giteaHost">giteaHost</label><input id="giteaHost" name="giteaHost" required autocomplete="off"></div>
<div class="field"><label for="giteaPort">giteaPort</label><input id="giteaPort" name="giteaPort" type="number" min="1" max="65535" required></div>
<div class="field"><label for="giteaTimeoutMs">giteaTimeoutMs</label><input id="giteaTimeoutMs" name="giteaTimeoutMs" type="number" min="1" max="600000" required></div>
<div class="field field-span-2"><label for="giteaPaths">giteaPaths</label><textarea id="giteaPaths" name="giteaPaths" required></textarea><span class="hint">Un préfixe commençant par / par ligne.</span></div>
<div class="field"><label for="giteaMaxBodyBytes">giteaMaxBodyBytes</label><input id="giteaMaxBodyBytes" name="giteaMaxBodyBytes" type="number" min="1024" max="1073741824" required></div>
</div></section>
${saveBar("legacy-result", "apply-legacy", "Appliquer les clés")}
</form>
<section class="block split" id="bootstrap-card" aria-labelledby="bootstrap-title" hidden><div class="block-head"><div><h2 id="bootstrap-title">Premier secret Gitea</h2><p>Utilisable tant qu’aucun secret Gitea n’est configuré.</p></div></div>
<form id="bootstrap-form" class="config-form"><div class="field"><label for="bootstrap-token">Secret Gitea</label><input id="bootstrap-token" name="token" type="password" maxlength="4096" autocomplete="new-password" required><span class="hint">Jamais réaffiché, ni écrit en clair dans le journal.</span></div>
<div class="save-bar"><p id="bootstrap-result" class="notice" role="status" aria-live="polite" hidden></p><button id="apply-bootstrap" class="button primary" type="submit">Initialiser le secret Gitea</button></div></form></section>
<section class="block" aria-labelledby="proxy-title"><div class="block-head"><div><h2 id="proxy-title">Destination Gitea autorisée</h2><p>Ce que le proxy laisse réellement sortir.</p></div><button id="refresh-proxy" class="button ghost" type="button">Actualiser</button></div>
<dl id="proxy" class="definition-grid"><div><dt>État</dt><dd class="muted">Configuration non chargée</dd></div></dl><p id="proxy-status" class="sr-only" role="status" aria-live="polite"></p></section>
<section class="block" aria-labelledby="flat-title"><div class="block-head"><div><h2 id="flat-title">Valeurs effectives</h2><p>Lecture seule, secrets masqués.</p></div></div>
<div class="table-wrap"><table><thead><tr><th>Clé</th><th>Valeur</th></tr></thead><tbody id="flat-config"><tr><td colspan="2" class="empty-state">Chargement de la configuration…</td></tr></tbody></table></div></section>`,
);

/** `/` ouvre la vue d'ensemble, `/config` la section Sécurité (voir le routeur). */
export const dashboardHtml = `<!doctype html>
<html lang="fr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="color-scheme" content="light dark"><title>Keso — administration</title>
<link rel="icon" type="image/svg+xml" href="/assets/keso.svg">
<link rel="stylesheet" href="/dashboard.css"></head>
<body><a class="skip-link" href="#main-content">Aller au contenu</a>
<div class="app">
<aside id="sidebar" class="sidebar" aria-label="Sections du dashboard">
<div class="sidebar-head"><a class="brand" href="#/vue-ensemble" aria-label="Keso, vue d’ensemble">keso<span aria-hidden="true">MCP</span></a><button id="nav-close" class="button ghost small nav-close" type="button" aria-label="Fermer le menu">Fermer</button></div>
<nav class="side-nav" aria-label="Navigation principale">${navLinks}</nav>
<div class="sidebar-foot"><strong id="sidebar-user">…</strong><span id="auth-mode" class="status-badge neutral" role="status" aria-live="polite">Authentification…</span></div>
</aside>
<div id="sidebar-backdrop" class="sidebar-backdrop" hidden></div>
<div class="workspace">
<header class="topbar"><button id="nav-toggle" class="button ghost nav-toggle" type="button" aria-controls="sidebar" aria-expanded="false">Menu</button><p id="section-title" class="topbar-title">Vue d’ensemble</p></header>
<main id="main-content" class="page-content" tabindex="-1">
<div id="page-error" class="notice error" role="alert" aria-live="assertive" hidden></div>
${overviewPanel}
${connectorsPanel}
${tokensPanel}
${auditPanel}
${securityPanel}
${identityPanel}
${configurationPanel}
</main>
</div></div>
<script src="/dashboard.js"></script><script src="/config.js"></script></body></html>`;
