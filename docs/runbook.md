# Runbook de déploiement Keso

Ce document décrit le déploiement privé réellement en place : aucune commande de
production ne doit être lancée sans validation humaine. Chemin retenu : client
LAN/VPN → `https://keso.example.com` (nginx-ui `10.0.0.100` + Authelia) →
Keso `10.0.0.31:3000`. Le nom ne résout que depuis le DNS interne (pfsense) :
aucun tunnel Cloudflare, aucun enregistrement DNS public, et le port Node n'est
pas exposé par NAT.

## Hôte et secrets

Installer Node 22, cloner le dépôt dans `/opt/keso`, créer le compte système
`keso`, et installer `deploy/systemd/keso.service` sous
`/etc/systemd/system/keso.service`. Créer `/etc/keso/keso.env`, propriétaire
`root:keso`, mode `0640`; il ne doit jamais être versionné ni affiché dans les
logs :

```dotenv
DATABASE_URL=postgresql://keso:<mot-de-passe-url-encode>@10.0.0.32:5432/keso
KESO_MASTER_KEY=<openssl rand -base64 32>
PORT=3000
KESO_BIND_HOST=0.0.0.0
KESO_DASHBOARD_AUTH=proxy-trust
KESO_PROXY_TRUST_IPS=10.0.0.100
KESO_PROXY_SHARED_SECRET=<secret aléatoire d'au moins 32 caractères>
# Identités admin (minuscules) : en proxy-trust, la valeur exacte de Remote-User
# (ex. le nom d'utilisateur Authelia) ; en cloudflare-access, l'e-mail du JWT.
# Sans cette liste, AUCUNE session n'est admin (fail-closed).
KESO_DASHBOARD_ADMIN_EMAILS=alice
KESO_CORS_ALLOWED_ORIGIN=https://keso.example.com
```

La clé maître doit décoder à exactement 32 octets. Le secret du proxy doit être
distinct, aléatoire et contenir au moins 32 caractères. **Poser
`KESO_DASHBOARD_ADMIN_EMAILS` dans l'EnvironmentFile de `keso.service` AVANT
le (re)démarrage** : la liste est fail-closed, donc un redémarrage sans cette
variable ne laisse aucun administrateur — plus d'accès à `/api/config`, plus
aucune émission de jeton `config:write` depuis le dashboard, et plus aucun
ajout de connecteur ni de secret de service. Aucun service n'est configuré
par variable d'environnement : Gitea, Venice et les autres s'ajoutent dans
**Connecteurs** (les anciennes variables `KESO_GITEA_*` ne servent plus qu'à
reprendre une installation qui n'a jamais enregistré de connecteurs). En `proxy-trust`
(Authelia), chaque entrée est la valeur exacte de `Remote-User` — le nom
d'utilisateur Authelia, pas forcément une adresse e-mail ; en
`cloudflare-access`, c'est l'e-mail du JWT. La liste se modifie aussi à chaud
via la clé `dashboardAdminEmails` de `/api/config` (ou `dashboard_admin_emails`
dans la table `config`).

`KESO_BIND_HOST=0.0.0.0` accepte le trafic interne : le pare-feu de l'hôte doit
restreindre `PORT` à `10.0.0.100` (ou `20.253` si Nginx est contourné
volontairement).

**Recovery d'une ligne `config` invalide** (ex. `dashboard_admin_emails` mal
formé qui bloque le chargement, ou liste valide qui verrouille tous les
administrateurs) : corriger ou supprimer directement la ligne en SQL, sans
fallback silencieux vers l'environnement (la spec interdit tout retour
silencieux), **puis redémarrer `keso.service` dans tous les cas** :

```sql
UPDATE config SET value = '["alice"]'::jsonb WHERE key = 'dashboard_admin_emails';
-- ou : DELETE FROM config WHERE key = 'dashboard_admin_emails';
```

Le redémarrage est exigé même quand la ligne était simplement illisible : après
un auto-verrouillage (liste valide mais vide, ou sans l'opérateur), la
configuration valide reste servie depuis le cache et une correction en SQL n'est
prise en compte qu'au redémarrage. `DELETE FROM config` fait revenir la clé à la
valeur de la variable d'environnement `KESO_DASHBOARD_ADMIN_EMAILS` (absente =
aucun admin).

Au déploiement de ce correctif, vérifier les jetons `config:write` émis avant sa
mise en place avec `GET /api/tokens` depuis une session admin, puis révoquer ceux
qui ne sont plus justifiés avec `POST /api/tokens/<id>/revoke` (bouton
« Révoquer » dans le dashboard). `DELETE /api/tokens/<id>` est uniquement un
nettoyage facultatif après révocation ; un jeton encore actif est refusé avec
`409 token_active` et reste utilisable.

```sh
sudo useradd --system --home /opt/keso --shell /usr/sbin/nologin keso
sudo install -d -o keso -g keso -m 0750 /opt/keso /etc/keso
sudo install -o root -g root -m 0644 deploy/systemd/keso.service /etc/systemd/system/keso.service
sudo systemctl daemon-reload && sudo systemctl enable keso.service
```

## PostgreSQL (`10.0.0.32`)

Accès d'administration : une clé SSH dédiée, gardée hors du dépôt.
Le mot de passe du rôle est généré hors du dépôt et n'est jamais affiché :

```sh
ssh root@10.0.0.32
sudo -u postgres psql
```

```sql
CREATE USER keso WITH PASSWORD '<mot-de-passe-fort>';
CREATE DATABASE keso OWNER keso ENCODING 'UTF8';
```

Les migrations doivent être appliquées avec un rôle PostgreSQL autorisé avant
le redémarrage du service. Le rôle de connexion de `DATABASE_URL` est un rôle
applicatif et ne doit pas recevoir les privilèges de migration. La procédure
manuelle utilisée en production est détaillée dans
« Déploiement sur .31 (procédure du rollout 4f3ef9c) » ci-dessous.

Vérifier ensuite `schema_migrations` : `0001_init`, `0002_roles`,
`0003_audit_append_only`, `0004_api_tokens_delete`; puis exécuter
`GRANT keso_app TO keso;` en superuser.
La migration `0003` impose `UNIQUE(prev_hash)`, une genèse unique et des
triggers qui refusent `UPDATE`, `DELETE` et `TRUNCATE` sur `audit_log` ; la
migration `0004` accorde seulement le droit SQL nécessaire à la suppression
applicative des jetons déjà révoqués.

## Reverse proxy privé et Authelia (nginx-ui, `10.0.0.100`)

L'hôte `.100` est **nginx-ui** : les vhosts sont des fichiers dans
`/etc/nginx/sites-enabled/`. Le vhost déployé est `keso.example.com` :

```nginx
server {
    listen 80; listen [::]:80;
    server_name keso.example.com;
    return 301 https://$host$request_uri;
}
server {
    listen 443 ssl; listen [::]:443 ssl;
    server_name keso.example.com;
    ssl_certificate /etc/nginx/ssl/*.example.com_example.com_P256/fullchain.cer;
    ssl_certificate_key /etc/nginx/ssl/*.example.com_example.com_P256/private.key;
    include /etc/nginx/snippets/authelia-location.conf;
    location = /mcp {
        proxy_pass http://10.0.0.31:3000;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header Remote-User "";
        proxy_set_header X-Keso-Proxy-Secret "";
    }
    location ^~ /stream/ {
        proxy_pass http://10.0.0.31:3000;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header Remote-User "";
        proxy_set_header X-Keso-Proxy-Secret "";
        proxy_buffering off;
    }
    location / {
        include /etc/nginx/snippets/authelia-authrequest.conf;
        proxy_pass http://10.0.0.31:3000;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Keso-Proxy-Secret "<KESO_PROXY_SHARED_SECRET>";
    }
}
```

Puis `nginx -t && systemctl reload nginx`. Le snippet `authelia-authrequest.conf`
pose `auth_request /internal/authelia/authz` (Authelia `10.0.0.2:9091`),
rejette en 302 vers `https://auth.example.com/?rd=…` sans session, et forward
l'identité dans `Remote-User`. Le proxy remplace systématiquement
`X-Keso-Proxy-Secret` par la valeur de `KESO_PROXY_SHARED_SECRET` et ne
conserve jamais une valeur de cet en-tête présentée par le client. La policy
Authelia couvre le dashboard et l'API. Les emplacements `/mcp` et `/stream/`
la contournent volontairement : Keso y exige directement le Bearer `kes_` et
le scope de l'outil connecteur. Le buffering nginx est désactivé sur
`/stream/` afin de conserver le transfert progressif.

**DNS interne uniquement** — pfsense (`10.0.0.1`) : Services → DNS
Resolver → Host Overrides → `keso` / `example.com` → `10.0.0.100`.
Aucune route Cloudflare publique n'est créée pour cette option.

Le dashboard protège `/`, `/config`, leurs scripts `/dashboard.js` et
`/config.js`, la feuille de style partagée `/dashboard.css` et `/api/*`. Ces
ressources statiques restent servies sous la CSP stricte de Keso : aucun style
ou script inline ni aucune ressource externe. `/mcp` et `/stream/` conservent
leur Bearer Keso, et `/healthz` reste public. Vérifier depuis un poste client que le port Node
direct est inaccessible, qu'une requête sans session Authelia reçoit un refus,
et qu'une requête passée par le proxy atteint le dashboard.

## Exposer Keso comme serveur MCP dans Timon (contournement vault cassé)

Si le vault de secrets Timon est indisponible (clé perdue), un serveur MCP
http déclaré avec des headers ne peut pas être relayé par le daemon. Le
contournement : un pont **stdio** local sans aucun secret dans sa commande
(le token est lu depuis un fichier `0600`), déclaré comme serveur stdio dans
l'app — les serveurs stdio sans variables ne passent pas par le vault.

Sur l'hôte Timon :

```sh
sudo install -d -m 0750 /etc/keso
sudo install -m 0600 /dev/null /etc/keso/mcp-client.env   # puis éditer :
#   KESO_MCP_URL=https://keso.example.com/mcp
#   KESO_MCP_TOKEN=kes_...
sudo install -m 0755 scripts/mcp-stdio-proxy.mjs /usr/local/bin/keso-mcp-proxy
```

Puis dans l'app (Capabilities → Connecteurs → Your MCP servers → New MCP,
type stdio) : commande `keso-mcp-proxy` (le script lit `/etc/keso/mcp-client.env`
par défaut ; aucun argument secret). Attacher aux agents (onglet MCP) ; les
outils autorisés par le jeton apparaissent au prochain start de l'agent.

Testé : `initialize`, `tools/list`, `tools/call` via le pont stdio → HTTP.

## Exposer Keso comme serveur MCP dans Timon (vault fonctionnel)

Les transports `/mcp` et `/stream/` sont servis **sans session Authelia**
(Bearer `kes_` seul) via les locations dédiées du vhost nginx-ui, le reste du
site restant derrière Authelia. Configurer
`KESO_PUBLIC_BASE_URL=https://keso.example.com` dans l'EnvironmentFile pour
publier une origine canonique dans les téléchargements MCP. À défaut, Keso
utilise `Host` et ne tient compte de `X-Forwarded-Proto` que si la requête vient
d'un proxy déclaré dans `KESO_PROXY_TRUST_IPS`. Le port 3000 de l'hôte Keso
n'est joignable que depuis `.100`.

1. Créer un jeton dédié (scopes = les `requiredScope` voulus de `GET /api/tools`,
   par exemple ceux des opérations Gitea cochées) :
   `POST /api/tokens {"name":"timon-mcp","scopes":["tool:operation.<empreinte>", …]}` — le
   jeton n'est renvoyé qu'une fois, le stocker masqué côté Timon.
2. Déclarer le serveur dans Timon (`timon mcp put` / `mcp_server_put`) :
   `id: "keso"`, `transport: { type: "http", url: "https://keso.example.com/mcp",
   headers: { Authorization: "Bearer kes_…" } }` — Timon masque la valeur (`***`).
3. L'attacher à un agent : `agent_update` avec `mcp_servers` = **liste complète**
   (ex. `["obsidian-vault", "keso"]`) ou depuis la page Agents de l'app. Les outils
   autorisés apparaissent dans le prochain spawn de l'agent.

Vérifié : `initialize` → `serverInfo keso 0.1.0`, `tools/list` → les outils du
jeton, 401 sans Bearer. DNS interne requis : `keso.example.com` → 10.0.0.100.

Les dix outils Gitea écrits à la main des premières versions (`gitea.repos.get`,
`gitea.issues.create`…) n'existent plus : Gitea est un connecteur comme les
autres. Dans **Connecteurs**, lancer la recherche OpenAPI sur le connecteur
`gitea` (description `/swagger.v1.json`), cocher les opérations voulues,
enregistrer, puis accorder leurs scopes au jeton du client MCP dans **Jetons**.
Les noms d'outils suivent les `operationId` de Gitea (ex. `gitea.repoget`).

## Gérer les jetons Keso (`kes_`)

Toutes les opérations ci-dessous passent par une session dashboard
authentifiée. `GET /api/tokens` donne l'identifiant, le nom, les scopes et la
date de révocation des jetons, mais jamais leur secret. Utiliser cet identifiant
à la place de `<id>` dans les requêtes suivantes.

### Créer un jeton avec les scopes du catalogue

Lire d'abord le catalogue effectif :

```http
GET /api/tools
```

Chaque entrée contient `toolId`, `description` et `requiredScope`. Copier dans
`scopes` uniquement les valeurs `requiredScope` nécessaires au client. Pour un
connecteur dynamique `<connecteur>.call`, le scope couvre toutes les méthodes
et tous les chemins autorisés par l'allowlist de ce connecteur. Le scope
administratif `config:write`, qui n'est pas un outil MCP, permet de modifier la
configuration à chaud et ne doit être accordé qu'à un client d'administration.
**Seule une session admin peut l'émettre** : `POST`/`PATCH /api/tokens` répondent
`403 config_write_forbidden` à une session non admin qui le demande (entrée
d'audit `dashboard.token_creation_refused` / `dashboard.token_update_refused`,
raison `config_write_requires_admin`, sans secret, aucune modification). Un
scope absent du catalogue effectif (hors `config:write`) est refusé (`400`).
Une session non admin ne peut pas non plus modifier, révoquer ou supprimer un
jeton dont les scopes stockés contiennent `config:write` : `PATCH`, `POST
/api/tokens/<id>/revoke` et `DELETE /api/tokens/<id>` répondent `403 {
"error": "admin_token_protected" }` avant toute écriture. L'audit enregistre
respectivement `dashboard.token_update_refused`,
`dashboard.token_revocation_refused` ou `dashboard.token_deletion_refused`,
avec la raison `admin_token_protected`. Cette protection s'applique notamment
à un `PATCH` qui tenterait de retirer `config:write` ; utiliser une session
admin pour administrer ces jetons.

```http
POST /api/tokens
Content-Type: application/json

{
  "name": "client-exemple",
  "scopes": ["tool:connector.gitea.call"]
}
```

La réponse `201` contient le secret `kes_` une seule fois. Le copier directement
dans le gestionnaire de secrets du client sans le journaliser ni le placer dans
une URL. Une liste vide est valide et crée un jeton sans droit d'appel.

### Modifier les scopes à chaud

`PATCH` remplace la liste complète des scopes d'un jeton actif ; il ne fait pas
un ajout incrémental. Relire le catalogue et envoyer l'ensemble final voulu :

```http
PATCH /api/tokens/<id>
Content-Type: application/json

{
  "scopes": [
    "tool:connector.gitea.call",
    "tool:operation.<empreinte>"
  ]
}
```

La réponse `200` renvoie le jeton sans son secret. Les nouveaux droits prennent
effet sur les appels suivants. Un scope inconnu renvoie `400
invalid_token_scopes`, un identifiant absent `404 token_not_found`, et un jeton
déjà révoqué `409 token_revoked`. Pour retirer tous les droits sans révoquer,
envoyer `{"scopes":[]}`.

### Révoquer un jeton

```http
POST /api/tokens/<id>/revoke
```

La réponse `200 {"revoked":true}` rend immédiatement le jeton inutilisable sur
`/mcp`. Un identifiant absent ou un jeton déjà révoqué renvoie `404
token_not_found`. Après une révocation, corriger ou retirer la configuration du
client qui présentait le secret afin d'éviter des tentatives répétées en `401`.

### Supprimer définitivement un jeton révoqué

La suppression est réservée au nettoyage des enregistrements déjà révoqués :

```http
DELETE /api/tokens/<id>
```

La réponse `200 {"deleted":true}` confirme la suppression. Keso refuse de
supprimer un jeton actif avec `409 token_active` : le révoquer d'abord, vérifier
que le client ne l'utilise plus, puis relancer `DELETE`. Un identifiant absent
renvoie `404 token_not_found`. La création, la modification des scopes, la
révocation et la suppression sont toutes inscrites dans le journal d'audit.

## Interface du dashboard

Le dashboard est statique, sans dépendance front-end : une **page unique**
servie par `/` (et par `/config`, qui ouvre la section Sécurité). Un menu
latéral liste les sections ; chacune a son adresse (`#/section`, par exemple
`#/audit`) et s'affiche sans rechargement.

Le hash n'est jamais transmis au serveur : la protection d'accès reste
entièrement côté routes statiques et `/api/*`, une section n'ouvre aucun droit.

**Principe visuel** : une console d'exploitation, sobre et dense. Fond neutre,
bordures fines, texte de 14 px, chiffres tabulaires, menu groupé en
« Pilotage » et « Réglages ». Le jaune de Keso ne sert que de repère (marque,
page active, modifications en attente). Chaque connecteur reçoit une couleur
selon son ordre dans la configuration (`.cable-0` à `.cable-5`) et la garde
partout ; le nom du service est toujours écrit, la couleur ne porte jamais
seule l'information. Les sources
sont dans `src/dashboard/ui/` (`markup.ts`, `styles.ts`, `dashboard-script.ts`,
`config-script.ts`) ; la police et l'icône, dans `assets/`, sont servies par
`/assets/*` aux sessions authentifiées et ne sont pas journalisées.

Section → bloc affiché → API consommée :

| Section | Bloc affiché | API |
|---|---|---|
| Vue d'ensemble | Compteurs, panneau « Qui accède à quoi » (jetons actifs reliés aux services), alertes de configuration | `GET /api/config`, `GET /api/tools`, `GET /api/tokens` |
| Jetons | Création/révocation de jetons `kes_`, choix des scopes | `GET /api/tools`, `GET /api/tokens`, `POST /api/tokens`, `POST /api/tokens/<id>/revoke` |
| Connecteurs | CRUD des connecteurs, auth Bearer ou Basic, secrets write-only | `GET /api/config`, `PUT /api/config` |
| Sécurité | Provider d'auth, IPs/CIDR de confiance, origine CORS, limites de débit, avertissements | `GET /api/config`, `PUT /api/config` |
| Identité | Utilisateur courant, provider, rôles/scopes effectifs | identité de session (proxy ou JWT Access), `GET /api/config` |
| Audit | Cent dernières entrées avec vérification de la chaîne ; les consultations du dashboard sont masquées par défaut | `GET /api/audit?limit=100` |
| Configuration | Édition des clés plates historiques de `/api/config` | `GET /api/config`, `PUT /api/config` |

**Règle CSP** — appliquée à toutes les réponses par `setSecurityHeaders`
(`src/server/http.ts`) : `default-src 'self'; base-uri 'none';
frame-ancestors 'none'; form-action 'self'; object-src 'none'`. JavaScript et
CSS sont servis **uniquement en fichiers externes** (`/dashboard.js`,
`/dashboard.css`, `/config.js`) : aucun script ni style inline, aucun attribut
`style` inline, aucun `eval`. Toute nouvelle page ou section du dashboard suit
ce pattern : HTML statique + fichier JS/CSS externe servi par Keso.

**Responsive et thèmes** (`src/dashboard/ui/styles.ts`) : sous 900 px, le menu
latéral devient un tiroir ouvert par le bouton « Menu » ; sous 760 px, les
formulaires passent sur une colonne et les tableaux en fiches. Le thème
clair/sombre suit `prefers-color-scheme` ; `prefers-reduced-motion` est respecté.

Les routes statiques protégées restent `/`, `/dashboard.js`, `/dashboard.css`,
`/config`, `/config.js` et `/api/*`. Ajouter toute nouvelle ressource statique
à cette liste dans `src/server/http.ts` : elle hérite de la même
authentification dashboard (401 hors session) et du même rate limiting.

## Changer la configuration depuis le dashboard

Ouvrir `/config` depuis une session d'administration authentifiée. La page lit
la configuration effective avec `GET /api/config`, puis permet de modifier à
chaud le provider d'authentification, les IPs du proxy de confiance, l'origine
CORS, les connecteurs, les délais et les limites de débit. Chaque carte de
connecteur permet d'éditer sa destination et son allowlist, puis de choisir
`Bearer token` ou `Login + mot de passe`. Le bouton
**Appliquer** n'envoie que les champs modifiés à `PUT /api/config` et affiche la
liste des clés inscrite dans l'événement d'audit `config.update`.

Les secrets du proxy et des connecteurs sont write-only : la page indique
seulement qu'ils existent, laisse leurs champs mot de passe vides et ne les
relit jamais. Saisir une valeur uniquement pour la remplacer. Aucun connecteur
n'est obligatoire : tous peuvent être supprimés, et Keso démarre sans aucun
service (catalogue MCP vide). Un connecteur et son secret s'ajoutent dans la
même requête `PUT /api/config`, réservée à une session `config:write`. Après application,
contrôler la section **Audit récent**, qui lit les cent dernières entrées
avec `GET /api/audit?limit=100` tout en vérifiant la chaîne complète.

Un changement de provider peut couper la session en cours dès la requête
suivante. Avant de passer à `proxy-trust`, préparer les IPs/CIDR et le secret
partagé du reverse proxy. Avant de passer à `cloudflare-access` (mode public
protégé), renseigner le domaine d'équipe, l'audience et au moins un e-mail
autorisé correspondant aux variables `KESO_CF_*`. Le mode `deny` ferme
immédiatement tout accès au dashboard ; conserver un accès opérateur à la base
ou à `/etc/keso/keso.env` pour corriger une configuration qui verrouillerait
l'interface.

## Ajouter un connecteur HTTP

Le dashboard `/config` est la voie recommandée. Renseigner un identifiant en
minuscules (`[a-z0-9-]+`), un schéma `http` ou `https`, un hôte sans schéma ni
chemin, un port, au moins un préfixe de chemin autorisé, un délai et une taille
maximale. Choisir ensuite l'authentification sortante :

- **Bearer** : Keso construit `Authorization: Bearer <secret>` ;
- **Basic** : Keso construit `Authorization: Basic base64(username:secret)`.
  Le login est obligatoire et ne doit contenir ni `:` ni caractère de contrôle.

Ces identifiants authentifient Keso auprès du service cible. Ils sont distincts
du jeton `kes_` qui authentifie le client auprès de Keso. Pour appeler le nouvel
outil MCP `<id>.call`, ce jeton Keso doit porter exactement le scope
`tool:connector.<id>.call`. Ce scope autorise toutes les méthodes et tous les
chemins de l'allowlist du connecteur : réduire celle-ci au strict nécessaire.

Exemples indicatifs à adapter aux hôtes et chemins réellement exposés :

```json
{
  "connectors": [
    {
      "id": "gitea",
      "scheme": "http",
      "host": "10.0.0.30",
      "port": 3000,
      "pathPatterns": ["/api/v1/"],
      "timeoutMs": 10000,
      "maxBodyBytes": 10485760,
      "auth": { "type": "bearer", "secret": "********" }
    },
    {
      "id": "obsidian",
      "scheme": "https",
      "host": "obsidian.example.com",
      "port": 443,
      "pathPatterns": ["/vault/", "/active/"],
      "timeoutMs": 10000,
      "maxBodyBytes": 10485760,
      "auth": { "type": "bearer", "secret": "<TOKEN_OBSIDIAN>" }
    },
    {
      "id": "n8n",
      "scheme": "https",
      "host": "n8n.example.com",
      "port": 443,
      "pathPatterns": ["/webhook/"],
      "timeoutMs": 30000,
      "maxBodyBytes": 10485760,
      "auth": {
        "type": "basic",
        "username": "<LOGIN_N8N>",
        "secret": "<MOT_DE_PASSE_N8N>"
      }
    }
  ]
}
```

`PUT /api/config` remplace la liste `connectors` complète : partir du résultat
de `GET /api/config`, conserver toutes les entrées voulues et laisser
`"********"` sur les secrets inchangés. L'API exige une session dashboard
administrateur (identité listée dans `KESO_DASHBOARD_ADMIN_EMAILS` /
`dashboardAdminEmails`)
ou un jeton Keso dédié portant `config:write`. Ne jamais mettre
un secret réel dans un fichier versionné, une commande conservée dans
l'historique, un ticket ou un log ; utiliser le dashboard ou un fichier
temporaire mode `0600`, puis le supprimer immédiatement après le `PUT`.

La prise en compte est immédiate. Ouvrir une nouvelle session MCP et lancer
`tools/list` : `obsidian.call` et `n8n.call` doivent apparaître. Créer ou faire
tourner les jetons clients avec les scopes `tool:connector.obsidian.call` et
`tool:connector.n8n.call`, puis tester chaque connecteur sur un chemin GET sans
effet de bord appartenant à son allowlist. Un outil absent signale une config
inactive ; un refus de scope a lieu avant tout appel réseau.

## Contrôles, déploiement et rollback

Les protections applicatives sont CSP/nosniff/frame/referrer, CORS sans
wildcard avec origine exacte, limites par IP (60/min `/mcp`, 120/min `/api`) et
logs JSON dans journald. Le proxy doit aussi appliquer une limite distribuée;
la limite Node est par processus. Configurer journald (par exemple
`SystemMaxUse=500M`, `MaxRetentionSec=30day`) et suivre avec
`journalctl -u keso --since today`.

```sh
NODE_ENV=development /opt/node22/bin/npm ci --include=dev
NODE_ENV=development /opt/node22/bin/npm run build
NODE_ENV=development /opt/node22/bin/npm test
scripts/deploy.sh --dry-run
```

### Déploiement automatique (push sur `main` de Gitea = mise en production)

Un merge local ne déploie rien : seul ce qui arrive sur `main` dans Gitea
(push ou merge depuis l'interface) part en production.

Sur `.31`, `keso-autodeploy.timer` lit Gitea chaque minute avec une clé de
déploiement en lecture seule. Le nouveau commit est installé, compilé et testé à
part sous le compte `keso-build`, puis mis en place. Si `/healthz` ne répond pas,
la version précédente est restaurée.

Suivi : `journalctl -u keso-autodeploy --since today`. Un échec est signalé
uniquement dans ce journal (`DEPLOY BLOCKED`) ; le commit fautif n'est pas
réessayé (supprimer `/var/lib/keso-deploy/failed` pour forcer).

Tout changement sous `db/` bloque le déploiement : appliquer les migrations
(procédure ci-dessous) puis lancer `keso-autodeploy --migrations-applied`.

Suspendre : `systemctl disable --now keso-autodeploy.timer`.

Installation ou mise à jour du script, volontairement manuelle car il s'exécute
en root (les fichiers sont dans `deploy/autodeploy/`) :

```sh
install -m 0755 keso-autodeploy.sh /usr/local/sbin/keso-autodeploy
install -m 0644 keso-autodeploy.service keso-autodeploy.timer /etc/systemd/system/
systemctl daemon-reload && systemctl enable --now keso-autodeploy.timer
```

### Déploiement manuel sur .31 (procédure du rollout 4f3ef9c)

Depuis `/opt/keso` sur `.31`, copier les migrations versionnées vers `.32`,
puis ouvrir une session sur l'hôte PostgreSQL :

```sh
ssh root@10.0.0.32 'install -d -o postgres -g postgres -m 0700 /tmp/keso-migrations'
scp db/migrations/*.sql root@10.0.0.32:/tmp/keso-migrations/
ssh root@10.0.0.32
chown postgres:postgres /tmp/keso-migrations/*.sql
```

Sur `.32`, appliquer uniquement les migrations absentes, dans l'ordre. Chaque
fichier SQL contient sa propre transaction ; enregistrer sa version dans
`schema_migrations` seulement après le succès du fichier :

```sh
sudo -u postgres psql -v ON_ERROR_STOP=1 -d keso <<'SQL'
CREATE TABLE IF NOT EXISTS schema_migrations (
  version text PRIMARY KEY,
  applied_at timestamptz NOT NULL DEFAULT now()
);
SQL

for file in /tmp/keso-migrations/*.sql; do
  version=$(basename "$file" .sql)
  applied=$(sudo -u postgres psql -At -d keso \
    -c "SELECT 1 FROM schema_migrations WHERE version = '$version'")
  [ "$applied" = 1 ] && continue
  sudo -u postgres psql -v ON_ERROR_STOP=1 -d keso -f "$file"
  sudo -u postgres psql -v ON_ERROR_STOP=1 -d keso \
    -c "INSERT INTO schema_migrations(version) VALUES ('$version')"
done

sudo -u postgres psql -d keso \
  -c 'TABLE schema_migrations ORDER BY version' \
  -c 'GRANT keso_app TO keso;'
rm -rf /tmp/keso-migrations
exit
```

De retour sur `.31`, lancer le déploiement sans réexécuter les migrations avec
le rôle applicatif. Le script construit, redémarre le service, puis vérifie
`http://${KESO_BIND_HOST:-127.0.0.1}:${PORT:-3000}/healthz` avec Node 22 (aucun
`curl` n'est requis sur `.31`) :

```sh
sudo KESO_ENV_FILE=/etc/keso/keso.env \
  scripts/deploy.sh --skip-migrate --confirm-production
```

Enfin, depuis `.100`, vérifier le chemin public réellement exposé par le vhost
nginx, `/healthz`. Cette vérification reste manuelle car elle dépend du Host
Override DNS de `keso.example.com` :

```sh
curl --fail --silent --show-error --max-time 5 \
  https://keso.example.com/healthz
```

Après validation humaine, suivre cette procédure plutôt que lancer directement
le migrate avec le rôle de `DATABASE_URL`. Pour revenir à une révision connue :

```sh
sudo scripts/rollback.sh --confirm-production <revision-testee>
```

Le rollback remet code/service uniquement; les migrations ne sont jamais
annulées automatiquement. Une restauration DB nécessite une sauvegarde
validée et une procédure approuvée.

## Gitea interne (`10.0.0.30`)

En place : organisation `keso`, dépôt privé `keso/keso`. Keso ne doit plus
utiliser le secret du compte de service `keso-deploy` : le connecteur `gitea`
doit être rattaché au compte Gitea **personnel** de l'utilisateur. Le nom exact
est à fournir pendant l'intervention et remplace
`<USERNAME_GITEA_PERSONNEL>` ci-dessous. Cette migration ne crée aucun
utilisateur Gitea et ne modifie ni le dépôt `keso/keso`, ni ses remotes, ni ses
branches.

Option recommandée, révocable indépendamment du mot de passe : depuis la
session Gitea personnelle, créer un personal access token limité aux droits
nécessaires aux opérations Gitea cochées, puis ouvrir `/config`, éditer le connecteur
`gitea`, choisir **Bearer token**, coller le token dans le champ write-only et
appliquer. Pour Basic, choisir **Login + mot de passe**, saisir
`<USERNAME_GITEA_PERSONNEL>` et le mot de passe personnel ; cette option lie la
disponibilité de Keso à la rotation du mot de passe et est donc moins pratique.

La même opération via `PUT /api/config` envoie la liste complète des connecteurs
et remplace uniquement l'objet `auth` de l'entrée `gitea` :

```json
{
  "connectors": [
    {
      "id": "gitea",
      "scheme": "http",
      "host": "10.0.0.30",
      "port": 3000,
      "pathPatterns": ["/api/v1/"],
      "timeoutMs": 10000,
      "maxBodyBytes": 10485760,
      "auth": { "type": "bearer", "secret": "<TOKEN_GITEA_PERSONNEL>" }
    }
  ]
}
```

En Basic, remplacer `auth` par
`{"type":"basic","username":"<USERNAME_GITEA_PERSONNEL>","secret":"<MOT_DE_PASSE>"}`.
Reporter dans le payload toutes les autres entrées renvoyées par
`GET /api/config`; l'exemple abrégé ne doit pas servir à les supprimer.

Après le `PUT`, vérifier que la réponse masque le secret, ouvrir une nouvelle
session MCP et lancer `tools/list`. Les outils du connecteur `gitea` doivent
rester présents. Appeler ensuite `gitea.call` (`GET /api/v1/user`) avec un jeton
Keso portant `tool:connector.gitea.call` et vérifier que l'identité retournée est
`<USERNAME_GITEA_PERSONNEL>` : `tools/list` seul valide le catalogue, pas les
identifiants sortants. Une fois ce contrôle réussi, révoquer l'ancien token
`keso-deploy` dans Gitea sans supprimer le compte. Ne jamais committer, journaliser
ou placer un token ou mot de passe dans une URL Git.
