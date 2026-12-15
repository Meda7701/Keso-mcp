<p align="center"><img src="assets/keso-banner.jpg" alt="Keso MCP, serveur MCP multi-connecteurs"></p>

# Keso

Keso est un serveur MCP avec un dashboard permettant de connecter differants instance
de divers service. Le service Node.js est sans état ; PostgreSQL conserve la
configuration, les jetons d'API et le journal d'audit.

Le projet est actuellement au stade du socle technique. Les choix
d'architecture et les invariants de sécurité sont décrits dans
[`docs/architecture.md`](docs/architecture.md) et
[`docs/spec-securite.md`](docs/spec-securite.md).

## Ajouter un service et autoriser un outil

1. Avec une session administrateur, ouvrez **Connecteurs → Ajouter un connecteur**.
   Exemple fictif pour un inventaire : identifiant `stock`, HTTPS,
   `stock.example.test`, port 443, chemins autorisés `/openapi.json` et
   `/v1/items/` (la détection réseau lit la description via le proxy : son
   chemin doit aussi être autorisé ; en mode import JSON, `/v1/items/` seul
   suffit) et authentification du service. Saisissez le secret dans le champ dédié.
2. Cochez la recherche OpenAPI puis **Enregistrer les connecteurs**. La recherche
   démarre après sauvegarde. Sur une carte existante, laissez les deux sources
   vides pour réessayer, indiquez un chemin local comme `/openapi.json` ou
   collez la description JSON sans secrets. Cliquez sur **Rechercher les opérations**.
   Sans description compatible, la détection universelle est impossible.
3. Lisez les avertissements, filtrez sur `items` et vérifiez les paramètres.
   Cochez par exemple `stock.get_item — GET /v1/items/{id}`. Laissez les
   écritures décochées et enregistrez à nouveau. La recherche seule
   n’active rien et ne teste aucune opération métier.
4. Dans **Jetons**, créez un jeton ou éditez ses scopes. Accordez uniquement
   le droit de `stock.get_item`. Le droit générique `stock.call` est plus large.
   Pour un identifiant entier, les arguments MCP seraient `{"id":42}`.
5. Pour retirer l’outil, décochez-le dans **Connecteurs** et enregistrez.
   Vérifiez aussi les droits des jetons concernés.

Si la route d’une opération déjà cochée revient sous un autre nom
(operationId renommé), elle n’est pas proposée en double : décochez
l’ancienne, enregistrez, puis relancez la recherche. Modifier le schéma,
l’hôte, le port ou l’authentification d’une carte bloque la recherche jusqu’à
l’enregistrement : les opérations cochées visent alors la nouvelle destination,
à revérifier, et les droits des jetons sont à réaccorder.

Limites par connecteur : 100 opérations cochées (1000 proposées), chacune avec au plus 50 paramètres
et 50 propriétés de corps JSON. Voir les [règles de découverte](docs/architecture.md#découverte-openapi).

Liste des services testés, probables et non compatibles : [`docs/services-compatibles.md`](docs/services-compatibles.md).

## Prérequis

- Node.js 22 ou supérieur ;
- npm 10 ou supérieur ;
- PostgreSQL 16 ou supérieur, avec une base dédiée `keso` ;
- un reverse proxy privé avec Authelia pour le dashboard en production.

## Installation

```sh
npm ci        # installation reproductible via package-lock.json
cp .env.example .env
```

Appliquer ensuite les migrations de `db/migrations/` avec l'outil de migration
retenu pour l'environnement. Ne jamais committer le fichier `.env`.

## Développement

```sh
npm run dev
```

Le serveur expose `GET /healthz`, le point MCP `/mcp` (authentifié par un jeton
`kes_`) et le dashboard `/` avec son API `/api/*` (protégés par le provider
configuré). Sans `KESO_DASHBOARD_AUTH`, le dashboard refuse tout accès.

## Vérifications

```sh
npm run build
npm test
npm run lint
```

Le test de scaffold lance également le build afin de détecter une rupture de
la configuration TypeScript.

## Variables d'environnement

| Variable | Requise | Description |
| --- | --- | --- |
| `DATABASE_URL` | oui | URL PostgreSQL de la base dédiée `keso`. |
| `KESO_MASTER_KEY` | oui | Clé maître de 32 octets, encodée en base64, utilisée pour AES-256-GCM. Elle ne doit jamais être stockée en base. |
| `PORT` | non | Port d'écoute HTTP de Keso ; valeur par défaut : `3000`. |
| `KESO_BIND_HOST` | non | Interface d'écoute interne ; valeur par défaut : `0.0.0.0`. |
| `KESO_DASHBOARD_AUTH` | non | `deny` (défaut), `proxy-trust` pour le déploiement privé, ou `cloudflare-access`. |
| `KESO_PROXY_TRUST_IPS` | oui en `proxy-trust` | IPs ou CIDR sources autorisés, séparés par des virgules. |
| `KESO_PROXY_SHARED_SECRET` | oui en `proxy-trust` | Secret d'au moins 32 caractères injecté et remplacé par le reverse proxy. |
| `KESO_CF_ACCESS_TEAM_DOMAIN` | oui en `cloudflare-access` | Sous-domaine Cloudflare Access utilisé pour valider l'émetteur et charger le JWKS. |
| `KESO_CF_ACCESS_AUD` | oui en `cloudflare-access` | Audience de l'application Cloudflare Access, exigée dans le JWT signé. |
| `KESO_CF_ALLOWED_EMAILS` | oui en `cloudflare-access` | Liste d'adresses autorisées, séparées par des virgules. |
| `KESO_DASHBOARD_ADMIN_EMAILS` | non | Identités recevant le rôle `admin` (e-mail, ou en `proxy-trust` la valeur exacte de `Remote-User`), séparées par des virgules, normalisées en minuscules. Absente ou vide = aucun admin (fail-closed). |

Aucun service n'est intégré au code : Gitea, Venice ou toute autre API sont des
connecteurs ajoutés dans le dashboard (**Connecteurs**). Sans connecteur, Keso
démarre et ne publie aucun outil. Les variables `KESO_GITEA_*` des premières
versions ne sont plus nécessaires ; si elles sont encore posées et qu'aucune
liste de connecteurs n'est enregistrée, elles sont reprises une fois en
connecteur `gitea` ordinaire (voir [`docs/architecture.md`](docs/architecture.md)).

En production, les secrets sont injectés par le gestionnaire de secrets de
l'environnement et le service n'est joignable qu'au travers du reverse proxy
de confiance.

## Licence

Keso est distribué sous licence [GNU AGPL-3.0](LICENSE).
