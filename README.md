<p align="center"><img src="assets/keso-banner.jpg" alt="Keso MCP, serveur MCP multi-connecteurs"></p>

<p align="center">
  <strong>Un seul serveur MCP pour donner à vos agents IA un accès contrôlé à vos API.</strong><br>
  Ajoutez un service, Keso lit sa description OpenAPI et en fait des outils MCP.
</p>

<p align="center">
  <img alt="Node.js 22+" src="https://img.shields.io/badge/node-%E2%89%A5%2022-339933">
  <img alt="TypeScript" src="https://img.shields.io/badge/TypeScript-strict-3178c6">
  <img alt="PostgreSQL 16+" src="https://img.shields.io/badge/PostgreSQL-%E2%89%A5%2016-4169e1">
  <img alt="Licence AGPL-3.0" src="https://img.shields.io/badge/licence-AGPL--3.0-blue">
</p>

---

## Pourquoi Keso

Sur Home Assistant OS, [ajoutez le dépôt Keso à votre boutique](https://my.home-assistant.io/redirect/supervisor_add_addon_repository/?repository_url=https%3A%2F%2Fgithub.com%2FMeda7701%2FKeso-mcp) pour installer **Keso HA Maintenance Bridge**. [Guide de configuration](integrations/home-assistant/README.md)

Brancher un agent IA sur Gitea, un service d'images ou une API maison demande en
général un serveur MCP par service, chacun avec ses secrets. Keso les remplace
par une seule passerelle :

1. **Ajouter un service** dans le dashboard : adresse, chemins autorisés, secret.
2. **Détection automatique** : Keso trouve la description OpenAPI du service et
   liste ses opérations.
3. **Fabrication des outils** : chaque opération cochée devient un outil MCP typé
   (paramètres de chemin, de requête et corps JSON).
4. **Utilisation** : un client MCP (Claude, Codex, Timon…) se connecte avec un
   jeton `kes_` et n'appelle que les outils que ce jeton autorise.

Aucun service n'est codé en dur : Gitea, Venice ou votre propre API sont des
connecteurs comme les autres.

## Connecteurs compatibles

Un service est compatible s'il publie une description **OpenAPI 3.x ou Swagger
2.0 en JSON** et accepte une authentification **Bearer** ou **Basic**.

| Service | État | Description OpenAPI | Authentification |
|---|---|---|---|
| **Gitea** | ✅ testé (515 opérations) | `/swagger.v1.json`, trouvée seule | Bearer |
| **Venice.ai** | ✅ testé (17 opérations) | `/openapi.json`, trouvée seule | Bearer |
| **Blender** | ✅ testé (21 opérations) | via l'extension [Keso Bridge](integrations/blender/README.md) | Bearer |
| Forgejo | 🟡 devrait fonctionner | `/swagger.v1.json` | Bearer |
| LiteLLM | 🟡 devrait fonctionner | `/openapi.json` | Bearer |
| Mealie | 🟡 devrait fonctionner | `/openapi.json` | Bearer |
| authentik | 🟡 devrait fonctionner | `/api/v3/schema/?format=json`, à coller | Bearer |
| Paperless-ngx | 🟡 devrait fonctionner | `/api/schema/?format=json`, à coller | Basic |
| API FastAPI (Python) | 🟡 devrait fonctionner | `/openapi.json` | selon l'API |
| API Spring Boot + springdoc (Java) | 🟡 devrait fonctionner | `/v3/api-docs` | selon l'API |
| API ASP.NET + Swashbuckle (.NET) | 🟡 devrait fonctionner | `/swagger/v1/swagger.json` | selon l'API |
| Sonarr, Radarr, Prowlarr, Portainer, n8n | ❌ pas encore | — | clé dans un en-tête dédié (`X-Api-Key`…) |
| Jellyfin, Proxmox VE | ❌ pas encore | — | schéma d'authentification propre |
| Home Assistant | ❌ pas encore | aucune description OpenAPI | — |
| Nextcloud (OCS) | ❌ pas encore | — | en-tête `OCS-APIRequest` obligatoire |
| GitHub, Cloudflare | ❌ pas encore | description trop volumineuse (> 1000 opérations) | — |

Détails, chemins essayés automatiquement et limites :
[`docs/services-compatibles.md`](docs/services-compatibles.md). Vous avez testé
un autre service ? Ouvrez une issue avec le nombre d'opérations trouvées.

## Sécurité

- **Jetons `kes_`** : 32 octets aléatoires, seule leur empreinte SHA-256 est
  stockée. Chaque jeton porte des droits outil par outil ; tout le reste est
  refusé.
- **Secrets des services** chiffrés en AES-256-GCM ; la clé maître reste hors de
  la base. Le dashboard ne les relit jamais.
- **Proxy sortant fermé** : chaque connecteur n'atteint que son hôte, son port et
  ses chemins autorisés. Pas de redirection suivie, réponses plafonnées.
- **Journal d'audit chaîné par hash**, en ajout seul : chaque appel d'outil et
  chaque changement de configuration y est inscrit.
- **Dashboard** derrière un reverse proxy authentifiant (Authelia ou Cloudflare
  Access), sans accès par défaut, avec une CSP stricte.

Voir [`docs/spec-securite.md`](docs/spec-securite.md).

## Démarrage rapide

Prérequis : Node.js 22+, npm 10+, PostgreSQL 16+ avec une base dédiée `keso`,
et un reverse proxy authentifiant pour le dashboard en production.

```sh
git clone https://github.com/Meda7701/Keso-mcp.git keso
cd keso
npm ci
cp .env.example .env   # renseigner DATABASE_URL, KESO_MASTER_KEY, etc.
```

Puis compilez, appliquez les migrations et lancez le serveur :

```sh
npm run build
npm run migrate                # applique db/migrations/ sur DATABASE_URL
node dist/server/index.js      # ou npm run dev en développement
```

Keso expose :

| Route | Rôle | Protection |
|---|---|---|
| `GET /healthz` | état du service | aucune |
| `/mcp` | point MCP (HTTP streamable) | jeton `kes_` |
| `/` et `/api/*` | dashboard et son API | provider d'authentification configuré |

Sans `KESO_DASHBOARD_AUTH`, le dashboard refuse tout accès.

## Ajouter un service

1. Dans **Connecteurs → Ajouter un connecteur**, indiquez un identifiant (`stock`),
   le schéma, l'hôte, le port, les chemins autorisés (par exemple `/openapi.json`
   et `/v1/items/`) et le secret du service.
2. Laissez la recherche OpenAPI cochée et enregistrez. Si la description n'est
   pas trouvée seule, indiquez son chemin ou collez-la en JSON, puis
   **Rechercher les opérations**.
3. Cochez les opérations à publier, par exemple `stock.get_item — GET /v1/items/{id}`,
   et enregistrez. Laissez les écritures décochées si vous n'en avez pas besoin.
4. Dans **Jetons**, accordez au jeton du client MCP le droit de ces outils. Le
   droit `stock.call` (appel libre de tout chemin autorisé) est plus large :
   à réserver aux usages qui en ont besoin.
5. Pour donner les mêmes outils à plusieurs clients, créez un **profil** dans
   **Jetons → Profils** puis accordez-le aux jetons. Modifier le profil change
   aussitôt les droits de tous ses jetons. Un client ne voit dans `tools/list`
   que les outils auxquels son jeton a droit : un jeton par agent permet de
   décider quel agent utilise quel outil.

Limites par connecteur : 1000 opérations proposées, 100 cochées, 50 paramètres
et 50 propriétés de corps JSON par opération. Voir les
[règles de découverte](docs/architecture.md#découverte-openapi).

## Brancher un client MCP

Exemple pour un client qui accepte un serveur MCP HTTP :

```json
{
  "mcpServers": {
    "keso": {
      "type": "http",
      "url": "https://keso.example.com/mcp",
      "headers": { "Authorization": "Bearer kes_…" }
    }
  }
}
```

Le client ne voit que les outils autorisés par le jeton.

## Variables d'environnement

| Variable | Requise | Description |
| --- | --- | --- |
| `DATABASE_URL` | oui | URL PostgreSQL de la base dédiée `keso`. |
| `KESO_MASTER_KEY` | oui | Clé maître de 32 octets encodée en base64 (AES-256-GCM). Jamais stockée en base. |
| `PORT` | non | Port d'écoute HTTP ; `3000` par défaut. |
| `KESO_BIND_HOST` | non | Interface d'écoute ; `0.0.0.0` par défaut. |
| `KESO_DASHBOARD_AUTH` | non | `deny` (défaut), `proxy-trust` (reverse proxy privé) ou `cloudflare-access`. |
| `KESO_PROXY_TRUST_IPS` | en `proxy-trust` | IPs ou CIDR du reverse proxy, séparés par des virgules. |
| `KESO_PROXY_SHARED_SECRET` | en `proxy-trust` | Secret d'au moins 32 caractères injecté par le reverse proxy. |
| `KESO_CF_ACCESS_TEAM_DOMAIN` | en `cloudflare-access` | Sous-domaine Cloudflare Access (émetteur et JWKS). |
| `KESO_CF_ACCESS_AUD` | en `cloudflare-access` | Audience de l'application Cloudflare Access. |
| `KESO_CF_ALLOWED_EMAILS` | en `cloudflare-access` | Adresses autorisées, séparées par des virgules. |
| `KESO_DASHBOARD_ADMIN_EMAILS` | non | Identités admin (e-mail, ou valeur de `Remote-User` en `proxy-trust`). Vide = aucun admin. |

Les variables `KESO_GITEA_*` des premières versions ne sont plus nécessaires.
Si elles sont encore posées et qu'aucune liste de connecteurs n'est enregistrée,
elles sont reprises une fois en connecteur `gitea` ordinaire.

## Développement

```sh
npm run dev     # serveur en mode développement
npm run build   # compilation TypeScript
npm test        # tests (Vitest)
npm run lint    # ESLint
```

## Documentation

| Document | Contenu |
|---|---|
| [`docs/architecture.md`](docs/architecture.md) | composants, flux MCP et dashboard, découverte OpenAPI |
| [`docs/spec-securite.md`](docs/spec-securite.md) | jetons, droits, secrets, proxy, audit |
| [`docs/schema-db.md`](docs/schema-db.md) | schéma PostgreSQL |
| [`docs/runbook.md`](docs/runbook.md) | déploiement et exploitation |
| [`docs/services-compatibles.md`](docs/services-compatibles.md) | services testés et compatibles |
| [`integrations/blender/`](integrations/blender/README.md) | extension Keso Bridge : piloter Blender depuis Keso |

## Licence

Keso est distribué sous licence [GNU AGPL-3.0](LICENSE).
