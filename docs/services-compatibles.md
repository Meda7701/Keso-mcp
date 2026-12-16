# Services compatibles

Keso fabrique des outils MCP à partir de la description OpenAPI d'un service.
Un service est compatible s'il remplit ces quatre conditions :

| Condition | Détail |
|---|---|
| Description OpenAPI | OpenAPI 3.x ou Swagger 2.0, **en JSON** (pas de YAML). Elle est cherchée automatiquement, ou bien on indique son chemin, ou bien on la colle. |
| Authentification | `Authorization: Bearer <jeton>` ou HTTP Basic (utilisateur + mot de passe). |
| Paramètres | Dans le chemin, la requête ou un corps JSON. Un en-tête ou un cookie **obligatoire** écarte l'opération. |
| Taille | Au plus 1000 opérations et 100 000 nœuds JSON dans la description ; 100 opérations cochées par connecteur. |

Chemins essayés automatiquement, d'abord sous le premier chemin autorisé du
connecteur, puis à la racine :

```
/openapi.json  /swagger.json  /v3/api-docs  /swagger/v1/swagger.json  /swagger.v1.json
```

## Testés

| Service | Description | Authentification | Résultat |
|---|---|---|---|
| Gitea | `/swagger.v1.json` (trouvée seule) | Bearer (jeton d'accès) | 515 opérations sur 537 |
| Venice.ai | `/openapi.json` à la racine (trouvée seule) | Bearer (clé API) | 17 opérations |
| Blender (4.2 et plus) | `/openapi.json` publiée par l'extension [Keso Bridge](../integrations/blender/README.md) | Bearer (jeton du module) | 21 opérations |

## Devraient fonctionner (non testés)

| Service ou famille | Où trouver la description | Authentification |
|---|---|---|
| Forgejo | `/swagger.v1.json`, comme Gitea | Bearer |
| API écrite avec FastAPI (Python) | `/openapi.json` | selon l'application |
| API Spring Boot avec springdoc (Java) | `/v3/api-docs` | selon l'application |
| API ASP.NET avec Swashbuckle (.NET) | `/swagger/v1/swagger.json` | selon l'application |
| LiteLLM (proxy LLM) | `/openapi.json` | Bearer |
| Mealie | `/openapi.json` | Bearer |
| authentik | `/api/v3/schema/?format=json` : à télécharger puis coller | Bearer |
| Paperless-ngx | `/api/schema/?format=json` : à télécharger puis coller | Basic |

Quand la description n'est publiée qu'en YAML, il faut la convertir en JSON
puis la coller dans **Connecteurs → Rechercher les opérations**.

## Non compatibles aujourd'hui

| Service | Raison |
|---|---|
| Sonarr, Radarr, Prowlarr, Portainer | clé dans un en-tête dédié (`X-Api-Key`) |
| n8n (API publique) | clé dans un en-tête dédié (`X-N8N-API-KEY`) |
| Jellyfin | schéma d'authentification propre (`MediaBrowser Token=…`) |
| Proxmox VE | schéma propre (`PVEAPIToken=…`) et pas de description OpenAPI |
| Home Assistant | pas de description OpenAPI |
| Nextcloud (OCS) | en-tête `OCS-APIRequest` obligatoire |
| GitHub, Cloudflare | description trop volumineuse (plus de 1000 opérations) |

Une authentification par en-tête personnalisé (`X-Api-Key`, …) permettrait de
couvrir la plupart des services de cette liste.

## Ajouter un service à cette liste

Après un essai, indiquez le service, l'emplacement de sa description,
l'authentification utilisée et le nombre d'opérations trouvées (message affiché
après **Rechercher les opérations**).
