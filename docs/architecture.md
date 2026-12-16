# Architecture de Keso

## Vue d'ensemble

Keso est un service Node.js/TypeScript sans état qui regroupe deux surfaces
HTTP sur un même serveur : le transport MCP streamable HTTP sous `/mcp` et le
dashboard d'administration. Les instances applicatives ne conservent ni
session ni secret durable sur leur disque ; PostgreSQL est la source de vérité.

Le déploiement retenu est privé : le dashboard passe par nginx-ui
(`10.0.0.100`, vhost `keso.example.com` + Authelia) et le nom ne résout
que depuis le DNS interne (pfsense) — aucun tunnel ni DNS public. Keso n'est
pas publié directement sur le réseau externe et son port n'accepte que le
proxy de confiance. L'authentification du dashboard reste pluggable afin qu'un
provider public (ex. Cloudflare Access) puisse être activé plus tard depuis
`/config` sans modifier le serveur HTTP.

```text
Clients LAN/VPN ── https://keso.example.com ──► nginx-ui (.100, Authelia + X-Keso-Proxy-Secret)
                                                        │ (DNS interne pfsense, wildcard *.example.com)
                                                        ▼
                                                  Keso (Node.js, .31:3000, port 3000 réservé à .100)
                                                        ├─ proxy allowlisté ─► connecteurs configurés
                                                        │                      (Gitea, Venice, n8n…, aucun intégré au code)
                                                        └─► PostgreSQL (10.0.0.32:5432/keso)
```

## Composants

- `src/server` assemble le serveur HTTP, la configuration et le cycle de vie.
- `src/mcp` porte le transport MCP streamable HTTP et le registre des outils.
- `src/dashboard` sert l'interface d'administration et ses providers
  d'authentification depuis le même serveur.
- `src/security` centralise l'authentification MCP, les scopes et le
  chiffrement.
- `src/proxy` est l'unique chemin de sortie vers les services connectés et
  applique, pour chacun, sa liste d'autorisation d'hôte, de port et de chemins.
- `src/db` encapsule PostgreSQL, les migrations et l'écriture du journal
  d'audit.

## Flux MCP

Les clients appellent `/mcp` avec un jeton Keso. Le serveur authentifie le
jeton, résout l'identifiant immuable de l'outil, vérifie le scope correspondant
puis exécute l'appel via le proxy multi-connecteurs. Chaque tentative
significative et son résultat produisent un événement d'audit. Le transport est
streamable HTTP ; aucun état de transport nécessaire à une requête ultérieure
n'est conservé en mémoire locale.

### Outils MCP multi-connecteurs

Chaque connecteur actif ajoute dynamiquement un outil MCP nommé `<id>.call`.
Son identité d'autorisation et d'audit, distincte du nom affiché, est immuable :
`connector.<id>.call`; le scope exact requis est donc
`tool:connector.<id>.call`. Le schéma accepte un chemin absolu, les méthodes
`GET`, `POST`, `PATCH` et `DELETE` (`GET` par défaut), ainsi qu'un corps JSON ou
texte optionnel. Le proxy sélectionne le connecteur par son identifiant,
revalide le chemin contre sa propre allowlist, borne le corps et la réponse par
`maxBodyBytes`, applique son timeout et injecte l'authentification Bearer ou
Basic configurée. Le résultat générique conserve `{status, body}` uniquement
pour un corps texte/JSON de 256 Kio au plus. Un corps binaire ou plus grand
n'est jamais incorporé au message MCP : le résultat contient `body: null`, son
type, sa taille, son SHA-256 et un objet `download` sans secret. Pour `GET`, le
téléchargement rejoue le GET ; pour `POST`, le client doit renvoyer le même
corps JSON à l'URL indiquée. Ce rejeu POST est un nouvel appel upstream : il
peut être non idempotent, facturé, et produire un corps ou un SHA-256 différent
de la réponse initiale. PATCH et DELETE exposent `download: null` car leur
rejeu n'est pas sûr. La route HTTP
`GET|POST /stream/<connectorId>?path=<chemin>` permet alors le téléchargement en
flux, avec le même Bearer `kes_`, le scope `tool:connector.<id>.call`, la même
allowlist, l'épinglage anti-SSRF et la limite `maxBodyBytes`. Son URL absolue
utilise `KESO_PUBLIC_BASE_URL` lorsqu'elle est définie ; à défaut elle dérive
l'origine de la requête et ne fait confiance à `X-Forwarded-Proto` que depuis
le reverse proxy configuré.

La liste n'est pas figée au démarrage : le serveur MCP stateless est recréé à
chaque requête à partir de la configuration effective. Un ajout ou un retrait
dans `connectors` est donc visible au prochain `tools/list`. Aucun outil n'est
écrit à la main pour un service : chaque connecteur publie `<id>.call` et un
outil par opération cochée. Sans connecteur, `tools/list` répond une liste vide.
La liste est filtrée par jeton : seuls les outils dont le jeton a le scope,
directement ou via un profil `profile:<id>` (voir
[spec-securite](spec-securite.md#profils-de-droits)), sont publiés.

### Découverte OpenAPI

Après le premier `PUT /api/config`, une session admin peut demander
`POST /api/connectors/discover` avec `{"connectorId":"stock"}`. Un champ
`path` tel que `/openapi.json` cible l’origine enregistrée, sans redirection.
Ce chemin doit être couvert par l’allowlist `pathPatterns` du connecteur.
Seule exception : cinq chemins de documentation fixés dans le code
(`/openapi.json`, `/swagger.json`, `/v3/api-docs`, `/swagger/v1/swagger.json`
et `/swagger.v1.json`, celui de Gitea)
peuvent être lus à la racine, car une API servie sous `/api/v1` y publie
souvent sa description. L’exception vaut pour ce seul `GET` de recherche,
réservé aux admins et audité ; les opérations trouvées et les appels MCP
restent soumis à l’allowlist.
Le champ alternatif `document` contient directement un objet JSON importé.
Le navigateur ne contacte jamais le service. La découverte ne peut pas
inventer les routes d’une API sans spécification exploitable.

La réponse fournit source, titre, version, opérations et avertissements.
Le dashboard affiche les données distantes avec `textContent`. Une nouvelle
recherche conserve les choix, même absents du résultat. En cas de conflit
de nom, la définition sélectionnée reste prioritaire. Pour la remplacer,
décochez-la, relancez la recherche et vérifiez la nouvelle avant de la cocher.
La comparaison est canonique (ordre des clés et des paramètres ignoré). Une
opération découverte de même méthode et chemin qu’une sélection d’un autre
nom n’est pas proposée ; deux cases de même route ne peuvent être cochées
ensemble et le `PUT` est refusé côté formulaire en cas de doublon. Si la
destination (schéma, hôte, port, type d’authentification, login) diffère de
celle enregistrée, la recherche est désactivée jusqu’à l’enregistrement et une
alerte rappelle de revérifier les opérations et de réaccorder les droits.
Seules les opérations cochées rejoignent `connectors[].operations` lors
du prochain `PUT /api/config`. Une liste vide retire tous les outils spécialisés
du connecteur. Le proxy continue de limiter les chemins et les destinations.

Le suffixe issu de l’operationId ou de la méthode et du chemin respecte
`^[a-z][a-z0-9_]{0,47}$`, est unique par connecteur et exclut `call`.
Le chemin inclut le préfixe API, sans query ni segments `.` ou `..`.
Les segments sont littéraux (`[A-Za-z0-9._~-]+`) ou paramétrés (`{id}`).
Les arguments de chemin (obligatoires) et de query sont à plat et distincts.
GET et DELETE n’ont pas de corps. POST, PUT et PATCH peuvent accepter un
objet `body`. Les paramètres sont de type string, integer, number ou boolean.
Les propriétés de `body` acceptent aussi array, object et json (valeur libre,
pour les unions) : Keso vérifie leur forme extérieure, le service valide leur
contenu. Un `allOf` d’objets simples est fusionné. Un en-tête ou cookie
facultatif n’est pas transmis ; obligatoire, il écarte l’opération, comme un
corps `multipart/form-data`.
Les noms suivent `[A-Za-z_][A-Za-z0-9_.-]{0,63}`, hors clés d’Object.prototype
et `prototype`, avec `body` réservé parmi les paramètres. Maximum de 100
opérations par connecteur, 50 paramètres et 50 propriétés par outil.

Par exemple, après sélection et sauvegarde de `stock.update_item` pour
`PATCH /v1/items/{id}`, le dashboard recharge `GET /api/tools`. Dans Jetons,
l’administrateur choisit le nom et la route. Le formulaire transmet le
`requiredScope` opaque de cette opération, sans attribution implicite.
Les arguments MCP pourraient être `{"id":42,"body":{"done":true}}`.
L’outil générique et son droit restent indépendants.

## Flux dashboard

En mode privé `proxy-trust`, Authelia authentifie l'utilisateur puis nginx-ui
transmet son identité (`Remote-User`) et injecte un secret partagé
(`X-Keso-Proxy-Secret`). Keso exige à la fois l'adresse source du proxy
(`KESO_PROXY_TRUST_IPS`), le secret exact et l'identité. Le mode
`cloudflare-access` reste disponible (provider optionnel, non actif) et valide
le JWT Access complet pour une future publication. Le dashboard et son API
partagent le serveur Node, mais leurs politiques d'authentification restent
distinctes de celles de `/mcp`.

L'interface est une coquille unique servie sur `/` et `/config` : un menu
latéral (repliable sous 900 px) liste les sections Vue d'ensemble, Sécurité,
Identité, Connecteurs, Jetons, Audit et Configuration, affichées sans
rechargement selon le fragment `#/<section>` (`/config` ouvre Sécurité par
défaut). Les scripts `/dashboard.js` (routeur, jetons, identité, audit) et
`/config.js` (formulaires de configuration) sont externes, isolés dans une IIFE
et compatibles avec la CSP stricte ; chaque formulaire n'envoie au
`PUT /api/config` que ses propres clés modifiées. `GET /api/me` renvoie
l'identité de la session (provider, rôles, scopes, permissions effectives).

## Configuration dynamique

Le serveur construit un cache de configuration effective à partir de deux
niveaux : les variables d'environnement au démarrage, puis les surcharges de
la table PostgreSQL `config`. L'API d'administration expose cette vue sous
`GET /api/config` et accepte des mises à jour partielles strictes sous
`PUT /api/config`. Les champs publics sont stockés en JSONB ; les secrets sont
des enveloppes AES-256-GCM. Chaque secret de connecteur est lié à son identité
par le contexte `config:connector.<id>.secret`.
La table `config` existante (`key text PRIMARY KEY, value jsonb`) suffit :
aucune migration supplémentaire n'est nécessaire.

Le `PUT` écrit les valeurs et l'entrée chaînée `config.update` dans une même
transaction, puis invalide le cache après le commit. À la requête suivante, le
routeur remplace l'authenticator dashboard et la collection de connecteurs du proxy,
l'origine CORS et les politiques de rate limiting par la vue rechargée. Cette
lecture tardive rend un changement de mode privé vers public effectif sans
redémarrer le processus, tout en conservant un comportement fail-closed si la
surcharge DB est invalide.

Le contrat JSON conserve les propriétés d'administration plates et ajoute la
clé canonique `connectors`. Chaque entrée contient `id`, `scheme`, `host`,
`port`, `pathPatterns`, `timeoutMs`, `maxBodyBytes` et le champ write-only
`auth`: `{type: "bearer", secret}` ou `{type: "basic", username, secret}`.
La liste peut être vide et aucun identifiant n'est imposé. Les secrets
ressortent uniquement sous la forme `********` (ou `null` lorsqu'ils ne sont pas
configurés). Les identifiants doivent être uniques.

Reprise des premières versions (`src/dashboard/legacy-gitea.ts`) : tant
qu'aucune clé `connectors` n'est enregistrée, les anciennes clés plates
`gitea_*` (dont le secret `gitea_token`) ou, à défaut, les variables
`KESO_GITEA_*` deviennent un connecteur ordinaire nommé `gitea`. Sans hôte
connu, avec une valeur invalide ou un secret illisible, aucun connecteur n'est
créé. Le prochain `PUT` écrit `connectors` et ces valeurs ne sont plus lues,
sans migration de schéma SQL. Les propriétés plates `gitea*` de
`/api/config`, la route `/api/config/proxy` et le bootstrap
`/api/bootstrap/secret-gitea` n'existent plus. Une entrée de l'ancienne forme
avec `secret` à la racine est relue comme une authentification Bearer puis
réécrite au format canonique au prochain `PUT`.

## Persistance et déploiement

PostgreSQL sur `10.0.0.32:5432`, base `keso`, conserve les empreintes des
jetons, la configuration chiffrée et le journal d'audit chaîné. Cette séparation
permet de remplacer ou multiplier les processus Node sans perdre d'état. Les
migrations sont versionnées dans `db/migrations/` et doivent être appliquées
avant le démarrage d'une version qui en dépend.

`KESO_MASTER_KEY` et les identifiants d'infrastructure sont injectés dans
l'environnement au déploiement. La clé maître ne fait partie ni de la base, ni
des sauvegardes de données, ni de l'image applicative.
