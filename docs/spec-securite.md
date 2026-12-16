# Spécification de sécurité

Cette spécification fixe les invariants à conserver dans les implémentations
ultérieures. Tout échec de validation ou toute donnée absente entraîne un refus
par défaut.

## Jetons d'API Keso

- Un jeton est généré à partir de 32 octets aléatoires fournis par un CSPRNG,
  encodés en base64url sans remplissage et précédés de `kes_`.
- Le jeton complet n'est affiché qu'une fois lors de sa création. Il ne doit
  apparaître ni dans les journaux, ni dans les traces, ni dans les erreurs.
- PostgreSQL ne conserve que `SHA-256(jeton_complet)` dans
  `api_tokens.hash_sha256`. La colonne contient exactement 32 octets, pas une
  représentation hexadécimale.
- À l'authentification, l'empreinte du jeton présenté sert à retrouver
  l'enregistrement. Un jeton inconnu, mal formé ou dont `revoked_at` est défini
  est refusé avec une réponse indistinguable.
- Les réponses et logs ne permettent pas d'énumérer les noms de jetons ou de
  distinguer un jeton révoqué d'un jeton inconnu.

## Autorisation par outil

Chaque outil MCP possède un `tool_id` stable et immuable, indépendant de son
libellé, de sa description et de sa position dans l'interface. Les scopes d'un
jeton sont une liste de ces identifiants dans `api_tokens.scopes`.

Avant l'exécution, Keso résout l'outil demandé vers son `tool_id` puis exige une
correspondance exacte dans les scopes du jeton. Un outil sans identifiant, un
scope inconnu, une liste absente ou une correspondance ambiguë sont refusés.
Aucun droit implicite n'est accordé ; les jokers éventuels devront être conçus
et documentés explicitement avant leur introduction.

Le contrôle a lieu avant toute requête réseau ou mutation. Le `tool_id`
autorisé est repris tel quel dans l'événement d'audit.

Pour chaque connecteur actif, le nom MCP `<id>.call` est résolu vers le
`tool_id` immuable `connector.<id>.call`. Il exige une correspondance exacte
avec `tool:connector.<id>.call`; le droit sur un connecteur n'accorde aucun
droit sur un autre. Une opération cochée exige son propre
`tool:operation.<empreinte>` et ne donne pas accès à `<id>.call`, ni l'inverse.
Aucun outil n'est intégré au code pour un service particulier.

`tools/list` est filtré par jeton : un outil (générique ou opération) dont le
jeton n'a pas le scope n'apparaît pas dans la liste. Un appel direct
`tools/call` d'un outil masqué est refusé et audité `mcp.tool_denied`.

### Profils de droits

Un profil est un ensemble nommé de scopes `tool:` (clé de configuration
`scope_profiles`, au plus 50 profils de 500 scopes, identifiant
`^[a-z][a-z0-9-]{0,31}$`). Un jeton le référence par le scope
`profile:<id>`. Le profil est développé à chaque authentification : modifier
ou supprimer un profil change aussitôt les droits des jetons qui le portent.
Un profil inconnu ne donne aucun droit. Un profil ne peut contenir que des
scopes `tool:` d'outils existants au moment de l'enregistrement, jamais
`config:write` ni un autre profil. Seul un administrateur du dashboard
(`PUT /api/config`) les modifie ; chaque modification est auditée
`config.update`. Une valeur stockée invalide est lue comme une liste vide.

## Secrets des connecteurs

Chaque secret de connecteur stocké dans `config` est chiffré avec AES-256-GCM. La clé maître
est fournie uniquement par `KESO_MASTER_KEY`, sous la forme de 32 octets encodés
en base64. Une clé absente, mal encodée ou de mauvaise taille empêche le
démarrage des fonctions qui utilisent le secret.

Chaque chiffrement utilise un nonce aléatoire unique de 96 bits et produit un
tag d'authentification de 128 bits. L'enveloppe persistée est versionnée et
contient au minimum l'algorithme, la version de clé, le nonce, le ciphertext et
le tag. Ces champs binaires sont encodés en base64. Le contexte d'usage du
secret est lié en données authentifiées additionnelles afin d'empêcher le
déplacement d'un ciphertext vers une autre clé de configuration. L'AAD suit
exactement `config:connector.<id>.secret` : un ciphertext ne peut donc pas être
déplacé d'un connecteur vers un autre.

La clé maître n'est jamais écrite en base, dans un log, dans une sauvegarde de
données ou dans un message d'erreur. Une rotation déchiffre puis rechiffre les
secrets sous une nouvelle version de clé ; elle ne réutilise jamais un nonce.

### Authentification sortante des connecteurs

Chaque connecteur choisit explicitement un seul mode d'authentification :
`authType: "bearer"` (défaut) ou `"basic"`, avec un `username` en clair pour le
mode Basic. Keso construit lui-même l'en-tête
`Authorization`; aucun en-tête d'authentification fourni par le client MCP
n'est relayé. Le login Basic est obligatoire, sans deux-points ni caractères
de contrôle. Le secret est write-only : `GET /api/config` renvoie seulement
`********`, et ce masque signifie « conserver la valeur » lors d'un `PUT`.

L'authentification du service cible reste indépendante de l'autorisation Keso.
Un jeton client `kes_` doit posséder exactement
`tool:connector.<id>.call`, même si le connecteur a des identifiants valides.
Inversement, ce scope ne révèle jamais le secret sortant. Les secrets réels ne
doivent apparaître dans aucun fichier versionné, exemple, log, ticket, URL Git
ou historique de commande ; ils sont saisis par le dashboard ou transmis à
`PUT /api/config` depuis un support temporaire protégé.

Une migration d'identité, notamment de `keso-deploy` vers un compte Gitea
personnel existant, ne crée pas de compte, ne modifie pas le dépôt cible et ne
change pas les scopes des jetons Keso. Elle remplace uniquement `auth` après
validation de l'identité avec un appel en lecture. Un personal access token
révocable est préféré au mot de passe du compte ; l'ancien secret est révoqué
après validation du nouveau.

## Proxy HTTP multi-connecteurs

Le proxy est la seule couche autorisée à joindre les services configurés. Il
résout d'abord l'identifiant du connecteur, construit la destination depuis sa
configuration de confiance et n'accepte jamais une URL absolue fournie par un
client.

- Le schéma, l'hôte et le port doivent correspondre exactement à la destination
  du connecteur sélectionné. Les variantes de
  notation, informations utilisateur, fragments et ports implicites sont
  rejetés.
- Les chemins autorisés sont propres à chaque connecteur. Le chemin
  est décodé et normalisé avant comparaison ; les segments `..`, doubles
  encodages, antislashs et séparateurs ambigus sont rejetés.
- Les paramètres transmis sont limités à une liste connue. Les en-têtes
  sensibles du client ne sont pas relayés ; Keso construit `Authorization`
  selon le mode du connecteur (`Bearer <secret>` ou
  `Basic base64(username:secret)`) et y ajoute le secret du connecteur,
  après autorisation, lorsqu'il est configuré.
- Les redirections sont désactivées. Si elles sont introduites, chaque nouvelle
  destination devra repasser tous les contrôles d'hôte, port et chemin.
- Les limites de taille, délais et nombre de réponses sont bornées pour éviter
  qu'un outil ne devienne un proxy générique ou une source d'épuisement de
  ressources.
- Le corps optionnel d'un appel MCP générique est limité, avant toute sortie
  réseau, par le `maxBodyBytes` du connecteur sélectionné. Les seules méthodes
  admises par cette surface sont `GET`, `POST`, `PATCH` et `DELETE`.

## Journal d'audit chaîné

`audit_log` est append-only. Le rôle PostgreSQL de l'application (`keso_app`,
créé par la migration `0002_roles.sql`) reçoit les droits `SELECT` et
`INSERT`, jamais `UPDATE`, `DELETE` ou `TRUNCATE` sur cette table : c'est
pour ce rôle que la protection contre les modifications est absolue. Les
sauvegardes et accès d'administration sont séparés du rôle runtime. La
migration `0003_audit_append_only.sql` ajoute une défense en profondeur au
niveau de la base elle-même : une contrainte `UNIQUE` nommée
`audit_log_prev_hash_unique` sur `prev_hash` garantit qu'un même hash
précédent n'a qu'un seul successeur (les `NULL` de la genèse ne sont pas
concernés), un index unique partiel garantit une seule entrée de genèse
(`WHERE prev_hash IS NULL`), et un trigger combiné `BEFORE UPDATE OR DELETE`
(`FOR EACH STATEMENT`) ainsi qu'un trigger `BEFORE TRUNCATE`
(`FOR EACH STATEMENT`) lèvent une exception. Tant que ces triggers sont actifs, tout `UPDATE`,
`DELETE` ou `TRUNCATE` direct sur `audit_log` est rejeté, quel que soit le
rôle qui tente l'opération. Cette garantie est toutefois bornée aux
opérations directes et conditionnée à l'activation des triggers : en
PostgreSQL, le propriétaire de la table peut `ALTER TABLE audit_log
DISABLE TRIGGER` ou `DROP TRIGGER`, de sorte que le propriétaire et les
superutilisateurs restent des acteurs d'administration de confiance, hors du
périmètre de cette garantie.

Chaque entrée contient l'empreinte de l'entrée précédente. La première entrée
utilise `prev_hash = NULL`. Le champ `hash` vaut SHA-256 de la concaténation
non ambiguë de `prev_hash` et d'une représentation canonique, versionnée, des
champs `actor`, `action`, `tool_id`, `payload` et `ts`. L'écriture est sérialisée
et transactionnelle afin que deux événements concurrents ne créent pas deux
successeurs du même hash ; la contrainte `UNIQUE` sur `prev_hash` applique la
même garantie au niveau de la base.

Le payload est minimisé et expurgé : aucun jeton Keso, secret de connecteur, clé maître
ou en-tête d'authentification n'y est stocké. Les succès, refus d'autorisation,
révocations et opérations d'administration sont audités. Un vérificateur
recalcule périodiquement toute la chaîne et signale les ruptures ; il ne les
répare pas silencieusement.

Un appel MCP exécuté écrit `mcp.tool_call` avec l'id du jeton comme acteur, le
`tool_id` immuable et seulement `{connectorId, ok, status}` comme payload. Un
chemin refusé, un connecteur absent, un dépassement de taille ou une erreur
réseau est enregistré avec `ok: false` et `status: 0`; aucun secret ni corps de
requête ou de réponse n'entre dans cet événement.

Les outils génériques de connecteur n'embarquent jamais de binaire ni plus de
256 Kio dans un résultat MCP. Un corps texte ou JSON sous ce seuil conserve le
contrat `{status, body}`. Sinon, le résultat ne contient que les métadonnées
(`contentType`, `contentLength`, `sha256`) et un téléchargement relatif et
absolu sans jeton dans l'URL. GET est rejoué tel quel ; pour une réponse issue
d'un POST, `download.method` vaut `POST` et le client doit renvoyer le même
corps JSON. Ce rejeu POST réexécute l'appel upstream : il n'est pas garanti
idempotent, peut entraîner une nouvelle facturation et produire un contenu ou
un SHA-256 différent. Les méthodes PATCH et DELETE ne fournissent aucun téléchargement,
afin de ne jamais réexécuter implicitement une mutation. `GET|POST
/stream/<connectorId>?path=<chemin>` exige un
Bearer `kes_` valide et le même scope `tool:connector.<id>.call`, revalide le
chemin avant tout réseau, puis transfère les octets sans buffer complet. Le
flux est interrompu au-delà de `maxBodyBytes`; les redirections ne sont jamais
suivies et restent soumises aux contrôles anti-SSRF. L'audit `proxy.stream` ne
conserve que méthode, chemin, statut et éventuel motif de refus, jamais le
secret ni le corps.

## Protection du dashboard

L'authentification du dashboard est sélectionnée explicitement par
`KESO_DASHBOARD_AUTH`. En l'absence de cette variable, le mode `deny` refuse
tout accès. Une valeur inconnue ou une configuration incomplète ne désactive
jamais le contrôle.

Le déploiement privé retenu (option A) utilise `proxy-trust` derrière Nginx
Proxy Manager et Authelia. Keso n'accepte une identité transmise par
`Remote-User` (ou, à défaut, `X-Forwarded-User`) que lorsque l'adresse source
TCP appartient exactement à `KESO_PROXY_TRUST_IPS` (IP ou CIDR) **et** que
`X-Keso-Proxy-Secret` correspond, en temps constant, au secret partagé
`KESO_PROXY_SHARED_SECRET` d'au moins 32 caractères. Nginx remplace cet en-tête
sur chaque requête ; il ne relaie jamais une valeur fournie par le client. Le
port Keso reste filtré pour n'être joignable que depuis le proxy de confiance.

Le provider optionnel `cloudflare-access` conserve le mode public futur :
l'origine n'accorde aucune confiance à un simple en-tête d'adresse
électronique. Elle valide le JWT Access signé en RS256, son émetteur, son
audience, ses bornes `nbf` et `exp`, puis normalise l'identité obtenue et la
compare exactement à `KESO_CF_ALLOWED_EMAILS`.

### Rôle `admin` : liste d'identités séparée, fail-closed

Tout utilisateur authentifié obtient une session (`dashboard:read`,
`tokens:manage`), mais le rôle `admin` n'est plus implicite : il est accordé
uniquement lorsque l'identité validée — l'e-mail du JWT pour
`cloudflare-access`, la valeur exacte du nom (`Remote-User` /
`X-Forwarded-User`, ex. le nom d'utilisateur Authelia) pour `proxy-trust` —
figure dans la liste des identités administrateur, normalisée en minuscules.
Cette liste est configurée par `KESO_DASHBOARD_ADMIN_EMAILS` (séparée par
virgules) ou, à chaud, par la clé `dashboardAdminEmails` de la table `config`
(clé DB `dashboard_admin_emails`). **Fail-closed** : liste absente ou vide =
aucun administrateur ; une entrée invalide (chaîne vide après trim, espace,
virgule, caractère de contrôle ou longueur supérieure à 254 caractères) est
refusée, jamais ignorée silencieusement — en proxy-trust comme en
cloudflare-access, via l'env, `PUT /api/config` et la ligne DB. Hors liste, la
session reçoit `roles: []`.

Les routes `/`, `/dashboard.js` et `/api/*` refusent toute requête sans identité
valide, y compris sur le réseau local. `/healthz` reste public. Les cookies éventuels sont `Secure`,
`HttpOnly` et `SameSite=Strict`; les mutations utilisent une protection CSRF.
Les réponses appliquent une politique CSP restrictive et ne mettent pas en
cache les pages contenant des données sensibles. La route `/mcp` conserve son
authentification par jeton Keso et n'hérite pas implicitement d'une identité
dashboard.

### Configuration dynamique du dashboard

`GET /api/config` et `PUT /api/config` sont réservés aux identités dashboard
portant le rôle `admin`, ou à un jeton Keso portant exactement le scope
`config:write`. Une absence d'identité reçoit `401`; une identité ou un jeton
valide sans ce droit reçoit `403`. Ce scope d'administration n'accorde aucun
droit MCP et n'est pas interprété par `/mcp`.

L'émission de `config:write` est réservée aux sessions `admin` : `POST
/api/tokens` et `PATCH /api/tokens/<id>` répondent `403 config_write_forbidden`
à toute session non admin dont les scopes demandés incluent `config:write`,
sans aucune modification, avec une entrée d'audit
`dashboard.token_creation_refused` / `dashboard.token_update_refused` portant la
raison `config_write_requires_admin` (aucun secret). Une session non admin
conserve `tokens:manage` pour les autres scopes ; un scope hors catalogue reste
`400`.

Un jeton dont les scopes stockés contiennent `config:write` est protégé contre
les mutations d'une session non admin. `PATCH /api/tokens/<id>`, `POST
/api/tokens/<id>/revoke` et `DELETE /api/tokens/<id>` répondent alors `403 {
"error": "admin_token_protected" }` avant toute écriture, y compris si le
`PATCH` cherche à retirer `config:write`. Le refus produit respectivement
`dashboard.token_update_refused`, `dashboard.token_revocation_refused` ou
`dashboard.token_deletion_refused`, avec la raison `admin_token_protected`.
Les sessions admin gardent la gestion complète de ces jetons et les sessions
non admin conservent la gestion des jetons sans `config:write`.

Le secret d'un service ne s'écrit que par `PUT /api/config` (`connectors`),
réservé aux admins et aux jetons `config:write`. L'ancienne route de bootstrap
d'un secret unique n'existe plus (`404`).

L'environnement constitue la configuration initiale. Les valeurs présentes
dans la table `config` la surchargent, après validation stricte : provider
dashboard connu (`deny`, `proxy-trust`, `cloudflare-access`), IP/CIDR du proxy,
liste d'identités administrateur (`dashboard_admin_emails`, tableau d'identités
valides — e-mail ou nom proxy-trust — normalisées en minuscules, vide autorisé),
origine CORS HTTPS exacte
sans joker, connecteurs, délais, tailles et limites de débit bornées. Les
`cloudflareAllowedEmails` sont normalisées en minuscules à l'écriture comme à
la lecture. Une surcharge persistée invalide le cache en mémoire ;
l'authentification, le proxy, CORS et les rate limiters consomment la nouvelle
configuration à la requête suivante, sans redémarrage. Une valeur DB illisible
ou incohérente provoque un refus, jamais un retour silencieux aux valeurs de
l'environnement.

`proxySharedSecret` et chaque `connectors[].auth.secret` sont chiffrés avec
AES-256-GCM avant toute écriture. L'AAD d'un connecteur est
`config:connector.<id>.secret` ; une nouvelle écriture,
même du même clair, produit un nouveau nonce et donc un ciphertext différent.
Les réponses remplacent tout secret configuré par `********` et acceptent ce
masque au `PUT` comme « valeur inchangée ». Les logs et l'audit ne contiennent
jamais les clairs. L'événement atomique `config.update` enregistre seulement la
liste des clés modifiées, avec l'identité authentifiée comme acteur et
`tool_id = NULL`.

La clé canonique `connectors` peut être vide ; aucun identifiant n'est imposé
et chaque identifiant est unique. Sans connecteur, le proxy n'a aucune
destination : tout appel est refusé (`connector_not_allowed`). Un identifiant est un slug
`[a-z0-9-]+`; l'hôte est une IP ou un nom DNS sans schéma, port ni chemin; le
port est compris entre 1 et 65535; chaque chemin commence par `/`; les délais et
tailles restent bornés. `auth.type` vaut strictement `bearer` ou `basic`; le
nom d'utilisateur Basic est obligatoire et ne peut contenir ni deux-points ni
caractère de contrôle. Les secrets vides et les caractères de contrôle sont
refusés, et un secret aléatoire long (au moins 32 caractères) est recommandé.
Le `PUT` rejette l'ensemble si une entrée est invalide.
À la lecture, une entrée invalide est ignorée et ne peut jamais devenir une
sortie réseau.

Reprise des premières versions : tant qu'aucune clé `connectors` n'est
enregistrée, les anciennes clés plates `gitea_*`, le secret `gitea_token` ou,
à défaut, les variables `KESO_GITEA_*` sont convertis en mémoire en un
connecteur ordinaire `gitea` (Bearer). Sans hôte, avec une valeur invalide ou
un secret indéchiffrable, aucun connecteur n'est créé (fermé). Le prochain
`PUT /api/config` persiste `connectors` ; ces valeurs ne sont alors plus lues,
ni acceptées en écriture. L'ancienne propriété `connectors[].secret` est relue
comme une authentification Bearer. Aucune migration de schéma SQL n'est
nécessaire.

## Gestion des erreurs et démarrage sûr

Les erreurs externes sont génériques et ne révèlent ni politiques, ni secrets,
ni corps de réponse distant non filtré. Les détails utiles restent dans les logs
structurés après redaction. Une configuration de sécurité absente ou invalide
fait échouer le démarrage du composant concerné ; elle ne désactive jamais le
contrôle correspondant.
