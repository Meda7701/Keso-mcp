# Schéma de base de données

La migration initiale se trouve dans `db/migrations/0001_init.sql`, la
migration des rôles dans `db/migrations/0002_roles.sql`, le durcissement
append-only d'`audit_log` dans `db/migrations/0003_audit_append_only.sql` et
le droit de suppression contrôlée des jetons dans
`db/migrations/0004_api_tokens_delete.sql`.
Tous les horodatages sont stockés en `timestamptz` et produits par
PostgreSQL.

## `api_tokens`

| Colonne | Type | Rôle |
| --- | --- | --- |
| `id` | `bigint identity` | Identifiant interne, sans valeur d'authentification. |
| `name` | `text` | Libellé administratif du jeton. |
| `hash_sha256` | `bytea` | Empreinte SHA-256 binaire et unique du jeton complet. |
| `scopes` | `jsonb` | Tableau de `tool_id` immuables autorisés ; tableau vide par défaut. |
| `created_at` | `timestamptz` | Date de création. |
| `revoked_at` | `timestamptz` nullable | Date de révocation ; toute valeur rend le jeton inutilisable. |

Le jeton en clair n'est jamais persisté. La contrainte de taille garantit une
empreinte SHA-256 de 32 octets et la contrainte JSON impose un tableau pour les
scopes.

## `audit_log`

| Colonne | Type | Rôle |
| --- | --- | --- |
| `id` | `bigint identity` | Ordre local monotone des événements. |
| `prev_hash` | `bytea` nullable | Empreinte de l'entrée précédente ; `NULL` pour la genèse. |
| `hash` | `bytea` | Empreinte SHA-256 unique de cette entrée chaînée. |
| `actor` | `text` | Identité technique ou humaine à l'origine de l'action. |
| `action` | `text` | Type stable de l'événement. |
| `tool_id` | `text` nullable | Identifiant immuable de l'outil concerné. |
| `payload` | `jsonb` | Métadonnées structurées, expurgées de tout secret. |
| `ts` | `timestamptz` | Horodatage inclus dans le calcul du hash. |

Les empreintes sont contraintes à 32 octets. L'application doit sérialiser les
insertions, calculer le hash depuis une représentation canonique et utiliser un
rôle SQL sans droits de modification ou de suppression sur cette table. Les
index couvrent les recherches chronologiques et par outil.

La migration `0003_audit_append_only.sql` applique en outre une défense en
profondeur au niveau de la base elle-même : une contrainte `UNIQUE` nommée
`audit_log_prev_hash_unique` sur `prev_hash` (de sorte qu'une entrée ne peut
être référencée comme précédente qu'une seule fois ; les `NULL` de la genèse
ne sont pas concernés par une contrainte `UNIQUE` en PostgreSQL), un index
unique partiel `audit_log_single_genesis_idx` sur `prev_hash IS NULL` qui
garantit une seule entrée de genèse, et un trigger combiné
`BEFORE UPDATE OR DELETE` (`FOR EACH STATEMENT`) ainsi qu'un trigger
`BEFORE TRUNCATE` (`FOR EACH STATEMENT`) qui lèvent une exception. Tant que ces triggers sont
actifs, tout `UPDATE`, `DELETE` ou `TRUNCATE` direct sur `audit_log` est
rejeté, quel que soit le rôle qui tente l'opération. Cette garantie est
toutefois bornée aux opérations directes et conditionnée à l'activation des
triggers : en PostgreSQL, le propriétaire de la table peut exécuter
`ALTER TABLE audit_log DISABLE TRIGGER` ou `DROP TRIGGER`, de sorte que le
propriétaire et les superutilisateurs restent des acteurs d'administration de
confiance, hors du périmètre de cette garantie. La protection absolue ne vaut
donc que pour le rôle applicatif `keso_app` : la migration `0002_roles.sql`
lui retire tous les droits sur `audit_log` (`REVOKE ALL`) avant de ne lui
accorder que `SELECT` et `INSERT`, si bien que l'application ne peut de
toute façon ni modifier, ni supprimer, ni tronquer le journal.

## `config`

| Colonne | Type | Rôle |
| --- | --- | --- |
| `key` | `text` | Clé primaire stable de configuration. |
| `value` | `jsonb` | Valeur structurée. Les secrets y sont uniquement présents sous forme d'enveloppe chiffrée. |

`KESO_MASTER_KEY` reste exclusivement dans l'environnement. L'enveloppe du
secret d'un connecteur stocke le ciphertext, le nonce, le tag, l'algorithme et la version
de clé, jamais la clé maître.

## Rôles et privilèges

Les migrations `0002_roles.sql` et `0004_api_tokens_delete.sql` créent le
rôle applicatif `keso_app` (`NOLOGIN`) et lui accordent exactement :

| Table | Droits accordés | Droits refusés |
| --- | --- | --- |
| `audit_log` | `SELECT`, `INSERT` | `UPDATE`, `DELETE`, `TRUNCATE` (append-only appliqué en base) |
| `api_tokens` | `SELECT`, `INSERT`, `UPDATE` (révocation et scopes), `DELETE` (uniquement après révocation, contrôle applicatif) | — |
| `config` | `SELECT`, `INSERT`, `UPDATE` | `DELETE` |

Le rôle de connexion utilisé dans `DATABASE_URL` doit être membre de
`keso_app` (par exemple `GRANT keso_app TO keso;`, à exécuter une fois par
rôle de connexion, hors migrations). `keso_app` n'a pas le droit `CREATE`
sur le schéma `public` : il ne peut ni créer ni modifier de table. Les
séquences des colonnes `identity` sont en `USAGE, SELECT` pour permettre
les insertions.

## Application et retour arrière

La migration est transactionnelle. Elle crée uniquement de nouveaux objets et
peut donc être appliquée avant le code qui les utilise. Pour revenir en arrière
avant toute donnée réelle, supprimer les trois tables dans l'ordre
`audit_log`, `api_tokens`, `config` — la suppression d'`audit_log` emporte ses
triggers `audit_log_no_update_or_delete` et `audit_log_no_truncate` ainsi que
sa contrainte `audit_log_prev_hash_unique` et son index unique
`audit_log_single_genesis_idx` —, puis la
fonction `audit_log_append_only_guard()` et le rôle `keso_app` (migrations
`0004_api_tokens_delete.sql`, `0003_audit_append_only.sql` et
`0002_roles.sql`) ; en environnement
contenant des données, un retour arrière destructif exige une sauvegarde et une procédure dédiée.
