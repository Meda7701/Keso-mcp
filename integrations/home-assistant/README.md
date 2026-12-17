# Keso HA Maintenance Bridge pour Home Assistant

Home Assistant ne publie pas de description OpenAPI native et répartit son
administration entre l'API REST Core, l'API WebSocket RFC 6455, les fichiers
`/config` et l'API Supervisor de Home Assistant OS (HAOS). **Keso HA
Maintenance Bridge** regroupe ces interfaces derrière un petit serveur HTTP
protégé par jeton et publie sa description OpenAPI 3.0.3 à `/openapi.json`.
Keso la trouve tout seul et transforme chaque opération en outil MCP typé :
`homeassistant.get_system_health`, `homeassistant.audit_entities`,
`homeassistant.write_config_file`, etc.

```
agent IA ──MCP──▶ Keso ──HTTP + Bearer──▶ Keso HA Maintenance Bridge
```

Le module n'a **aucune dépendance externe** (bibliothèque standard de Python
3.11 ou plus uniquement, client WebSocket RFC 6455 inclus) et fonctionne aussi
bien en **module complémentaire local HAOS** qu'en **mode autonome** (Docker ou
Linux hors HAOS). La description OpenAPI est aussi fournie dans
[`openapi.json`](openapi.json) (générée par `--dump-openapi`).

## Opérations (39)

| Thème | Outil | Rôle |
|---|---|---|
| État & santé | `get_status` | état du bridge, mode (`haos_addon` ou `standalone`), disponibilité de `/config` et connexion Core / Supervisor |
| | `get_capabilities` | fonctionnalités actives, domaines rechargeables, extensions et chemins protégés, contrat de rollback et workflow recommandé |
| | `get_system_health` | synthèse santé Core, Supervisor (`supervisor`, `core`, `os`, `host`, `resolution`), intégrations en erreur et entités `unavailable` / `unknown` |
| | `get_error_log` | lecture et filtrage du journal Core (add-on HAOS : Supervisor `GET /core/logs`, en-tête `Range`; autonome : `/api/error_log`) (`tail_lines` ≤ 500, `level`, `search`, plafonné à 128 Kio) |
| Diagnostic & traces | `list_repairs` | lister les problèmes ouverts dans Home Assistant Repairs |
| | `list_integrations` | lister les entrées de configuration et leur état (`domain`, `only_errors`) |
| | `reload_integration` | recharger à chaud une entrée d'intégration par `entry_id` |
| | `audit_entities` | auditer les entités `unavailable` (défaut), `unknown`, `disabled`, `orphaned` ou `all` (`domain`, `area_id`, `search`, `limit` ≤ 200) |
| | `get_entity_details` | état courant, entrée du registre d'entités, appareil associé et pièce effective d'une entité (`entity_id`) |
| | `list_traces` | lister les traces d'exécution d'automatisations ou de scripts (`domain`, `item_id`) |
| | `get_trace` | lire le détail d'une exécution (`domain`, `item_id`, `run_id`) |
| Fichiers `/config` & validation avec rollback auto | `list_config_files` | lister les fichiers accessibles dans `/config` (`subdir`) avec taille, date et indicateur `writable` |
| | `read_config_file` | lire un fichier dans `/config` paginé par lignes (`path`, `start_line`, `max_lines` ≤ 1000) |
| | `list_secret_keys` | lister uniquement les noms de clés top-level de `secrets.yaml`, sans jamais exposer leurs valeurs |
| | `write_config_file` | écrire atomiquement un fichier UTF-8 (≤ 512 Kio) avec sauvegarde `.keso_backups`, validation `check_config` (défaut sur YAML) et rollback automatique si invalide |
| | `list_config_backups` | lister les sauvegardes locales créées dans `.keso_backups` (empreinte SHA-256, taille, date, chemin) |
| | `restore_config_backup` | restaurer une sauvegarde depuis `.keso_backups` (`backup_name`) avec validation `check_config` et rollback automatique si invalide |
| | `check_config` | vérifier la validité de la configuration Home Assistant Core |
| | `reload_domain` | recharger à chaud un domaine YAML (`automation`, `script`, `scene`, `template`, `group`, `input_*`, `timer`, `counter`, `person`, `zone`, `core_config`) |
| | `restart_core` | redémarrer Home Assistant Core après validation préalable (`check_first`, `true` par défaut) |
| Automatisations, scripts, registres, Lovelace & templates | `get_automation_config` | lire la configuration brute d'une automatisation (`automation_id`) |
| | `save_automation_config` | créer ou mettre à jour une automatisation (`config`, rechargement optionnel `reload`) |
| | `delete_automation_config` | supprimer une automatisation (`automation_id`) |
| | `get_script_config` | lire la configuration brute d'un script (`script_id`) |
| | `save_script_config` | créer ou mettre à jour un script (`config`, rechargement optionnel `reload`) |
| | `delete_script_config` | supprimer un script (`script_id`) |
| | `list_registries` | lister un registre Home Assistant (`kind` : `areas`, `devices`, `floors`, `labels` ; filtres `search`, `area_id`, `limit` ≤ 1000) |
| | `manage_area` | créer, modifier ou supprimer une pièce (`action` : `create`, `update`, `delete` ; `area_id`, `name`, `floor_id`, `icon`, `aliases`) |
| | `update_entity_registry` | renommer, assigner une pièce ou des labels, réactiver/masquer ou supprimer une entrée du registre d'entités (`action` : `update`, `remove`) |
| | `list_dashboards` | lister les tableaux de bord Lovelace |
| | `get_dashboard_config` | lire la configuration d'un tableau de bord Lovelace (`url_path`, ou défaut si omis) |
| | `save_dashboard_config` | sauvegarder la configuration d'un tableau de bord Lovelace (`config`, `url_path`) |
| | `render_template` | évaluer un template Jinja2 via Home Assistant Core (`template`) |
| Exploitation HAOS / Supervisor | `list_backups` | lister les sauvegardes Supervisor HAOS |
| | `create_backup` | créer une sauvegarde Supervisor complète (`full`) ou partielle (`partial` : `homeassistant`, `folders`, `addons`, `name`) |
| | `list_updates` | lister les mises à jour disponibles (Supervisor, Core, OS, add-ons) |
| | `list_addons` | lister les add-ons installés dans Supervisor |
| | `get_addon_logs` | lire les dernières lignes du journal d'un add-on Supervisor (`slug`, `tail_lines` ≤ 500) |
| | `addon_action` | démarrer, arrêter, redémarrer ou recharger un add-on Supervisor (`start`, `stop`, `restart`, `reload`) |

`get_capabilities` renvoie le mode d'emploi et le workflow recommandé aux
agents (Keso ne leur transmet pas les descriptions de l'OpenAPI). En mode
autonome hors HAOS, les 6 opérations Supervisor répondent HTTP `501`
(`supervisor_unavailable`) tandis que les 33 autres opérations restent
utilisables.

## Sécurité

- **Jeton Bearer obligatoire** à chaque requête (`Authorization: Bearer …`),
  d'au moins **32 caractères**, comparé en temps constant (`hmac.compare_digest`).
  Le jeton provient uniquement de `/data/options.json` (HAOS) ou de la variable
  `KESO_HA_BRIDGE_TOKEN`, jamais d'un argument en ligne de commande.
- **Adresses autorisées** (`allowed_networks` / `--allow` /
  `KESO_HA_ALLOWED_NETWORKS`) : seules les IP ou plages CIDR listées peuvent
  interroger le bridge (`127.0.0.1, ::1` par défaut). En ligne de commande, le
  serveur écoute sur `127.0.0.1` par défaut.
- **Interrupteurs de mutation désactivés par défaut (`false`)** :
  - `allow_config_write` (`--allow-config-write` / `--no-config-write`) contrôle
    toute écriture dans `/config`, les sauvegardes/restaurations locales, ainsi
    que les modifications d'automatisations, scripts, registres et tableaux de
    bord Lovelace ;
  - `allow_supervisor_actions` (`--allow-supervisor-actions` /
    `--no-supervisor-actions`) contrôle la création de sauvegardes Supervisor et
    les actions sur les add-ons (`restart_core` exige au moins l'un des deux
    interrupteurs et exécute `check_config` avant de redémarrer).
- **Confinement strict dans `/config`** : seuls les chemins relatifs POSIX
  sont acceptés ; les traversées (`..`), les liens symboliques et jonctions
  sortant de `/config` sont rejetés. Lecture limitée à `.yaml`, `.yml`, `.json`,
  `.jinja`, `.txt`, `.md` et `.log` ; écriture limitée à 512 Kio et interdite
  sur `.log` (lecture seule).
- **Blocage en dur des chemins sensibles** (`403 forbidden_path`, masqués aussi
  dans `list_config_files`) : `secrets.yaml`, `secrets.yml`, `.storage/*`,
  `.cloud/*`, `.git/*`, `.keso_backups/*`, `deps/*`, `tts/*`, clés/certificats
  (`*.pem`, `*.key`, `*.pfx`, `*.p12`, `*.crt`, `*.der`) et bases de données
  (`*.db*`, `*.sqlite*`).
- **`list_secret_keys` sans valeurs** : retourne uniquement les noms des clés de
  premier niveau présentes dans `secrets.yaml` afin de référencer `!secret <nom>`
  sans jamais exposer aucune valeur secrète.
- **Sauvegardes `.keso_backups` et validation avec rollback automatique** :
  toute modification d'un fichier existant écrit d'abord une sauvegarde horodatée
  (avec empreinte SHA-256 et rotation sur 30 entrées) dans `.keso_backups/`,
  effectue une écriture atomique, puis lance `check_config` (automatique sur
  `.yaml`/`.yml` ou avec `validate_after_write: true`). Si la configuration est
  invalide (ou si `check_config` échoue), le bridge restaure automatiquement le
  fichier précédent (ou supprime le fichier nouvellement créé) et retourne
  `ok: false`, `rolled_back: true` et les erreurs Home Assistant. Le même
  mécanisme protège `restore_config_backup`.
- **Refus d'auto-arrêt de l'add-on** : `addon_action` rejette systématiquement
  `action: "stop"` sur ses propres identifiants (`self`, `keso_ha_bridge`,
  `local_keso_ha_bridge`, `*_keso_ha_bridge` → `403 self_stop_forbidden`).
- **Durcissement HTTP et TLS** : requêtes limitées à 1 Mio (rejet de
  `Transfer-Encoding`), réponses Home Assistant plafonnées à 16 Mio, corps JSON
  validés sans propriétés supplémentaires (`additionalProperties: false`), et
  TLS 1.2+ facultatif (`--tls-cert` et `--tls-key`).

## Installation sur Home Assistant OS

### Depuis GitHub

1. Dans **Paramètres → Modules complémentaires → Boutique → ⋮ → Dépôts**, collez
   l’URL Git `https://github.com/Meda7701/Keso-mcp` et cliquez sur **Ajouter**.
   Vous pouvez aussi ouvrir [Ajouter le dépôt avec My Home Assistant](https://my.home-assistant.io/redirect/supervisor_addon_repository/?repository_url=https%3A%2F%2Fgithub.com%2FMeda7701%2FKeso-mcp)
   dans votre navigateur et confirmer l’ajout sur votre instance.
2. Dans la boutique, ouvrez **Keso HA Maintenance Bridge** sous **Keso Home Assistant Add-ons**
   et cliquez sur **Installer**. HAOS construit le module sur la machine à partir du Dockerfile.
3. Passez à [Configurer et démarrer](#configurer-et-démarrer).

### Depuis une copie locale

Procédure pour une machine dédiée Home Assistant OS (par exemple `10.0.101.3`) :

1. **Copier le module complémentaire sur la machine HAOS** :
   Copiez le contenu de `integrations/home-assistant` dans `/addons/keso_ha_bridge`
   sur la machine HAOS :
   - via le partage **Samba** : `\\10.0.101.3\addons\keso_ha_bridge` ;
   - ou via **Terminal & SSH** :

     ```sh
     scp -r integrations/home-assistant/* root@10.0.101.3:/addons/keso_ha_bridge/
     ```

2. **Installer l'add-on local dans Home Assistant** :
   Ouvrez **Paramètres → Modules complémentaires → Boutique des modules
   complémentaires → ⋮ → Rechercher des mises à jour**, puis installez **Keso HA
   Maintenance Bridge** dans la section **Modules complémentaires locaux**.

### Configurer et démarrer

   Dans l'onglet **Configuration** de l'add-on, renseignez :
   - `token` : un jeton aléatoire d'au moins 32 caractères (`openssl rand -base64 32`) ;
   - `allowed_networks` : l'adresse IP du serveur Keso uniquement (par exemple `10.0.0.31`) ;
   - `allow_config_write` : `false` pour un usage en diagnostic seul, ou `true` pour autoriser la maintenance YAML, des registres et des tableaux de bord ;
   - `allow_supervisor_actions` : `false` ou `true` pour autoriser la création de sauvegardes Supervisor et la gestion des add-ons.

   Enregistrez, puis dans l'onglet **Infos**, activez **Démarrer au lancement** et
   cliquez sur **Démarrer**. Supervisor fournit automatiquement `SUPERVISOR_TOKEN`
   et monte le dossier `/homeassistant` en lecture/écriture.

## Mode autonome (Docker / Linux hors HAOS)

Hors HAOS (Home Assistant Container ou Core sous Linux / Docker), lancez le
bridge directement avec Python 3.11+ et un jeton d'accès longue durée Home
Assistant :

```sh
export KESO_HA_BRIDGE_TOKEN="$(openssl rand -base64 32)"
export KESO_HA_TOKEN="<jeton-longue-duree-home-assistant>"

python3 -m keso_ha_bridge \
  --host 0.0.0.0 \
  --port 8767 \
  --ha-url http://127.0.0.1:8123 \
  --config-dir /srv/homeassistant/config \
  --allow 10.0.0.31 \
  --allow-config-write
```

Options utiles : `--no-config-write`, `--tls-cert`, `--tls-key`,
`--dump-openapi` (pour exporter le schéma OpenAPI sans démarrage réseau) ainsi
que les variables `KESO_HA_URL`, `KESO_HA_CONFIG_DIR` et
`KESO_HA_ALLOWED_NETWORKS`. Les variables de secrets ne se passent jamais en
argument de ligne de commande.

## Ouverture réseau inter-VLAN

Si Keso (`10.0.0.31`) et Home Assistant (`10.0.101.3`, bail DHCP réservé
recommandé) sont sur des VLAN distincts, ajoutez sur le routeur / pare-feu
inter-VLAN (par exemple **pfSense**) une règle unique autorisant uniquement le
serveur Keso vers le port `8767/tcp` de Home Assistant :

| Champ pare-feu | Valeur |
|---|---|
| Action | `Pass` |
| Protocole | `TCP` |
| Source | `10.0.0.31` (serveur Keso uniquement) |
| Destination | `10.0.101.3` (machine Home Assistant) |
| Port de destination | `8767` |

N'ouvrez aucun flux retour depuis le VLAN domotique vers le VLAN serveurs, ni
d'autres adresses vers le port `8767`. En mode autonome sous Linux, restreignez
également le pare-feu local :

```sh
sudo ufw allow from 10.0.0.31 to any port 8767 proto tcp
```

## Ajouter le connecteur dans Keso

Dans le dashboard de Keso (`https://keso.example.com`), créez le connecteur dans
**Connecteurs → Ajouter un connecteur** :

| Champ Keso | Valeur |
|---|---|
| Identifiant | `homeassistant` |
| Schéma | `http` (`https` avec TLS) |
| Hôte, port | `10.0.101.3`, `8767` |
| Chemins autorisés | `/openapi.json` et `/api/v1/` |
| Authentification | Bearer token : la valeur de `token` / `KESO_HA_BRIDGE_TOKEN` |
| Délai | `60000` ms |

Enregistrez avec la recherche OpenAPI cochée : Keso découvre les 39 opérations.

### Profils de jetons Keso recommandés

Plutôt que d'accorder `homeassistant.call` ou l'ensemble des outils à tous les
agents, créez deux profils distincts dans **Jetons → Profils** :

- **`ha-diagnostic`** (lecture, audit et vérification uniquement — 25 outils) :
  `get_status`, `get_capabilities`, `get_system_health`, `get_error_log`,
  `list_repairs`, `list_integrations`, `audit_entities`, `get_entity_details`,
  `list_traces`, `get_trace`, `list_config_files`, `read_config_file`,
  `list_secret_keys`, `list_config_backups`, `check_config`,
  `get_automation_config`, `get_script_config`, `list_registries`,
  `list_dashboards`, `get_dashboard_config`, `render_template`, `list_backups`,
  `list_updates`, `list_addons`, `get_addon_logs`.
- **`ha-maintenance`** (tous les outils de `ha-diagnostic` + les 14 opérations de
  modification et d'exploitation) :
  `reload_integration`, `write_config_file`, `restore_config_backup`,
  `reload_domain`, `restart_core`, `save_automation_config`,
  `delete_automation_config`, `save_script_config`, `delete_script_config`,
  `manage_area`, `update_entity_registry`, `save_dashboard_config`,
  `create_backup`, `addon_action`.

Attribuez `ha-diagnostic` aux agents d'audit et de supervision, et réservez
`ha-maintenance` aux agents explicitement autorisés à modifier la configuration
YAML, recharger les domaines, déclencher une sauvegarde Supervisor ou redémarrer
Home Assistant Core.

## Tests

Les tests unitaires et de bout en bout Python n'ont pas besoin d'une instance
Home Assistant active : ils utilisent des serveurs HTTP, WebSocket RFC 6455 et
Supervisor locaux simulés. La suite TypeScript vérifie en plus le parsing OpenAPI
et la génération des 39 outils MCP dans Keso.

```sh
uv run --python 3.12 python -m unittest discover -s integrations/home-assistant/tests -v
npm test
```

## Mise à jour 0.1.2

Sur HAOS, `GET /core/logs` répondait 400 « Invalid content type requested » : le Supervisor compare l'en-tête `Accept` à l'identique et le bridge envoyait `text/plain, application/json`. Les lectures texte envoient désormais exactement `Accept: text/plain`. Pour mettre à jour : recharger la boutique d'applications, mettre à jour l'add-on vers 0.1.2 puis le redémarrer.

## Mise à jour 0.1.1

`get_error_log` utilisait `/api/error_log`, qui répond 404 sur HAOS 2026.12 (`ha_not_found`). En mode add-on, le bridge lit désormais le journal texte du Supervisor (`GET /core/logs`, `Range: entries=:-500:`), en lecture seule ; le mode autonome garde `/api/error_log`. Format MCP, filtres et limites inchangés. Pour mettre à jour : recharger la boutique d'applications, mettre à jour l'add-on vers 0.1.1 puis le redémarrer.

## Licence

GPL-3.0-or-later.
