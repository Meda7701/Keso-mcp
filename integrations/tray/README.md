# Keso Tray

Petite icône dans la zone de notification Windows qui sonde périodiquement
Keso et ses bridges, et change de couleur selon leur état.

| Couleur | Signification |
|---------|---------------|
| 🟢 vert | toutes les cibles actives répondent normalement (Blender fermé compte comme normal) |
| 🟠 orange | état dégradé : un bridge répond mais signale un problème (Home Assistant Core ou Supervisor non connecté, binaire FFmpeg/MLT manquant…), ou une cible **optionnelle** est en panne |
| 🔴 rouge | une cible **obligatoire** est injoignable ou en erreur (délai dépassé, HTTP 4xx/5xx, jeton refusé) |
| ⚪ gris | pas encore sondé |

Une panne n'est affichée (et notifiée) qu'après **2 échecs consécutifs** ; le
retour à la normale est immédiat. Une notification Windows discrète apparaît
uniquement lors d'un passage OK → panne et lors du retour.

## Cibles sondées

| type | requête | jeton | dégradé si |
|------|---------|-------|------------|
| `keso` | `GET /healthz` | aucun | réponse autre que `{"status":"ok"}` |
| `kdenlive` (Keso Video Bridge) | `GET /api/v1/status` | Bearer | `binaries.ffmpeg`, `ffprobe` ou `melt` à `false` |
| `home-assistant` (Keso HA Bridge) | `GET /api/v1/status` | Bearer | `core.connected` faux (HA injoignable côté bridge), ou Supervisor présent mais `supervisor.connected` faux |
| `blender` (Keso Bridge) | `GET /api/v1/status` | Bearer | jeton refusé ; **injoignable = « fermé », jamais rouge** |

## Installation (avec uv)

Python 3.11 ou plus récent, sous Windows.

```powershell
uv tool install .\integrations\tray      # installe la commande keso-tray
keso-tray                                # lance l'icône
```

Sans installation : `uv run --project integrations\tray keso-tray`.

Autres sous-commandes :

```powershell
keso-tray check              # sonde deux fois et affiche l'état dans la console
keso-tray --config C:\chemin\config.json
keso-tray --verbose          # journal détaillé
```

## Configuration

Au premier lancement, `%APPDATA%\keso-tray\config.json` est créé à partir de
[`keso_tray/config.example.json`](keso_tray/config.example.json). Éditez-le
(menu « Ouvrir le fichier de configuration ») puis relancez l'icône.

```json
{
  "interval": 30,
  "timeout": 5,
  "dashboard_url": "https://keso.example.com/",
  "targets": [
    { "name": "Keso", "type": "keso", "url": "https://keso.example.com" },
    { "name": "Video Bridge", "type": "kdenlive", "url": "http://10.0.0.20:8766",
      "token_env": "KESO_VIDEO_BRIDGE_TOKEN" },
    { "name": "Home Assistant", "type": "home-assistant", "url": "http://10.0.0.30:8767",
      "token_env": "KESO_HA_BRIDGE_TOKEN" },
    { "name": "Blender", "type": "blender", "url": "http://127.0.0.1:8765",
      "token_env": "KESO_BLENDER_BRIDGE_TOKEN", "required": false }
  ]
}
```

| clé | défaut | rôle |
|-----|--------|------|
| `interval` | 30 | secondes entre deux sondages (minimum 5) |
| `timeout` | 5 | délai maximal d'une requête, en secondes |
| `dashboard_url` | — | URL ouverte par « Ouvrir le dashboard Keso » |
| `targets[].name` | — | nom affiché, unique |
| `targets[].type` | — | `keso`, `kdenlive`, `home-assistant` ou `blender` |
| `targets[].url` | — | adresse de base du service (sans `/api/v1`) |
| `targets[].token` | — | jeton Bearer en clair (déconseillé, préférez `token_env`) |
| `targets[].token_env` | — | nom d'une variable d'environnement contenant le jeton |
| `targets[].required` | `true` (`false` pour `blender`) | une cible optionnelle en panne donne orange, pas rouge |
| `targets[].enabled` | `true` | `false` pour ne pas sonder la cible |

Ports par défaut des bridges : Blender 8765, Video Bridge 8766, HA Bridge 8767.

## Menu

Clic droit sur l'icône : une ligne par cible (état, détail, heure du dernier
succès), « Actualiser maintenant » (aussi au clic gauche), « Ouvrir le
dashboard Keso », « Ouvrir le fichier de configuration », « Quitter ».
L'infobulle résume l'état global.

## Démarrage avec Windows

```powershell
keso-tray install-startup     # raccourci dans le dossier Démarrage de l'utilisateur
keso-tray uninstall-startup
```

Aucun droit administrateur n'est nécessaire. Le raccourci lance
`pythonw -m keso_tray` avec l'interpréteur de l'installation (pas de fenêtre
console).

## Sécurité des jetons

- Aucun jeton n'est versionné : l'exemple ne contient que `token_env`.
- Préférez les variables d'environnement utilisateur (`setx KESO_HA_BRIDGE_TOKEN "…"`,
  puis relancez la session) à un jeton en clair dans le fichier.
- Si `config.json` est lisible par d'autres comptes (Everyone, Users…), un
  avertissement est écrit au journal et dans la console.
- Les jetons n'apparaissent jamais dans le journal, l'infobulle, le menu ni
  les notifications ; seul le bridge reçoit l'en-tête `Authorization`. Keso
  `/healthz` est sondé sans jeton.
- Journal : `%APPDATA%\keso-tray\keso-tray.log` (rotation, 3 × 512 Kio).

## Home Assistant : réseau autorisé

Le bridge Home Assistant n'accepte que les adresses listées dans son option
`allowed_networks`. Ajoutez-y l'IP du PC (ou son sous-réseau), et si le PC et
Home Assistant sont sur des VLAN différents, ouvrez le flux TCP vers le port
du bridge (8767 par défaut) dans le pare-feu. Sinon la cible passe en rouge
avec « HTTP 403 ». Même remarque pour les `allowed_networks` du Video Bridge.

## Tests

La logique (sonde, agrégation, anti-rebond, configuration, absence de fuite de
jeton) est testée sans affichage, contre un faux serveur HTTP local :

```powershell
uv run --python 3.12 --with pystray --with Pillow python -m unittest discover -s integrations/tray/tests
```

L'interface pystray (`keso_tray/app.py`) n'est pas couverte par les tests
automatisés.

## Licence

GPL-3.0-or-later, comme les autres bridges.
