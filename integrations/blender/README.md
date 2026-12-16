# Keso Bridge pour Blender

Blender n'a pas d'API web : il se pilote en Python, de l'intérieur. **Keso
Bridge** est une extension Blender qui lui en donne une. Elle ouvre un petit
serveur HTTP protégé par jeton et publie sa description à `/openapi.json`.
Keso la trouve tout seul et transforme chaque opération en outil MCP :
`blender.create_object`, `blender.render_image`, etc.

```
agent IA ──MCP──▶ Keso ──HTTP + jeton──▶ Keso Bridge (dans Blender)
```

L'extension n'a aucune dépendance (Python standard de Blender), fonctionne à
partir de Blender 4.2 et a été testée sur Blender 5.2.

## Opérations

| Outil | Rôle |
|---|---|
| `get_status`, `get_capabilities` | état de Blender ; valeurs permises (formes, formats, modificateurs, unités) |
| `get_scene`, `update_scene` | lire la scène ; images, fps, résolution, moteur de rendu, caméra active, couleur du fond |
| `list_objects`, `get_object` | lister et lire les objets |
| `create_object` | cube, sphères, cylindre, cône, tore, plan, singe, vide, caméra, lumières, texte |
| `update_object`, `duplicate_object`, `delete_object` | position, rotation (degrés), échelle, nom, parent, visibilité, texte |
| `set_material`, `list_materials` | couleur, métal, rugosité, émission, transparence |
| `add_modifier`, `remove_modifier` | tout modificateur Blender, réglages par nom de propriété |
| `insert_keyframe` | animation de la position, de la rotation ou de l'échelle |
| `render_image` | rendu PNG dans le dossier de travail, image renvoyée en base64 si demandé |
| `save_file`, `open_file`, `list_files` | fichiers `.blend` du dossier de travail |
| `export_scene`, `import_file` | glTF/GLB, OBJ, FBX, STL, USD |
| `execute_python` | code Python libre, **absent tant qu'il n'est pas activé** |

Chaque modification reçue crée une étape d'annulation : Ctrl+Z fonctionne
dans Blender.

## Accès complet à Blender

Les opérations ci-dessus couvrent l'usage courant. Pour tout le reste
(géométrie, nœuds de matériaux, Geometry Nodes, sculpture, physique,
compositing…), cochez **Autoriser l'exécution de Python** dans les préférences
de l'extension. L'outil `execute_python` apparaît alors dans Keso : l'agent
envoie du code Python, exécuté sur le fil principal de Blender, avec toute
l'API `bpy`.

- Le code dispose de `bpy`, `C` (`bpy.context`), `D` (`bpy.data`), `bmesh`,
  `mathutils` et `override`.
- La valeur affectée à `result` est renvoyée en JSON, et tout ce qui est
  affiché par `print()` est renvoyé dans `stdout`. En cas d'exception, la
  réponse contient `ok: false` et la trace.
- Les opérateurs liés à un éditeur échouent hors de l'interface (« context is
  incorrect »). Appelez-les dans `with override():` (vue 3D par défaut, ou
  `override("NODE_EDITOR")`, etc.) :

  ```python
  with override():
      bpy.ops.mesh.primitive_cube_add(size=1)
      bpy.ops.object.shade_smooth()
  result = C.active_object.name
  ```

- `get_capabilities` renvoie ce mode d'emploi aux agents. Keso ne leur
  transmet pas les descriptions de l'OpenAPI.

Après avoir coché ou décoché la case, relancez la recherche des opérations dans
Keso, cochez `execute_python` et accordez son droit au jeton. Cet outil donne
aussi accès à la machine qui exécute Blender (fichiers, réseau, programmes) :
réservez-le à un jeton Keso dédié et gardez la liste d'adresses autorisées
réduite au serveur Keso.

## Sécurité

- **Jeton obligatoire** à chaque requête (`Authorization: Bearer …`), 32
  caractères au moins, comparé en temps constant.
- **Adresses autorisées** : seules les IP ou réseaux listés peuvent parler au
  module (par défaut, cette machine seulement).
- **Écoute locale par défaut** (`127.0.0.1`). L'ouverture au réseau est un
  choix explicite.
- **Dossier de travail unique** : rendus, exports, imports et `.blend` ne
  sortent jamais de ce dossier ; les noms de fichiers sont simples, sans
  chemin.
- **Pas de code libre par défaut** : `execute_python` n'est publié et
  n'accepte d'appel que si la case est cochée. Il donne alors un accès complet
  à la machine. Les fichiers `.blend` sont ouverts sans exécuter leurs scripts.
- **TLS facultatif** : un certificat et sa clé suffisent pour passer en HTTPS.
- Requêtes limitées à 1 Mo, travail Blender exécuté sur son fil principal, comme
  l'exige l'API Python de Blender.

À ne pas confondre avec l'extension **MCP** officielle de Blender Lab : elle
attend du code Python sur une socket sans authentification, que Keso ne sait
pas utiliser et qui ne doit pas être exposée au réseau. Les deux peuvent être
installées ensemble.

## Installation

1. Construisez le paquet (ou prenez-le dans les versions publiées) :

   ```sh
   blender --command extension build \
     --source-dir integrations/blender/keso_bridge --output-dir dist
   ```

2. Dans Blender : **Édition → Préférences → Extensions → ⌄ → Installer depuis
   le disque**, choisissez `keso_bridge-1.1.0.zip`.
3. Dans les préférences de l'extension, cliquez sur **Démarrer**. Un jeton est
   généré au premier démarrage. Cochez **Démarrer avec Blender** pour ne plus
   y penser.

## Cas de figure

### Keso et Blender sur la même machine

Rien à changer : adresse d'écoute `127.0.0.1`, adresses autorisées
`127.0.0.1, ::1`. Dans Keso, l'hôte du connecteur est `127.0.0.1`.

### Keso sur un serveur, Blender sur votre poste

1. Adresse d'écoute : `0.0.0.0`.
2. Adresses autorisées : l'IP du serveur Keso (par exemple `10.0.0.31`), et
   rien d'autre.
3. Ouvrez le port dans le pare-feu du poste, pour cette seule adresse. Sous
   Windows, en PowerShell administrateur :

   ```powershell
   New-NetFirewallRule -DisplayName "Keso Bridge (Blender)" -Direction Inbound `
     -Protocol TCP -LocalPort 8765 -RemoteAddress 10.0.0.31 -Action Allow -Profile Private
   ```

   Sous Linux : `sudo ufw allow from 10.0.0.31 to any port 8765 proto tcp`.
4. Si le poste et le serveur sont sur deux réseaux différents (VLAN), le
   routeur doit aussi laisser passer le serveur Keso vers le port 8765 du poste.
5. Dans Keso, l'hôte du connecteur est l'IP du poste. Une IP fixe (bail DHCP
   réservé) évite de devoir corriger le connecteur.

### Blender sur une machine de rendu, sans écran

```sh
export KESO_BRIDGE_TOKEN="$(openssl rand -base64 32)"
blender -b scene.blend --command keso_bridge \
  --host 0.0.0.0 --port 8765 --allow 10.0.0.31 --workdir /srv/keso-blender
```

Options : `--allow` (IP ou CIDR, séparés par des virgules), `--workdir`,
`--allow-python`, `--tls-cert` et `--tls-key`. Le jeton se passe uniquement par
la variable `KESO_BRIDGE_TOKEN`, jamais en argument. En service systemd, placez-le
dans un `EnvironmentFile` lisible par le seul compte du service.

### Accès à distance hors du réseau local

Passez par un VPN (WireGuard, Tailscale…) plutôt que d'exposer le port sur
Internet, et gardez la liste d'adresses autorisées réduite à Keso. Sinon,
activez TLS.

## Ajouter le connecteur dans Keso

Le bouton **Copier les réglages du connecteur Keso** des préférences copie ces
valeurs (sans le jeton) :

| Champ Keso | Valeur |
|---|---|
| Identifiant | `blender` |
| Schéma | `http` (`https` avec TLS) |
| Hôte, port | IP de la machine Blender, `8765` |
| Chemins autorisés | `/openapi.json` et `/api/v1/` |
| Authentification | Bearer token : le jeton du module (bouton **Copier le jeton**) |
| Délai | `600000` ms, pour les rendus longs |

Enregistrez avec la recherche OpenAPI cochée : Keso trouve les 21 opérations.
Cochez celles à publier, puis accordez leurs droits au jeton du client MCP dans
**Jetons**. Après avoir activé ou désactivé Python, relancez la recherche.

## Tests

Le test de bout en bout démarre le serveur dans un vrai Blender sans interface
et vérifie chaque opération par HTTP, les refus de sécurité et l'exécution sur
le fil principal avec des requêtes parallèles :

```sh
blender -b --factory-startup --python-exit-code 1 \
  --python integrations/blender/tests/run_tests.py
```

## Licence

GPL-3.0-or-later, comme tout module qui utilise l'API Python de Blender.
