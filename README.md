# STARZ Supervision Centrale

Interface locale de supervision centrale pour les machines STARZ.

## Fonctionnement

Le programme `starz_hub_asus.py` démarre un serveur HTTP local sur le port
`8770`. Il collecte les informations des superviseurs M1 et M2 configurés,
affiche leur état dans une interface web et permet la gestion des plans
préparés lorsque les autorisations administrateur sont activées.

## Démarrage

Sous Windows, lancer :

```bat
DEMARRER_SUPERVISION_CENTRALE.bat
```

Puis ouvrir :

```text
http://127.0.0.1:8770
```

Le lanceur automatique `LANCEUR_STARZ_AUTO.ps1` peut être utilisé pour
démarrer la supervision centrale au bon moment, sans lancer un second
serveur sur le même port.

## Configuration

La configuration est lue depuis :

```text
%LOCALAPPDATA%\STARZ\supervision_centrale.json
```

Une autre configuration peut être indiquée avec la variable d'environnement
`STARZ_HUB_CONFIG`.

La configuration doit contenir les adresses privées HTTP des machines M1 et
M2 ainsi que leurs identifiants. Les modifications distantes restent
désactivées jusqu'à ce que chaque agent autorise explicitement
l'administration avec des identifiants distincts.

## Fichiers principaux

- `starz_hub_asus.py` : serveur HTTP et logique de supervision.
- `interface.html` : interface principale du tableau de bord.
- `gestion_complete.html` : interface de gestion complète.
- `DEMARRER_SUPERVISION_CENTRALE.bat` : lancement sous Windows.
- `LANCEUR_STARZ_AUTO.ps1` : lancement automatique contrôlé.
