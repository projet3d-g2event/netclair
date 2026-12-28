# NetClair : plan

Nettoyeur Windows portable, écrit en Go : adwares, PUP et détournements de
navigateur. Même usage que ZHPCleaner (analyser, réparer, rapport, annuler), avec
mise à jour automatique des règles et du programme. Nom, code et règles propres :
rien n'est repris de ZHPCleaner.

## Principes

1. **Rien sans accord.** L'analyse ne modifie rien. L'utilisateur choisit quoi réparer.
2. **Tout est annulable.** Chaque action est sauvegardée avant d'être exécutée.
3. **Deux niveaux.** « Détecté » = règle vérifiée, coché d'office. « À vérifier » =
   heuristique, décoché, car souvent légitime (proxy d'entreprise, stratégies, etc.).
4. **Garde-fous dans le binaire.** Une règle erronée ne peut pas toucher à Windows.
5. **Mises à jour signées** (ML-DSA-87, résistant aux ordinateurs quantiques). Le serveur seul ne suffit pas à pousser du code.

## Zones analysées

| Zone | Réparation |
|---|---|
| Proxy et script PAC | désactivation |
| Fichier hosts | retrait de la ligne |
| DNS forcés sur une carte réseau | retour au DHCP |
| Démarrage (Run, RunOnce, 32 et 64 bits) | suppression de la valeur |
| Services, tâches planifiées | désactivation |
| Raccourcis de navigateurs | retrait de l'URL ou de l'option injectée |
| Stratégies Chrome, Edge, Brave, Firefox | suppression de la valeur |
| Extensions Chromium (règles et liste MalExt Sentry) | mise en quarantaine |
| prefs.js / user.js de Firefox | retrait de la ligne |
| Dossiers et clés de PUP connus | mise en quarantaine |
| Programmes installés connus | signalement seulement |
| Démarrage, services, tâches et téléchargements vus par Microsoft Defender | désactivation, ou signalement pour un téléchargement |

## Architecture

    cmd/netclair           programme (fenêtre + ligne de commande)
    cmd/netclair-release   clés, signature et préparation d'une version
    internal/sysapi        interfaces système (fichiers, registre, services…)
    internal/winsys        implémentation Windows
    internal/fake          système en mémoire : tests et mode démo
    internal/rules         règles, format et liste intégrée
    internal/scan          analyseurs
    internal/guard         limites codées en dur
    internal/repair        réparation, quarantaine, restauration
    internal/update        manifeste signé, règles, remplacement de l'exe
    internal/ui            interface locale (WebView2)

L'interface s'affiche dans une fenêtre WebView2, pas dans le navigateur : les
navigateurs doivent être fermés pendant la réparation.

## Mise à jour automatique

1. Au lancement, lecture de `latest.json` (signé).
2. Signature vérifiée avec la clé publique intégrée, puis taille et SHA-256 des fichiers.
3. Versions antérieures refusées.
4. Règles : remplacées à chaud.
5. Programme : test du nouvel exe, renommage de l'ancien, mise en place, relance.
   Retour arrière en cas d'échec.
6. Hors ligne : on continue avec les règles locales.

## Étapes

1. Moteur, garde-fous, quarantaine, avec tests sur système simulé
2. Couche Windows
3. Mise à jour et outil de publication
4. Interface et ligne de commande
5. Compilation Windows, CI sur machine Windows
6. Essai réel dans une VM Windows, puis publication
