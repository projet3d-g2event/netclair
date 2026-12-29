# NetClair

Nettoyeur Windows portable contre les adwares, PUP et détournements de navigateur.
Il met à jour ses règles et son propre programme à chaque lancement.

Projet indépendant, sans lien avec ZHPCleaner ni son auteur.

> **État : version jeune.** L'analyse, le registre, les fichiers et la mise à jour sont
> testés automatiquement sur une machine Windows. La fenêtre et une réparation complète
> sur un PC réellement infecté ne l'ont pas encore été. Faites le premier essai dans une
> machine virtuelle, en analyse seule.

## Utilisation

Téléchargez la [dernière version](https://github.com/projet3d-g2event/netclair/releases/latest).

Lancez `NetClair-windows-amd64.exe` (PC Intel ou AMD) ou `NetClair-windows-arm64.exe`.
Windows 10 ou 11, droits d'administrateur et WebView2 (fourni avec Windows 11).

1. **Analyser** : ne modifie rien.
2. **Choisir** : « Détecté » est coché, « À vérifier » ne l'est pas, car souvent légitime.
3. **Réparer** : navigateurs fermés.
4. **Quarantaine** : annule tout ou partie d'une réparation.

En ligne de commande, dans un terminal ouvert en administrateur : `NetClair help`.
Aperçu sans risque sur une machine imaginaire : `NetClair demo`.

Le programme n'est pas signé par un certificat Windows : SmartScreen ou un antivirus
peuvent afficher un avertissement.

Au premier lancement, NetClair ajoute son raccourci sur le bureau. Si vous le supprimez, il
ne revient pas, sauf si vous déplacez le programme.

## Sources de détection

- **Règles NetClair** : des familles documentées, dont les clés de registre et dossiers
  viennent de guides publics (Trend Micro, Spybot, BleepingComputer, MalwareTips), cités
  dans `internal/rules/default.json`. Seules les règles vérifiées sont cochées d'office.
- **[MalExt Sentry](https://github.com/toborrm9/malicious_extension_sentry)** : plus de
  6 000 extensions Chrome et Edge retirées pour publicité, espionnage, détournement de
  recherche ou logiciel malveillant. Toujours « À vérifier », car la liste peut contenir
  des erreurs.
- **Microsoft Defender**, s'il est actif sur le PC : NetClair lui demande son avis sur les
  programmes lancés au démarrage, les services, les tâches planifiées et les
  programmes des dossiers Téléchargements, temporaires, AppData et ProgramData (jusqu'à
  trois sous-dossiers, les plus récents d'abord). Defender répond sans rien supprimer. Il ne
  signale les programmes indésirables (PUA) que si cette protection est activée ou en mode
  audit dans ses réglages ; NetClair ne les modifie pas.
  Un tel fichier signalé peut être neutralisé : NetClair le renomme sur place, en
  `.quarantaine`, pour qu'il ne s'ouvre plus.

NetClair n'envoie aucun fichier ni aucune liste. Defender applique ses propres réglages.

La liste d'extensions vient de MalExt Sentry, © 2026 toborrm9, sous licence
[CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Elle a été filtrée par motif de
retrait et convertie au format de NetClair.

## Registre

NetClair analyse les programmes installés, les démarrages (`Run`, `RunOnce`,
`Policies\Explorer\Run`, `Winlogon`, `AppInit_DLLs`, `Load`), les services, les programmes
détournés (`Image File Execution Options`, `SilentProcessExit`), le proxy, le DNS, les
stratégies et extensions des navigateurs, et les modules, pages et moteurs de recherche
d'Internet Explorer.

Il ne supprime pas les clés « orphelines » ou « inutiles » : cela n'accélère pas Windows et
peut casser des programmes.

## Publier une version

La mise à jour automatique a besoin d'une adresse HTTPS qui sert `latest.json`, par
exemple les versions d'un dépôt GitHub public.

    make key        # une seule fois ; sauvegardez la clé hors de ce PC
    make release VERSION=1.0.0 UPDATE_URL=https://github.com/projet3d-g2event/netclair/releases/latest/download/latest.json

Mettez ensuite en ligne tout le contenu de `dist/`. Les copies installées se mettent à
jour au lancement suivant.

- **Clé perdue** : les copies installées ne pourront plus se mettre à jour.
- **Clé volée** : le voleur peut leur faire installer n'importe quoi. Ne la mettez
  jamais dans le dépôt.

## Ajouter des règles

Modifiez `internal/rules/default.json`, augmentez `version`, puis publiez. Il n'est pas
nécessaire de changer la version du programme.

- `verified: true` seulement si une source lue confirme chaque trace : ces éléments
  sont cochés d'office.
- Les correspondances sont exactes, sans joker.
- `internal/guard` refuse toute action sur Windows, les dossiers personnels et les
  logiciels protégés, quoi que dise une règle.

Pour reprendre la dernière liste de MalExt Sentry : `make extensions`, puis augmentez
`version` dans `default.json` et publiez.

NetClair ne remplace pas un antivirus.

## Limites connues

- Les réglages de Chrome et Edge (page d'accueil, moteur) sont signalés mais pas
  modifiés : le navigateur protège ces fichiers.
- Seul le compte qui lance NetClair est analysé.
- Opera et Vivaldi : raccourcis seulement.

## Développement

    make test
    make build
    go run ./cmd/netclair demo    # interface sur une machine imaginaire

Le plan et l'architecture sont dans [PLAN.md](PLAN.md).
