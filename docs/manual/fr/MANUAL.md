# ApkScanner — Manuel utilisateur

ApkScanner vérifie les applications installées sur un téléphone Android relié au PC par un câble USB. Il copie sur le PC les fichiers APK des applications, les analyse **sans les exécuter** (autorisations, code, signatures, règles YARA, indicateurs de stalkerware et de menaces connues), attribue à chaque application un score de risque et produit un rapport PDF et JSON. Le téléphone n'est pas modifié : les requêtes ADB sont en lecture seule et les fichiers copiés sont supprimés à la fin de l'analyse.

## Sommaire

1. [Avant de commencer](#1-avant-de-commencer)
2. [Premier lancement : langue et conditions d'utilisation](#2-premier-lancement--langue-et-conditions-dutilisation)
3. [La fenêtre principale](#3-la-fenêtre-principale)
4. [Outils : ADB, rapports, téléphone et langue](#4-outils--adb-rapports-téléphone-et-langue)
5. [Règles YARA](#5-règles-yara)
6. [Stalkerware](#6-stalkerware)
7. [Threat Intel](#7-threat-intel)
8. [Analyse : pré-analyse et choix des applications](#8-analyse--pré-analyse-et-choix-des-applications)
9. [Les résultats](#9-les-résultats)
10. [Les rapports](#10-les-rapports)
11. [Score et niveaux de risque](#11-score-et-niveaux-de-risque)
12. [Manuel et À propos](#12-manuel-et-à-propos)
13. [Vie privée et licences](#13-vie-privée-et-licences)
14. [Problèmes fréquents](#14-problèmes-fréquents)

---

## 1. Avant de commencer

Il vous faut :

- un PC sous Windows 10 ou 11 (ApkScanner fonctionne aussi sous Linux et macOS, sans le cadre Windows 11) ;
- un téléphone Android et un câble USB **de données** (certains câbles ne font que charger) ;
- sur le téléphone, le **Débogage USB** activé : *Paramètres › À propos du téléphone*, touchez sept fois *Numéro de build* pour déverrouiller les *Options pour les développeurs*, puis dans *Options pour les développeurs* activez *Débogage USB*.

À la première connexion, le téléphone demande **« Autoriser le débogage USB ? »** : déverrouillez l'écran, cochez *Toujours autoriser sur cet ordinateur* et touchez *OK*.

ApkScanner n'installe rien dans le système : ADB et les bases de données se trouvent dans le dossier `tools` à côté du programme et se téléchargent depuis les pages du programme (voir les chapitres [4](#4-outils--adb-rapports-téléphone-et-langue), [5](#5-règles-yara), [6](#6-stalkerware) et [7](#7-threat-intel)). Sans ADB, aucune analyse n'est possible : téléchargez-le en premier.

> N'utilisez ApkScanner que sur des téléphones qui vous appartiennent ou que vous êtes autorisé à analyser. Les rapports peuvent contenir des données personnelles : conservez-les avec soin.

## 2. Premier lancement : langue et conditions d'utilisation

À la première ouverture apparaît une fenêtre qu'on ne peut ni fermer ni placer derrière les autres.

1. **Choisissez la langue.** Les boutons montrent les neuf langues disponibles : Italiano, English, Deutsch, Français, Español, Nederlands, Polski, Ελληνικά, Shqip. La langue s'applique à l'interface, à ce manuel et aux rapports PDF ; elle peut être changée plus tard dans la page Outils.

   ![Choix de la langue](01-language.png)

2. **Lisez les conditions d'utilisation.** Le texte est dans la langue choisie. Le bouton **J'accepte** ne s'active qu'après avoir fait défiler le texte jusqu'à la fin. **Je refuse** ferme le programme. Le lien *Choisissez la langue* en bas à gauche ramène à l'étape 1.

   ![Conditions d'utilisation](02-terms.png)

L'acceptation est enregistrée dans `config.json` avec la version des conditions et la date : la fenêtre ne réapparaît que si les conditions changent de version. Les conditions peuvent être relues à tout moment depuis la page [À propos](#12-manuel-et-à-propos).

## 3. La fenêtre principale

![La page Analyse](03-scan.png)

La fenêtre est divisée en trois parties.

- **En-tête** : le logo, la version et, à droite, l'**état d'ADB et du téléphone**. Le point reste rouge tant qu'aucun téléphone n'est prêt. Le bouton ↻ recherche à nouveau le téléphone.
- **Barre de gauche** : les pages du programme. Le bouton ≡ en bas la réduit aux seuls sigles.
- **Page** : le contenu de l'entrée choisie.

Quatre entrées de la barre ont un **point d'état** :

| Entrée | Vert | Jaune | Rouge |
|--------|------|-------|-------|
| Règles YARA | règles YARA-Forge mises à jour depuis moins de 30 jours | téléchargées depuis plus de 30 jours | non téléchargées |
| Stalkerware | indicateurs mis à jour depuis moins de 30 jours | plus vieux que 30 jours | non téléchargés |
| Threat Intel | flux mis à jour depuis moins de 30 jours | plus vieux que 30 jours | non téléchargés |
| Outils | — | — | ADB non téléchargé |

Les mêmes dates apparaissent, avec la même couleur, dans les cartes des pages correspondantes. En passant la souris sur le point, on lit l'état complet.

En bas, le **pied de page** affiche le dernier message d'état à gauche et l'auteur du programme à droite.

## 4. Outils : ADB, rapports, téléphone et langue

![Outils](10-tools.png)

- **Android Platform-Tools (ADB)** : l'outil avec lequel le PC parle au téléphone. **Télécharger / Mettre à jour ADB** le télécharge depuis le site officiel de Google dans `tools\platform-tools`. Tant qu'il manque, la carte et l'entrée *Outils* sont rouges et l'analyse ne démarre pas. Si ADB est déjà installé dans le système, c'est lui qui est utilisé.
- **Rapports** : chaque analyse a son propre dossier dans `reports\` (voir le [chapitre 10](#10-les-rapports)). **Ouvrir le dossier des rapports** l'ouvre dans l'Explorateur.
- **Appareil** : **Actualiser l'appareil** recherche à nouveau le téléphone, par exemple après avoir autorisé le débogage USB sur l'écran.
- **Langue · Language** : change la langue de l'interface, du manuel et des rapports des analyses suivantes. La fenêtre est reconstruite immédiatement, sans perdre le journal et les résultats.

## 5. Règles YARA

![Règles YARA](07-yara.png)

Les règles YARA décrivent des séquences d'octets et des chaînes typiques des logiciels malveillants et espions. ApkScanner les applique à chaque APK et aux fichiers exécutables qu'il contient.

- **Règles YARA personnalisées (yara.conf)** : un éditeur pour vos propres règles, dans le fichier `yara.conf` à côté du programme. **Charger** relit le fichier, **Valider** le compile et signale les erreurs avec le numéro de ligne, **Enregistrer** l'écrit. À côté des boutons, vous voyez combien de règles il contient et la date de la dernière modification.
- **Règles YARA-Forge** : la collection publique de YARAHQ, déjà filtrée sur les signatures utiles pour Android. **Télécharger les règles YARA Android** la télécharge (ou la met à jour) dans `tools\yara-forge`. La carte montre combien de règles sont actives et la date de la dernière mise à jour, verte si récente et jaune après 30 jours. Chaque collection conserve sa propre licence.

Dans le rapport, chaque correspondance YARA est listée par nom de règle, et la section *Moteurs et bases de données* indique la version de YARA et la date des règles utilisées.

## 6. Stalkerware

![Stalkerware](08-stalkerware.png)

Les stalkerwares sont des applications de surveillance cachées. La page gère la base de données des **indicateurs** maintenue par Echap (Coalition Against Stalkerware) : noms de paquets, certificats de signature et serveurs de commande des familles connues.

- **Base de données des indicateurs de stalkerware** : **Télécharger / Mettre à jour les indicateurs** la télécharge dans `tools\stalkerware-indicators`. La carte montre combien de familles elle contient et la date de la mise à jour, verte ou jaune comme dans les autres pages.
- **Familles connues** : la liste des familles, avec le champ de recherche par nom, paquet ou domaine.
- **Indicateurs personnalisés** : un éditeur au même format que le fichier officiel (`stalkerware_custom.yaml`) pour ajouter des familles vues dans vos propres cas. **Charger**, **Valider** et **Enregistrer** comme pour les règles YARA.

Pendant l'analyse, chaque application est comparée aux paquets, certificats et serveurs : une correspondance est un signal fort, apparaît dès la [pré-analyse](#8-analyse--pré-analyse-et-choix-des-applications) et porte l'application au niveau ÉLEVÉ. Si les indicateurs ne sont pas téléchargés, le contrôle est sauté et le rapport le dit.

## 7. Threat Intel

![Threat Intel](09-intel.png)

La page rassemble les vérifications contre les bases de menaces connues et les analyses optionnelles plus lentes.

- **abuse.ch · ThreatFox, URLhaus, MalwareBazaar** : saisissez votre **Auth-Key** gratuite (obtenue sur abuse.ch) et appuyez sur **Enregistrer**. **Télécharger / Mettre à jour les flux** télécharge dans `tools\threat-intel` les serveurs de commande des logiciels malveillants, les sites qui les distribuent et les empreintes des fichiers malveillants connus ; la comparaison se fait sur le PC, les domaines contactés par les applications ne quittent pas l'ordinateur. La case **Vérifications en ligne** ajoute, pour chaque application, la recherche de l'empreinte de l'APK sur MalwareBazaar et des domaines inhabituels sur ThreatFox et URLhaus. Sur les sites de partage de fichiers, seul le lien exact compte, jamais le site entier.
- **Âge du domaine (RDAP)** : avec la case cochée, pour chaque application sont recherchées les dates d'enregistrement de 15 domaines non courants au plus : un domaine enregistré depuis quelques jours est un signal suspect. Les résultats restent en cache 30 jours.
- **Analyse approfondie du code** : reconstruit, avec androguard, qui appelle les API sensibles (SMS, enregistrement, position, contacts…). Elle est lente : avec le champ **Mo** vous pouvez sauter les applications dont le code dépasse cette taille.
- **Caches** : les résultats de VirusTotal et d'abuse.ch/RDAP sont réutilisés pendant le nombre de jours indiqué, afin que les analyses répétées ne consomment pas les quotas des clés. **Actualiser** relit les tailles, les deux boutons **Vider** effacent les caches.

Les fonctions qui contactent des services externes sont toutes optionnelles et n'envoient que le nécessaire : empreintes SHA-256 et noms de domaine, jamais les fichiers.

## 8. Analyse : pré-analyse et choix des applications

La page **Analyse** (voir la figure du [chapitre 3](#3-la-fenêtre-principale)) a quatre cartes.

**Options d'analyse**

- **Inclure les applications système** : analyse aussi les applications préinstallées (nombreuses et en général à faible risque).
- **Chercher des APK dans /sdcard** : cherche des fichiers APK enregistrés dans la mémoire du téléphone, non installés.
- **Limite d'applications** : n'analyse que les N premières applications choisies (0 = pas de limite).

**VirusTotal** : saisissez votre clé API, appuyez sur **Enregistrer la clé** et cochez **Activer la vérification VirusTotal**. Seule l'empreinte SHA-256 de chaque APK est envoyée, jamais le fichier. Les clés gratuites autorisent 4 vérifications par minute : les résultats restent en cache pendant les jours définis dans la page Threat Intel.

**Lancer l'analyse**

1. Connectez le téléphone et attendez que l'en-tête affiche *ADB ready* avec le nom du téléphone.
2. Appuyez sur **Pré-analyse** : le programme liste les applications installées, par ordre alphabétique, dans l'onglet **Sélection des applications**. Les applications système n'apparaissent que si vous avez coché *Inclure les applications système*. Une application correspondant à un stalkerware connu est aussitôt marquée en rouge.

   ![Sélection des applications après la pré-analyse](04-selection.png)

3. Cochez les applications à analyser. Les boutons **Toutes**, **Aucune** et **Hors des stores** (seulement les applications non installées depuis un store officiel, les plus suspectes) aident à choisir ; le champ **Filtre** restreint la liste par nom ou par installateur.
4. Appuyez sur **Lancer l'analyse**. La barre avance et l'onglet **Journal** raconte chaque étape : les modules utilisés ou sautés (`[USED]`, `[SKIPPED]`, `[OFF]`), les applications copiées, les correspondances trouvées. L'analyse tourne en arrière-plan : la fenêtre reste utilisable. Fermer le programme pendant une analyse demande une confirmation.

Si vous fermez et rouvrez le programme, l'analyse suivante compare les applications avec l'analyse précédente du même téléphone et signale dans le rapport les applications **nouvelles**, **supprimées** et **modifiées**.

## 9. Les résultats

![Résultats](05-results.png)

À la fin de l'analyse, la carte **Résultats** montre le tableau des applications, avec les onglets **Toutes les applications**, **Élevé**, **Moyen** et **Faible** (le nombre à côté indique combien d'applications sont dans chaque groupe). Pour chaque application : niveau de risque, score, nom, paquet et les signaux principaux.

Un **double-clic** sur une ligne ouvre le détail de l'application :

![Détail d'une application](06-detail.png)

- **Signaux forts** : les principales raisons du niveau de risque (icône cachée, service d'accessibilité actif, stalkerware connu, canal d'exfiltration…).
- **Preuves** : toutes les observations, avec les points qu'elles ont ajoutés au score.
- **YARA** : les règles qui ont reconnu l'application.
- **VirusTotal**, **SHA-256**, **Installée par**, **Chemin** sur le téléphone.

**Ouvrir le PDF de détail** ouvre le rapport de l'application seule ; **Ouvrir le rapport** dans la carte *Lancer l'analyse* ouvre le résumé de toute l'analyse.

## 10. Les rapports

Chaque analyse crée un dossier dans `reports\` avec :

| Fichier | Contenu |
|---------|---------|
| `00_summary.pdf` | résumé : état du téléphone, applications par niveau de risque, signaux critiques, changements depuis l'analyse précédente, méthode et sources, avec les liens vers les PDF de détail |
| `apps\*.pdf` | un PDF par application analysée : autorisations, composants, chaînes suspectes, YARA, indicateurs, threat intel, hachages des fichiers et certificats |
| `scan.json` | toutes les données de l'analyse dans un format lisible par les programmes |
| exports IOC | domaines, IP et hachages trouvés, pour d'autres outils |

Chaque PDF contient la section **Moteurs et bases de données utilisés** : pour ApkScanner, ADB, androguard, YARA, les règles YARA-Forge, les indicateurs de stalkerware, les flux abuse.ch, VirusTotal, RDAP et l'analyse approfondie, elle indique la version ou la date et si le module a été **utilisé**, **sauté** (non téléchargé) ou **désactivé**. Un résultat peut ainsi toujours être rapporté aux règles et aux indicateurs en usage ce jour-là.

Les rapports sont dans la langue définie au moment de l'analyse.

## 11. Score et niveaux de risque

Chaque observation ajoute des points au score de l'application : autorisations dangereuses, services d'accessibilité ou d'administration de l'appareil, démarrage automatique, icône cachée, chargement dynamique de code, commandes shell, packers, canaux d'exfiltration (bots Telegram, webhooks Discord, ngrok, pastebin…), correspondances YARA, indicateurs de stalkerware, détections de VirusTotal et d'abuse.ch, domaines enregistrés récemment, imitation du nom d'une application célèbre.

| Niveau | Applications inconnues | Applications d'éditeurs de confiance |
|--------|------------------------|--------------------------------------|
| **ÉLEVÉ** (rouge) | score ≥ 35 | score ≥ 25 |
| **MOYEN** (jaune) | score ≥ 15 | score ≥ 12 |
| **FAIBLE** | en dessous | en dessous |

Les applications système sont toujours FAIBLE, sauf signaux forts. Certains signaux (stalkerware connu, échantillon malveillant connu, profil de stalkerware avec icône cachée et privilèges de surveillance actifs) mènent directement au niveau ÉLEVÉ.

> Les résultats sont des indications à vérifier, non des preuves : une application au niveau ÉLEVÉ mérite un contrôle, elle n'est pas automatiquement nuisible, et une application au niveau FAIBLE n'est pas garantie inoffensive.

## 12. Manuel et À propos

![Le manuel dans le programme](11-manual.png)

La page **Manuel** affiche ce texte dans la langue de l'interface. À gauche se trouvent le sommaire des chapitres (clic pour y aller) et le champ de recherche : tapez au moins deux lettres, les occurrences sont surlignées dans le texte et dans les tableaux, **Entrée** ou ▼ passe à la suivante, **Maj+Entrée** ou ▲ à la précédente, **Échap** vide la recherche. Un clic sur une image l'ouvre en taille réelle. Les fichiers du manuel sont dans `docs\manual\<langue>\MANUAL.md`.

![À propos](12-about.png)

La page **À propos** indique la version, l'auteur et la licence, avec les liens pour relire les **Conditions d'utilisation**, ouvrir les **Licences tierces** et le **Dossier des licences**, et la date à laquelle vous avez accepté les conditions.

## 13. Vie privée et licences

ApkScanner travaille en local et n'envoie rien à l'auteur. Les fonctions optionnelles qui contactent des services externes n'envoient que les données nécessaires : VirusTotal et MalwareBazaar reçoivent l'empreinte SHA-256 des fichiers, ThreatFox, URLhaus et RDAP les noms de domaine. Les fichiers APK copiés depuis le téléphone sont supprimés à la fin de l'analyse ; les rapports restent dans `reports\` jusqu'à ce que vous les supprimiez.

Le programme est distribué sous licence GNU GPL v3 avec des conditions d'attribution supplémentaires (fichiers `LICENSE` et `NOTICE`). ADB, les règles YARA-Forge, les indicateurs de stalkerware et les flux abuse.ch ne sont pas inclus dans le programme : ils sont téléchargés depuis les sources officielles et conservent leurs propres licences (`THIRD_PARTY_LICENSES.md` et dossier `licenses`).

## 14. Problèmes fréquents

**L'en-tête dit « Aucun appareil connecté ».** Vérifiez le câble (ce doit être un câble de données), que le débogage USB est activé et que, sur le téléphone, vous avez répondu *OK* à la demande d'autorisation. Puis appuyez sur ↻ ou **Actualiser l'appareil** dans la page Outils. Certains téléphones exigent de régler la connexion USB sur *Transfert de fichiers*.

**« Non autorisé » (unauthorized).** Déverrouillez l'écran du téléphone et acceptez la demande de débogage USB ; si elle n'apparaît pas, désactivez et réactivez le débogage USB ou révoquez les autorisations USB dans les *Options pour les développeurs*.

**L'entrée Outils est rouge.** ADB n'a pas été téléchargé : ouvrez Outils et appuyez sur **Télécharger / Mettre à jour ADB**.

**Un point est jaune.** La base de données a plus de 30 jours : ouvrez la page et appuyez sur le bouton de mise à jour. L'analyse fonctionne quand même avec les données dont vous disposez.

**Dans le rapport, un module est « sauté ».** Il n'était pas téléchargé au moment de l'analyse : téléchargez-le et relancez l'analyse.

**VirusTotal répond par une erreur de quota.** Les clés gratuites autorisent 4 requêtes par minute et 500 par jour : choisissez moins d'applications ou attendez ; les résultats déjà obtenus restent en cache.

**L'analyse est lente.** L'analyse approfondie et les vérifications en ligne allongent la durée : désactivez-les dans la page Threat Intel, ou augmentez la limite en Mo pour sauter les applications les plus grosses.

**Les rapports sont dans la mauvaise langue.** La langue s'applique aux analyses lancées après le changement : changez la langue dans Outils et relancez l'analyse.
