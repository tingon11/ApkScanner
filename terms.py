# ApkScanner — termini d'uso ed esclusione di responsabilita'.  Copyright (C) 2026 Andrea Cumini <andrea@osintinfo.net>
# SPDX-License-Identifier: GPL-3.0-only
# GNU GPL v3 con termini aggiuntivi (attribuzione dell'autore): vedi LICENSE e NOTICE.
"""Termini d'uso e disclaimer, in 9 lingue (stesso schema di DroidSnex).

Vengono mostrati alla prima apertura (welcome.py) dopo la scelta della lingua; l'accettazione
viene salvata in config.json con la versione del testo (TERMS_VERSION) e la data: se la versione
cambia, vengono richiesti di nuovo. Sono consultabili in sola lettura dalla pagina About.

    text(lang)    -> testo completo nella lingua (inglese se manca)
    labels(lang)  -> (titolo, Accetto, Rifiuto, Scegli la lingua, nota)
    python terms.py > TERMS.md   -> tutte le lingue in un file
"""
from __future__ import annotations

TERMS_VERSION = "1.0"            # da aumentare quando il testo cambia in modo sostanziale
TERMS_DATE = "2026-11-15"

_IT = """\
TERMINI D'USO ED ESCLUSIONE DI RESPONSABILITÀ — ApkScanner
Versione {v} del {d}

Leggi con attenzione. Premendo "Accetto" dichiari di aver letto, compreso e accettato integralmente questi termini. Se non li accetti, premi "Rifiuto": il programma si chiude e non puoi usarlo.

1. CHE COS'È APKSCANNER
ApkScanner ("Programma") è uno strumento per PC che, tramite ADB, legge lo stato di un telefono Android collegato via USB, copia sul PC le app installate (file APK) e le analizza in modo statico, senza eseguirle: permessi, codice, firme, regole YARA, indicatori di stalkerware e di minacce note. Produce un punteggio di rischio e un report PDF/JSON. Il Programma non modifica il telefono: le interrogazioni ADB sono in sola lettura.

2. USO CONSENTITO E RESPONSABILITÀ DELL'UTENTE
Il Programma è destinato esclusivamente all'analisi e alla sicurezza di dispositivi che ti appartengono oppure per i quali hai un'autorizzazione esplicita, documentata e attuale del legittimo proprietario o utilizzatore. Sei l'unico responsabile di: (a) verificare che l'uso che ne fai sia lecito nel tuo paese e in quello in cui si trova il dispositivo; (b) ottenere ogni consenso o autorizzazione richiesti dalla legge, inclusi quelli in materia di protezione dei dati personali e di accesso ai sistemi informatici; (c) custodire correttamente i file copiati, i report e le esportazioni, che possono contenere dati personali e informazioni riservate. È vietato usare il Programma per accedere a dispositivi altrui senza autorizzazione, per sorvegliare persone o per qualunque scopo illecito. L'autore non controlla e non può controllare l'uso che ne fai.

3. NESSUNA GARANZIA ("AS IS")
NEI LIMITI MASSIMI CONSENTITI DALLA LEGGE APPLICABILE, IL PROGRAMMA È FORNITO "COSÌ COM'È" E "COME DISPONIBILE", SENZA GARANZIA DI ALCUN TIPO, ESPRESSA O IMPLICITA, INCLUSE LE GARANZIE IMPLICITE DI COMMERCIABILITÀ, IDONEITÀ A UNO SCOPO PARTICOLARE, NON VIOLAZIONE DI DIRITTI DI TERZI, ACCURATEZZA E ASSENZA DI ERRORI. L'INTERO RISCHIO RELATIVO ALLA QUALITÀ E ALLE PRESTAZIONI DEL PROGRAMMA È A TUO CARICO. In particolare non si garantisce che: il Programma rilevi tutte le app dannose, gli stalkerware o le minacce presenti; i punteggi e i livelli di rischio (HIGH, MEDIUM, LOW) siano corretti; un'app indicata come rischiosa lo sia davvero, né che un'app indicata come sicura sia innocua; le regole YARA, gli indicatori e i feed di terze parti siano completi o aggiornati. I risultati sono indicazioni da verificare, non prove né perizie.

4. ESCLUSIONE DI RESPONSABILITÀ
IN NESSUN CASO, SALVO QUANTO IMPOSTO INDEROGABILMENTE DALLA LEGGE, L'AUTORE, I COLLABORATORI O I DISTRIBUTORI DEL PROGRAMMA POTRANNO ESSERE RITENUTI RESPONSABILI VERSO DI TE O VERSO TERZI PER QUALSIASI DANNO DIRETTO, INDIRETTO, INCIDENTALE, SPECIALE, PUNITIVO O CONSEQUENZIALE (INCLUSI PERDITA O CORRUZIONE DI DATI, PERDITA DI PROFITTI, INTERRUZIONE DI ATTIVITÀ, MALFUNZIONAMENTI DEL TELEFONO O DEL PC, SANZIONI, PRETESE DI TERZI) DERIVANTI DALL'USO O DALL'IMPOSSIBILITÀ DI USARE IL PROGRAMMA, DA DECISIONI PRESE SULLA BASE DEI SUOI RISULTATI (COME LA RIMOZIONE DI UN'APP O UN'ACCUSA VERSO UNA PERSONA), DALL'USO DI STRUMENTI E DATI DI TERZE PARTI SCARICATI DAL PROGRAMMA O DALL'INVIO DI DATI A SERVIZI ESTERNI, ANCHE SE AVVISATI DELLA POSSIBILITÀ DI TALI DANNI. Nei paesi che non ammettono l'esclusione totale, la responsabilità è limitata nella misura massima consentita.

5. DATI, PRIVACY E SERVIZI DI TERZE PARTI
Il Programma lavora in locale e non invia dati all'autore. Le funzioni facoltative che contattano servizi esterni trasmettono a quei servizi solo i dati necessari: VirusTotal e MalwareBazaar ricevono l'impronta SHA-256 dei file (mai i file), ThreatFox e URLhaus i domini da verificare, RDAP i nomi di dominio; i download di ADB (Google), delle regole YARA-Forge, degli indicatori di stalkerware (Echap) e dei feed abuse.ch avvengono dalle rispettive fonti ufficiali. Questi servizi sono soggetti ai propri termini e alle proprie informative sulla privacy, che accetti usandoli con le tue chiavi. L'autore non è responsabile per la loro condotta, i loro costi, limiti o interruzioni, né per l'esattezza dei dati che restituiscono. I file APK copiati dal telefono vengono cancellati a fine scansione; i report restano nella cartella reports/ finché non li elimini.

6. LICENZE E COMPONENTI DI TERZE PARTI
Il Programma è distribuito sotto licenza GNU GPL v3 con termini aggiuntivi di attribuzione (file LICENSE e NOTICE). Le licenze delle librerie incluse e dei dati e strumenti scaricati (Android Platform-Tools con i termini dell'Android SDK, regole YARA-Forge con le licenze di ciascun autore, indicatori di stalkerware di Echap CC BY 4.0, feed abuse.ch con le loro condizioni di uso corretto, VirusTotal, RDAP) sono elencate in THIRD_PARTY_LICENSES.md e nella cartella licenses/. Sei tenuto a rispettarle, in particolare a non ridistribuire ADB e i dati scaricati. Questi termini si aggiungono alla GPL e non ne limitano i diritti di copia, modifica e ridistribuzione del codice; le clausole 3 e 4 riproducono e integrano le sezioni 15 e 16 della GPL v3.

7. MODIFICHE, LEGGE APPLICABILE E CLAUSOLE FINALI
Questi termini possono essere aggiornati nelle versioni successive del Programma; alla prima apertura di una versione con termini nuovi ti verranno riproposti. Se una clausola fosse invalida, le altre restano efficaci. Salvo norme inderogabili a tua tutela, si applica la legge italiana. Il Programma non è destinato a minori né a usi in cui un errore potrebbe causare danni a persone o cose.

Premendo "Accetto" confermi di avere letto e accettato tutti i punti precedenti, di usare ApkScanner solo su dispositivi tuoi o con autorizzazione, e di assumerti ogni responsabilità per l'uso che ne fai.
"""

_EN = """\
TERMS OF USE AND DISCLAIMER OF LIABILITY — ApkScanner
Version {v} of {d}

Please read carefully. By pressing "I accept" you declare that you have read, understood and fully accepted these terms. If you do not accept them, press "I decline": the program closes and you may not use it.

1. WHAT APKSCANNER IS
ApkScanner (the "Program") is a PC tool that, through ADB, reads the state of an Android phone connected via USB, copies the installed apps (APK files) to the PC and analyses them statically, without running them: permissions, code, signatures, YARA rules, stalkerware indicators and known-threat indicators. It produces a risk score and a PDF/JSON report. The Program does not modify the phone: ADB queries are read-only.

2. PERMITTED USE AND USER RESPONSIBILITY
The Program is intended solely for the analysis and security of devices that you own or for which you hold the explicit, documented and current authorisation of the lawful owner or user. You alone are responsible for: (a) verifying that your use is lawful in your country and in the country where the device is located; (b) obtaining every consent or authorisation required by law, including those on personal-data protection and access to computer systems; (c) safeguarding the copied files, reports and exports, which may contain personal data and confidential information. Using the Program to access other people's devices without authorisation, to monitor people or for any unlawful purpose is forbidden. The author does not and cannot control how you use it.

3. NO WARRANTY ("AS IS")
TO THE MAXIMUM EXTENT PERMITTED BY APPLICABLE LAW, THE PROGRAM IS PROVIDED "AS IS" AND "AS AVAILABLE", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING THE IMPLIED WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE, NON-INFRINGEMENT, ACCURACY AND FREEDOM FROM ERRORS. THE ENTIRE RISK AS TO THE QUALITY AND PERFORMANCE OF THE PROGRAM IS WITH YOU. In particular there is no guarantee that: the Program detects all harmful apps, stalkerware or threats present; the scores and risk levels (HIGH, MEDIUM, LOW) are correct; an app flagged as risky really is, or that an app shown as safe is harmless; the YARA rules, indicators and third-party feeds are complete or up to date. The results are indications to be verified, not evidence or expert opinions.

4. LIMITATION OF LIABILITY
IN NO EVENT, UNLESS REQUIRED BY MANDATORY LAW, SHALL THE AUTHOR, CONTRIBUTORS OR DISTRIBUTORS OF THE PROGRAM BE LIABLE TO YOU OR TO THIRD PARTIES FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, PUNITIVE OR CONSEQUENTIAL DAMAGES (INCLUDING LOSS OR CORRUPTION OF DATA, LOSS OF PROFITS, BUSINESS INTERRUPTION, MALFUNCTION OF THE PHONE OR PC, PENALTIES, THIRD-PARTY CLAIMS) ARISING FROM THE USE OF OR INABILITY TO USE THE PROGRAM, FROM DECISIONS TAKEN ON THE BASIS OF ITS RESULTS (SUCH AS REMOVING AN APP OR ACCUSING A PERSON), FROM THE USE OF THIRD-PARTY TOOLS AND DATA DOWNLOADED BY THE PROGRAM OR FROM SENDING DATA TO EXTERNAL SERVICES, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGES. In countries that do not allow a full exclusion, liability is limited to the maximum extent permitted.

5. DATA, PRIVACY AND THIRD-PARTY SERVICES
The Program works locally and sends no data to the author. The optional features that contact external services send those services only the data they need: VirusTotal and MalwareBazaar receive the SHA-256 fingerprint of files (never the files), ThreatFox and URLhaus the domains to check, RDAP the domain names; ADB (Google), the YARA-Forge rules, the stalkerware indicators (Echap) and the abuse.ch feeds are downloaded from their official sources. These services are subject to their own terms and privacy policies, which you accept by using them with your own keys. The author is not responsible for their conduct, costs, limits or outages, nor for the accuracy of the data they return. The APK files copied from the phone are deleted at the end of the scan; the reports stay in the reports/ folder until you delete them.

6. LICENSES AND THIRD-PARTY COMPONENTS
The Program is distributed under the GNU GPL v3 with additional attribution terms (files LICENSE and NOTICE). The licenses of the bundled libraries and of the downloaded data and tools (Android Platform-Tools under the Android SDK terms, YARA-Forge rules under each author's license, Echap stalkerware indicators CC BY 4.0, abuse.ch feeds under their fair-use terms, VirusTotal, RDAP) are listed in THIRD_PARTY_LICENSES.md and in the licenses/ folder. You must comply with them, in particular by not redistributing ADB and the downloaded data. These terms are in addition to the GPL and do not restrict your rights to copy, modify and redistribute the code; clauses 3 and 4 restate and supplement sections 15 and 16 of the GPL v3.

7. CHANGES, GOVERNING LAW AND FINAL PROVISIONS
These terms may be updated in later versions of the Program; you will be asked to accept them again the first time you open a version with new terms. If any clause is invalid, the others remain in force. Unless mandatory rules protecting you provide otherwise, Italian law applies. The Program is not intended for minors or for uses where an error could cause harm to people or property.

By pressing "I accept" you confirm that you have read and accepted all the points above, that you will use ApkScanner only on your own devices or with authorisation, and that you take full responsibility for how you use it.
"""

_DE = """\
NUTZUNGSBEDINGUNGEN UND HAFTUNGSAUSSCHLUSS — ApkScanner
Version {v} vom {d}

Bitte sorgfältig lesen. Mit "Ich akzeptiere" erklären Sie, diese Bedingungen gelesen, verstanden und vollständig akzeptiert zu haben. Wenn Sie sie nicht akzeptieren, drücken Sie "Ich lehne ab": Das Programm wird beendet und darf nicht verwendet werden.

1. WAS APKSCANNER IST
ApkScanner (das "Programm") ist ein PC-Werkzeug, das über ADB den Zustand eines per USB verbundenen Android-Telefons ausliest, die installierten Apps (APK-Dateien) auf den PC kopiert und sie statisch analysiert, ohne sie auszuführen: Berechtigungen, Code, Signaturen, YARA-Regeln, Stalkerware-Indikatoren und Indikatoren bekannter Bedrohungen. Es erzeugt eine Risikobewertung und einen PDF/JSON-Bericht. Das Programm verändert das Telefon nicht: ADB-Abfragen sind rein lesend.

2. ZULÄSSIGE NUTZUNG UND VERANTWORTUNG DES NUTZERS
Das Programm ist ausschließlich für die Analyse und Sicherheit von Geräten bestimmt, die Ihnen gehören oder für die Sie eine ausdrückliche, dokumentierte und aktuelle Erlaubnis des rechtmäßigen Eigentümers oder Nutzers besitzen. Sie allein sind verantwortlich dafür: (a) zu prüfen, dass Ihre Nutzung in Ihrem Land und im Land, in dem sich das Gerät befindet, rechtmäßig ist; (b) alle gesetzlich erforderlichen Einwilligungen und Genehmigungen einzuholen, auch im Bereich Datenschutz und Zugriff auf Computersysteme; (c) die kopierten Dateien, Berichte und Exporte sicher aufzubewahren, die personenbezogene Daten und vertrauliche Informationen enthalten können. Es ist verboten, das Programm zu nutzen, um ohne Erlaubnis auf fremde Geräte zuzugreifen, Personen zu überwachen oder für rechtswidrige Zwecke. Der Autor kontrolliert die Nutzung nicht und kann sie nicht kontrollieren.

3. KEINE GEWÄHRLEISTUNG ("WIE BESEHEN")
SOWEIT GESETZLICH ZULÄSSIG, WIRD DAS PROGRAMM "WIE BESEHEN" UND "WIE VERFÜGBAR" OHNE JEGLICHE AUSDRÜCKLICHE ODER STILLSCHWEIGENDE GEWÄHRLEISTUNG BEREITGESTELLT, EINSCHLIESSLICH DER GEWÄHRLEISTUNG DER MARKTGÄNGIGKEIT, DER EIGNUNG FÜR EINEN BESTIMMTEN ZWECK, DER NICHTVERLETZUNG VON RECHTEN DRITTER, DER RICHTIGKEIT UND DER FEHLERFREIHEIT. DAS GESAMTE RISIKO HINSICHTLICH QUALITÄT UND LEISTUNG DES PROGRAMMS TRAGEN SIE. Insbesondere wird nicht garantiert, dass: das Programm alle schädlichen Apps, Stalkerware oder Bedrohungen erkennt; die Bewertungen und Risikostufen (HIGH, MEDIUM, LOW) korrekt sind; eine als riskant markierte App tatsächlich riskant oder eine als sicher angezeigte App harmlos ist; die YARA-Regeln, Indikatoren und Feeds Dritter vollständig oder aktuell sind. Die Ergebnisse sind zu überprüfende Hinweise, keine Beweise oder Gutachten.

4. HAFTUNGSAUSSCHLUSS
SOWEIT NICHT ZWINGEND GESETZLICH VORGESCHRIEBEN, HAFTEN DER AUTOR, MITWIRKENDE ODER VERTREIBER DES PROGRAMMS IHNEN ODER DRITTEN GEGENÜBER IN KEINEM FALL FÜR UNMITTELBARE, MITTELBARE, ZUFÄLLIGE, BESONDERE, STRAF- ODER FOLGESCHÄDEN (EINSCHLIESSLICH DATENVERLUST ODER -BESCHÄDIGUNG, ENTGANGENEN GEWINNS, BETRIEBSUNTERBRECHUNG, FEHLFUNKTIONEN VON TELEFON ODER PC, SANKTIONEN, ANSPRÜCHE DRITTER), DIE AUS DER NUTZUNG ODER NICHTNUTZBARKEIT DES PROGRAMMS, AUS ENTSCHEIDUNGEN AUF GRUNDLAGE SEINER ERGEBNISSE (WIE DEM ENTFERNEN EINER APP ODER DER BESCHULDIGUNG EINER PERSON), AUS DER NUTZUNG VON VOM PROGRAMM HERUNTERGELADENEN WERKZEUGEN UND DATEN DRITTER ODER AUS DER ÜBERMITTLUNG VON DATEN AN EXTERNE DIENSTE ENTSTEHEN, SELBST WENN AUF DIE MÖGLICHKEIT SOLCHER SCHÄDEN HINGEWIESEN WURDE. In Ländern, die einen vollständigen Ausschluss nicht zulassen, ist die Haftung im größtmöglichen zulässigen Umfang beschränkt.

5. DATEN, DATENSCHUTZ UND DIENSTE DRITTER
Das Programm arbeitet lokal und sendet keine Daten an den Autor. Die optionalen Funktionen, die externe Dienste kontaktieren, übermitteln nur die nötigen Daten: VirusTotal und MalwareBazaar erhalten den SHA-256-Fingerabdruck der Dateien (nie die Dateien), ThreatFox und URLhaus die zu prüfenden Domains, RDAP die Domainnamen; ADB (Google), die YARA-Forge-Regeln, die Stalkerware-Indikatoren (Echap) und die abuse.ch-Feeds werden von ihren offiziellen Quellen heruntergeladen. Diese Dienste unterliegen ihren eigenen Bedingungen und Datenschutzerklärungen, die Sie durch die Nutzung mit Ihren Schlüsseln akzeptieren. Der Autor ist nicht verantwortlich für ihr Verhalten, ihre Kosten, Grenzen oder Ausfälle oder die Richtigkeit ihrer Daten. Die vom Telefon kopierten APK-Dateien werden am Ende des Scans gelöscht; die Berichte bleiben im Ordner reports/, bis Sie sie löschen.

6. LIZENZEN UND KOMPONENTEN DRITTER
Das Programm wird unter der GNU GPL v3 mit zusätzlichen Namensnennungsbedingungen vertrieben (Dateien LICENSE und NOTICE). Die Lizenzen der enthaltenen Bibliotheken und der heruntergeladenen Daten und Werkzeuge (Android Platform-Tools unter den Android-SDK-Bedingungen, YARA-Forge-Regeln unter der Lizenz des jeweiligen Autors, Stalkerware-Indikatoren von Echap CC BY 4.0, abuse.ch-Feeds unter ihren Fair-Use-Bedingungen, VirusTotal, RDAP) sind in THIRD_PARTY_LICENSES.md und im Ordner licenses/ aufgeführt. Sie müssen sie einhalten, insbesondere ADB und die heruntergeladenen Daten nicht weitergeben. Diese Bedingungen ergänzen die GPL und schränken Ihre Rechte zum Kopieren, Ändern und Weitergeben des Codes nicht ein; die Klauseln 3 und 4 geben die Abschnitte 15 und 16 der GPL v3 wieder und ergänzen sie.

7. ÄNDERUNGEN, ANWENDBARES RECHT UND SCHLUSSBESTIMMUNGEN
Diese Bedingungen können in späteren Versionen des Programms aktualisiert werden; beim ersten Start einer Version mit neuen Bedingungen werden sie erneut vorgelegt. Ist eine Klausel unwirksam, bleiben die übrigen wirksam. Vorbehaltlich zwingender Schutzvorschriften gilt italienisches Recht. Das Programm ist nicht für Minderjährige oder für Anwendungen bestimmt, in denen ein Fehler Personen- oder Sachschäden verursachen könnte.

Mit "Ich akzeptiere" bestätigen Sie, alle obigen Punkte gelesen und akzeptiert zu haben, ApkScanner nur auf eigenen oder autorisierten Geräten zu verwenden und die volle Verantwortung für Ihre Nutzung zu übernehmen.
"""

_FR = """\
CONDITIONS D'UTILISATION ET EXCLUSION DE RESPONSABILITÉ — ApkScanner
Version {v} du {d}

Lisez attentivement. En appuyant sur "J'accepte", vous déclarez avoir lu, compris et accepté intégralement ces conditions. Si vous ne les acceptez pas, appuyez sur "Je refuse" : le programme se ferme et vous ne pouvez pas l'utiliser.

1. QU'EST-CE QU'APKSCANNER
ApkScanner (le "Programme") est un outil pour PC qui, via ADB, lit l'état d'un téléphone Android connecté en USB, copie sur le PC les applications installées (fichiers APK) et les analyse de manière statique, sans les exécuter : autorisations, code, signatures, règles YARA, indicateurs de stalkerware et de menaces connues. Il produit un score de risque et un rapport PDF/JSON. Le Programme ne modifie pas le téléphone : les requêtes ADB sont en lecture seule.

2. UTILISATION AUTORISÉE ET RESPONSABILITÉ DE L'UTILISATEUR
Le Programme est destiné exclusivement à l'analyse et à la sécurité d'appareils qui vous appartiennent ou pour lesquels vous disposez d'une autorisation explicite, documentée et actuelle du propriétaire ou de l'utilisateur légitime. Vous êtes seul responsable : (a) de vérifier que votre utilisation est légale dans votre pays et dans celui où se trouve l'appareil ; (b) d'obtenir tout consentement ou autorisation requis par la loi, y compris en matière de protection des données personnelles et d'accès aux systèmes informatiques ; (c) de conserver correctement les fichiers copiés, les rapports et les exports, qui peuvent contenir des données personnelles et des informations confidentielles. Il est interdit d'utiliser le Programme pour accéder sans autorisation aux appareils d'autrui, pour surveiller des personnes ou à toute fin illicite. L'auteur ne contrôle pas et ne peut pas contrôler l'usage que vous en faites.

3. AUCUNE GARANTIE ("EN L'ÉTAT")
DANS LES LIMITES MAXIMALES AUTORISÉES PAR LA LOI APPLICABLE, LE PROGRAMME EST FOURNI "EN L'ÉTAT" ET "SELON DISPONIBILITÉ", SANS GARANTIE D'AUCUNE SORTE, EXPRESSE OU IMPLICITE, Y COMPRIS LES GARANTIES IMPLICITES DE QUALITÉ MARCHANDE, D'ADÉQUATION À UN USAGE PARTICULIER, D'ABSENCE DE CONTREFAÇON, D'EXACTITUDE ET D'ABSENCE D'ERREURS. L'ENSEMBLE DES RISQUES LIÉS À LA QUALITÉ ET AUX PERFORMANCES DU PROGRAMME EST À VOTRE CHARGE. En particulier, il n'est pas garanti que : le Programme détecte toutes les applications malveillantes, stalkerwares ou menaces présentes ; les scores et niveaux de risque (HIGH, MEDIUM, LOW) soient exacts ; une application signalée comme risquée le soit réellement, ni qu'une application présentée comme sûre soit inoffensive ; les règles YARA, les indicateurs et les flux de tiers soient complets ou à jour. Les résultats sont des indications à vérifier, non des preuves ni des expertises.

4. EXCLUSION DE RESPONSABILITÉ
EN AUCUN CAS, SAUF DISPOSITION LÉGALE IMPÉRATIVE, L'AUTEUR, LES CONTRIBUTEURS OU LES DISTRIBUTEURS DU PROGRAMME NE POURRONT ÊTRE TENUS RESPONSABLES ENVERS VOUS OU DES TIERS DE TOUT DOMMAGE DIRECT, INDIRECT, ACCESSOIRE, SPÉCIAL, PUNITIF OU CONSÉCUTIF (Y COMPRIS PERTE OU CORRUPTION DE DONNÉES, PERTE DE PROFITS, INTERRUPTION D'ACTIVITÉ, DYSFONCTIONNEMENT DU TÉLÉPHONE OU DU PC, SANCTIONS, RÉCLAMATIONS DE TIERS) RÉSULTANT DE L'UTILISATION OU DE L'IMPOSSIBILITÉ D'UTILISER LE PROGRAMME, DE DÉCISIONS PRISES SUR LA BASE DE SES RÉSULTATS (COMME LA SUPPRESSION D'UNE APPLICATION OU L'ACCUSATION D'UNE PERSONNE), DE L'UTILISATION D'OUTILS ET DE DONNÉES DE TIERS TÉLÉCHARGÉS PAR LE PROGRAMME OU DE L'ENVOI DE DONNÉES À DES SERVICES EXTERNES, MÊME SI LA POSSIBILITÉ DE TELS DOMMAGES A ÉTÉ SIGNALÉE. Dans les pays qui n'admettent pas l'exclusion totale, la responsabilité est limitée dans toute la mesure permise.

5. DONNÉES, VIE PRIVÉE ET SERVICES TIERS
Le Programme fonctionne en local et n'envoie aucune donnée à l'auteur. Les fonctions optionnelles qui contactent des services externes ne leur transmettent que les données nécessaires : VirusTotal et MalwareBazaar reçoivent l'empreinte SHA-256 des fichiers (jamais les fichiers), ThreatFox et URLhaus les domaines à vérifier, RDAP les noms de domaine ; ADB (Google), les règles YARA-Forge, les indicateurs de stalkerware (Echap) et les flux abuse.ch sont téléchargés depuis leurs sources officielles. Ces services sont soumis à leurs propres conditions et politiques de confidentialité, que vous acceptez en les utilisant avec vos propres clés. L'auteur n'est pas responsable de leur comportement, de leurs coûts, limites ou interruptions, ni de l'exactitude des données qu'ils renvoient. Les fichiers APK copiés depuis le téléphone sont supprimés à la fin de l'analyse ; les rapports restent dans le dossier reports/ jusqu'à ce que vous les supprimiez.

6. LICENCES ET COMPOSANTS TIERS
Le Programme est distribué sous licence GNU GPL v3 avec des conditions additionnelles d'attribution (fichiers LICENSE et NOTICE). Les licences des bibliothèques incluses et des données et outils téléchargés (Android Platform-Tools selon les conditions du SDK Android, règles YARA-Forge sous la licence de chaque auteur, indicateurs de stalkerware d'Echap CC BY 4.0, flux abuse.ch selon leurs conditions d'usage loyal, VirusTotal, RDAP) sont listées dans THIRD_PARTY_LICENSES.md et dans le dossier licenses/. Vous devez les respecter, notamment en ne redistribuant pas ADB et les données téléchargées. Ces conditions s'ajoutent à la GPL et ne limitent pas vos droits de copier, modifier et redistribuer le code ; les clauses 3 et 4 reprennent et complètent les sections 15 et 16 de la GPL v3.

7. MODIFICATIONS, DROIT APPLICABLE ET DISPOSITIONS FINALES
Ces conditions peuvent être mises à jour dans les versions ultérieures du Programme ; elles vous seront de nouveau proposées à la première ouverture d'une version comportant de nouvelles conditions. Si une clause est invalide, les autres restent en vigueur. Sauf règles impératives vous protégeant, le droit italien s'applique. Le Programme n'est pas destiné aux mineurs ni à des usages où une erreur pourrait causer des dommages aux personnes ou aux biens.

En appuyant sur "J'accepte", vous confirmez avoir lu et accepté tous les points ci-dessus, n'utiliser ApkScanner que sur vos propres appareils ou avec autorisation, et assumer l'entière responsabilité de l'usage que vous en faites.
"""

_ES = """\
TÉRMINOS DE USO Y EXENCIÓN DE RESPONSABILIDAD — ApkScanner
Versión {v} del {d}

Lea con atención. Al pulsar "Acepto" declara haber leído, comprendido y aceptado íntegramente estos términos. Si no los acepta, pulse "Rechazo": el programa se cierra y no puede usarlo.

1. QUÉ ES APKSCANNER
ApkScanner (el "Programa") es una herramienta para PC que, mediante ADB, lee el estado de un teléfono Android conectado por USB, copia en el PC las aplicaciones instaladas (archivos APK) y las analiza de forma estática, sin ejecutarlas: permisos, código, firmas, reglas YARA, indicadores de stalkerware y de amenazas conocidas. Genera una puntuación de riesgo y un informe PDF/JSON. El Programa no modifica el teléfono: las consultas ADB son de solo lectura.

2. USO PERMITIDO Y RESPONSABILIDAD DEL USUARIO
El Programa está destinado exclusivamente al análisis y la seguridad de dispositivos que le pertenecen o para los que dispone de una autorización explícita, documentada y vigente del propietario o usuario legítimo. Usted es el único responsable de: (a) verificar que su uso sea lícito en su país y en el país donde se encuentra el dispositivo; (b) obtener todo consentimiento o autorización exigidos por la ley, incluidos los relativos a la protección de datos personales y al acceso a sistemas informáticos; (c) custodiar correctamente los archivos copiados, los informes y las exportaciones, que pueden contener datos personales e información confidencial. Está prohibido usar el Programa para acceder sin autorización a dispositivos ajenos, para vigilar a personas o para cualquier fin ilícito. El autor no controla ni puede controlar el uso que usted haga.

3. SIN GARANTÍA ("TAL CUAL")
EN LA MÁXIMA MEDIDA PERMITIDA POR LA LEY APLICABLE, EL PROGRAMA SE PROPORCIONA "TAL CUAL" Y "SEGÚN DISPONIBILIDAD", SIN GARANTÍA DE NINGÚN TIPO, EXPRESA O IMPLÍCITA, INCLUIDAS LAS GARANTÍAS IMPLÍCITAS DE COMERCIABILIDAD, IDONEIDAD PARA UN FIN PARTICULAR, NO INFRACCIÓN, EXACTITUD Y AUSENCIA DE ERRORES. TODO EL RIESGO EN CUANTO A LA CALIDAD Y EL RENDIMIENTO DEL PROGRAMA CORRE POR SU CUENTA. En particular, no se garantiza que: el Programa detecte todas las aplicaciones dañinas, stalkerware o amenazas presentes; las puntuaciones y niveles de riesgo (HIGH, MEDIUM, LOW) sean correctos; una aplicación señalada como arriesgada lo sea realmente, ni que una aplicación mostrada como segura sea inofensiva; las reglas YARA, los indicadores y los feeds de terceros estén completos o actualizados. Los resultados son indicaciones que deben verificarse, no pruebas ni peritajes.

4. EXENCIÓN DE RESPONSABILIDAD
EN NINGÚN CASO, SALVO LO QUE IMPONGA LA LEY DE FORMA IMPERATIVA, EL AUTOR, LOS COLABORADORES O LOS DISTRIBUIDORES DEL PROGRAMA SERÁN RESPONSABLES ANTE USTED O ANTE TERCEROS POR CUALQUIER DAÑO DIRECTO, INDIRECTO, INCIDENTAL, ESPECIAL, PUNITIVO O CONSECUENTE (INCLUIDOS PÉRDIDA O CORRUPCIÓN DE DATOS, LUCRO CESANTE, INTERRUPCIÓN DE ACTIVIDAD, FALLOS DEL TELÉFONO O DEL PC, SANCIONES, RECLAMACIONES DE TERCEROS) DERIVADOS DEL USO O DE LA IMPOSIBILIDAD DE USAR EL PROGRAMA, DE DECISIONES TOMADAS SOBRE LA BASE DE SUS RESULTADOS (COMO ELIMINAR UNA APLICACIÓN O ACUSAR A UNA PERSONA), DEL USO DE HERRAMIENTAS Y DATOS DE TERCEROS DESCARGADOS POR EL PROGRAMA O DEL ENVÍO DE DATOS A SERVICIOS EXTERNOS, AUN CUANDO SE HAYA ADVERTIDO DE LA POSIBILIDAD DE TALES DAÑOS. En los países que no admiten la exclusión total, la responsabilidad se limita en la máxima medida permitida.

5. DATOS, PRIVACIDAD Y SERVICIOS DE TERCEROS
El Programa funciona en local y no envía datos al autor. Las funciones opcionales que contactan servicios externos solo les transmiten los datos necesarios: VirusTotal y MalwareBazaar reciben la huella SHA-256 de los archivos (nunca los archivos), ThreatFox y URLhaus los dominios que hay que verificar, RDAP los nombres de dominio; ADB (Google), las reglas YARA-Forge, los indicadores de stalkerware (Echap) y los feeds de abuse.ch se descargan de sus fuentes oficiales. Estos servicios están sujetos a sus propios términos y políticas de privacidad, que usted acepta al usarlos con sus propias claves. El autor no es responsable de su conducta, costes, límites o interrupciones, ni de la exactitud de los datos que devuelven. Los archivos APK copiados del teléfono se eliminan al final del análisis; los informes permanecen en la carpeta reports/ hasta que usted los elimine.

6. LICENCIAS Y COMPONENTES DE TERCEROS
El Programa se distribuye bajo la licencia GNU GPL v3 con términos adicionales de atribución (archivos LICENSE y NOTICE). Las licencias de las bibliotecas incluidas y de los datos y herramientas descargados (Android Platform-Tools según los términos del SDK de Android, reglas YARA-Forge bajo la licencia de cada autor, indicadores de stalkerware de Echap CC BY 4.0, feeds de abuse.ch según sus condiciones de uso justo, VirusTotal, RDAP) figuran en THIRD_PARTY_LICENSES.md y en la carpeta licenses/. Debe respetarlas, en particular no redistribuyendo ADB ni los datos descargados. Estos términos se suman a la GPL y no limitan sus derechos de copiar, modificar y redistribuir el código; las cláusulas 3 y 4 reproducen y completan las secciones 15 y 16 de la GPL v3.

7. CAMBIOS, LEY APLICABLE Y DISPOSICIONES FINALES
Estos términos pueden actualizarse en versiones posteriores del Programa; se le volverán a proponer la primera vez que abra una versión con términos nuevos. Si una cláusula fuera inválida, las demás siguen vigentes. Salvo normas imperativas que le protejan, se aplica la ley italiana. El Programa no está destinado a menores ni a usos en los que un error pueda causar daños a personas o bienes.

Al pulsar "Acepto" confirma haber leído y aceptado todos los puntos anteriores, que usará ApkScanner solo en dispositivos propios o con autorización y que asume toda la responsabilidad por el uso que haga de él.
"""

_NL = """\
GEBRUIKSVOORWAARDEN EN UITSLUITING VAN AANSPRAKELIJKHEID — ApkScanner
Versie {v} van {d}

Lees aandachtig. Door op "Ik accepteer" te drukken verklaart u deze voorwaarden te hebben gelezen, begrepen en volledig te aanvaarden. Als u ze niet aanvaardt, druk dan op "Ik weiger": het programma sluit af en u mag het niet gebruiken.

1. WAT APKSCANNER IS
ApkScanner (het "Programma") is een pc-hulpmiddel dat via ADB de toestand leest van een Android-telefoon die via USB is aangesloten, de geïnstalleerde apps (APK-bestanden) naar de pc kopieert en ze statisch analyseert, zonder ze uit te voeren: machtigingen, code, handtekeningen, YARA-regels, stalkerware-indicatoren en indicatoren van bekende dreigingen. Het levert een risicoscore en een PDF/JSON-rapport. Het Programma wijzigt de telefoon niet: ADB-opvragingen zijn alleen-lezen.

2. TOEGESTAAN GEBRUIK EN VERANTWOORDELIJKHEID VAN DE GEBRUIKER
Het Programma is uitsluitend bedoeld voor de analyse en beveiliging van apparaten die u toebehoren of waarvoor u een uitdrukkelijke, gedocumenteerde en actuele toestemming hebt van de rechtmatige eigenaar of gebruiker. U alleen bent verantwoordelijk voor: (a) nagaan dat uw gebruik wettig is in uw land en in het land waar het apparaat zich bevindt; (b) het verkrijgen van alle wettelijk vereiste toestemmingen, ook op het gebied van bescherming van persoonsgegevens en toegang tot computersystemen; (c) het veilig bewaren van de gekopieerde bestanden, rapporten en exports, die persoonsgegevens en vertrouwelijke informatie kunnen bevatten. Het is verboden het Programma te gebruiken om zonder toestemming toegang te krijgen tot apparaten van anderen, om personen te bespieden of voor onrechtmatige doeleinden. De auteur controleert het gebruik niet en kan dat ook niet.

3. GEEN GARANTIE ("ZOALS HET IS")
VOOR ZOVER WETTELIJK TOEGESTAAN WORDT HET PROGRAMMA GELEVERD "ZOALS HET IS" EN "ZOALS BESCHIKBAAR", ZONDER ENIGE UITDRUKKELIJKE OF STILZWIJGENDE GARANTIE, MET INBEGRIP VAN DE STILZWIJGENDE GARANTIES VAN VERKOOPBAARHEID, GESCHIKTHEID VOOR EEN BEPAALD DOEL, NIET-INBREUK, NAUWKEURIGHEID EN FOUTLOOSHEID. HET VOLLEDIGE RISICO MET BETREKKING TOT DE KWALITEIT EN PRESTATIES VAN HET PROGRAMMA LIGT BIJ U. In het bijzonder wordt niet gegarandeerd dat: het Programma alle schadelijke apps, stalkerware of dreigingen detecteert; de scores en risiconiveaus (HIGH, MEDIUM, LOW) juist zijn; een als riskant gemarkeerde app werkelijk riskant is, of dat een als veilig getoonde app onschadelijk is; de YARA-regels, indicatoren en feeds van derden volledig of actueel zijn. De resultaten zijn aanwijzingen die moeten worden gecontroleerd, geen bewijs of deskundigenrapport.

4. UITSLUITING VAN AANSPRAKELIJKHEID
IN GEEN GEVAL, BEHALVE VOOR ZOVER DWINGEND WETTELIJK VOORGESCHREVEN, ZIJN DE AUTEUR, MEDEWERKERS OF DISTRIBUTEURS VAN HET PROGRAMMA AANSPRAKELIJK JEGENS U OF DERDEN VOOR ENIGE DIRECTE, INDIRECTE, INCIDENTELE, BIJZONDERE, PUNITIEVE OF GEVOLGSCHADE (WAARONDER VERLIES OF BESCHADIGING VAN GEGEVENS, GEDERFDE WINST, BEDRIJFSONDERBREKING, STORINGEN VAN TELEFOON OF PC, SANCTIES, AANSPRAKEN VAN DERDEN) DIE VOORTVLOEIT UIT HET GEBRUIK OF DE ONMOGELIJKHEID VAN GEBRUIK VAN HET PROGRAMMA, UIT BESLISSINGEN OP BASIS VAN ZIJN RESULTATEN (ZOALS HET VERWIJDEREN VAN EEN APP OF HET BESCHULDIGEN VAN EEN PERSOON), UIT HET GEBRUIK VAN DOOR HET PROGRAMMA GEDOWNLOADE HULPMIDDELEN EN GEGEVENS VAN DERDEN OF UIT HET VERZENDEN VAN GEGEVENS NAAR EXTERNE DIENSTEN, ZELFS ALS OP DE MOGELIJKHEID VAN DERGELIJKE SCHADE IS GEWEZEN. In landen die geen volledige uitsluiting toestaan, is de aansprakelijkheid beperkt tot het maximaal toegestane.

5. GEGEVENS, PRIVACY EN DIENSTEN VAN DERDEN
Het Programma werkt lokaal en stuurt geen gegevens naar de auteur. De optionele functies die externe diensten benaderen, sturen die diensten alleen de nodige gegevens: VirusTotal en MalwareBazaar ontvangen de SHA-256-vingerafdruk van bestanden (nooit de bestanden), ThreatFox en URLhaus de te controleren domeinen, RDAP de domeinnamen; ADB (Google), de YARA-Forge-regels, de stalkerware-indicatoren (Echap) en de abuse.ch-feeds worden gedownload van hun officiële bronnen. Deze diensten zijn onderworpen aan hun eigen voorwaarden en privacybeleid, die u aanvaardt door ze met uw eigen sleutels te gebruiken. De auteur is niet verantwoordelijk voor hun gedrag, kosten, beperkingen of storingen, noch voor de juistheid van de gegevens die ze teruggeven. De van de telefoon gekopieerde APK-bestanden worden aan het einde van de scan verwijderd; de rapporten blijven in de map reports/ tot u ze verwijdert.

6. LICENTIES EN COMPONENTEN VAN DERDEN
Het Programma wordt verspreid onder de GNU GPL v3 met aanvullende naamsvermeldingsvoorwaarden (bestanden LICENSE en NOTICE). De licenties van de meegeleverde bibliotheken en van de gedownloade gegevens en hulpmiddelen (Android Platform-Tools onder de voorwaarden van de Android SDK, YARA-Forge-regels onder de licentie van elke auteur, stalkerware-indicatoren van Echap CC BY 4.0, abuse.ch-feeds onder hun fair-use-voorwaarden, VirusTotal, RDAP) staan in THIRD_PARTY_LICENSES.md en in de map licenses/. U moet ze naleven, in het bijzonder door ADB en de gedownloade gegevens niet opnieuw te verspreiden. Deze voorwaarden komen bovenop de GPL en beperken uw rechten om de code te kopiëren, te wijzigen en te verspreiden niet; de clausules 3 en 4 geven de secties 15 en 16 van de GPL v3 weer en vullen ze aan.

7. WIJZIGINGEN, TOEPASSELIJK RECHT EN SLOTBEPALINGEN
Deze voorwaarden kunnen in latere versies van het Programma worden bijgewerkt; bij de eerste opening van een versie met nieuwe voorwaarden worden ze opnieuw voorgelegd. Als een clausule ongeldig is, blijven de andere van kracht. Behoudens dwingende beschermende regels is het Italiaanse recht van toepassing. Het Programma is niet bedoeld voor minderjarigen of voor toepassingen waarbij een fout schade aan personen of zaken kan veroorzaken.

Door op "Ik accepteer" te drukken bevestigt u dat u alle bovenstaande punten hebt gelezen en aanvaard, dat u ApkScanner alleen op eigen of geautoriseerde apparaten gebruikt en dat u de volledige verantwoordelijkheid neemt voor uw gebruik ervan.
"""

_PL = """\
WARUNKI UŻYTKOWANIA I WYŁĄCZENIE ODPOWIEDZIALNOŚCI — ApkScanner
Wersja {v} z dnia {d}

Przeczytaj uważnie. Naciskając "Akceptuję" oświadczasz, że przeczytałeś, zrozumiałeś i w pełni akceptujesz niniejsze warunki. Jeśli ich nie akceptujesz, naciśnij "Odrzucam": program zostanie zamknięty i nie możesz z niego korzystać.

1. CZYM JEST APKSCANNER
ApkScanner ("Program") to narzędzie na komputer PC, które za pomocą ADB odczytuje stan telefonu z Androidem podłączonego przez USB, kopiuje na komputer zainstalowane aplikacje (pliki APK) i analizuje je statycznie, bez ich uruchamiania: uprawnienia, kod, podpisy, reguły YARA, wskaźniki stalkerware i znanych zagrożeń. Tworzy ocenę ryzyka oraz raport PDF/JSON. Program nie modyfikuje telefonu: zapytania ADB służą wyłącznie do odczytu.

2. DOZWOLONE UŻYCIE I ODPOWIEDZIALNOŚĆ UŻYTKOWNIKA
Program jest przeznaczony wyłącznie do analizy i zabezpieczania urządzeń, które należą do Ciebie lub na które masz wyraźną, udokumentowaną i aktualną zgodę prawowitego właściciela lub użytkownika. Wyłącznie Ty odpowiadasz za: (a) sprawdzenie, czy Twoje użycie jest zgodne z prawem w Twoim kraju i w kraju, w którym znajduje się urządzenie; (b) uzyskanie wszelkich zgód i zezwoleń wymaganych przez prawo, w tym dotyczących ochrony danych osobowych i dostępu do systemów informatycznych; (c) właściwe przechowywanie skopiowanych plików, raportów i eksportów, które mogą zawierać dane osobowe i informacje poufne. Zabronione jest używanie Programu do uzyskiwania bez zgody dostępu do cudzych urządzeń, do inwigilowania osób lub w jakimkolwiek celu niezgodnym z prawem. Autor nie kontroluje i nie może kontrolować sposobu, w jaki z niego korzystasz.

3. BRAK GWARANCJI ("TAK JAK JEST")
W MAKSYMALNYM ZAKRESIE DOZWOLONYM PRZEZ OBOWIĄZUJĄCE PRAWO PROGRAM JEST DOSTARCZANY "TAK JAK JEST" I "W MIARĘ DOSTĘPNOŚCI", BEZ JAKIEJKOLWIEK GWARANCJI, WYRAŹNEJ LUB DOROZUMIANEJ, W TYM DOROZUMIANYCH GWARANCJI PRZYDATNOŚCI HANDLOWEJ, PRZYDATNOŚCI DO OKREŚLONEGO CELU, NIENARUSZANIA PRAW, DOKŁADNOŚCI I BRAKU BŁĘDÓW. CAŁE RYZYKO ZWIĄZANE Z JAKOŚCIĄ I DZIAŁANIEM PROGRAMU PONOSISZ TY. W szczególności nie gwarantuje się, że: Program wykryje wszystkie szkodliwe aplikacje, stalkerware lub zagrożenia; oceny i poziomy ryzyka (HIGH, MEDIUM, LOW) są prawidłowe; aplikacja oznaczona jako ryzykowna rzeczywiście taka jest ani że aplikacja pokazana jako bezpieczna jest nieszkodliwa; reguły YARA, wskaźniki i źródła danych stron trzecich są kompletne lub aktualne. Wyniki są wskazówkami do weryfikacji, a nie dowodami ani opiniami biegłego.

4. WYŁĄCZENIE ODPOWIEDZIALNOŚCI
W ŻADNYM PRZYPADKU, Z WYJĄTKIEM SYTUACJI WYMAGANYCH BEZWZGLĘDNIE OBOWIĄZUJĄCYMI PRZEPISAMI, AUTOR, WSPÓŁTWÓRCY ANI DYSTRYBUTORZY PROGRAMU NIE PONOSZĄ ODPOWIEDZIALNOŚCI WOBEC CIEBIE ANI OSÓB TRZECICH ZA JAKIEKOLWIEK SZKODY BEZPOŚREDNIE, POŚREDNIE, PRZYPADKOWE, SZCZEGÓLNE, KARNE LUB WYNIKOWE (W TYM UTRATĘ LUB USZKODZENIE DANYCH, UTRATĘ ZYSKÓW, PRZERWĘ W DZIAŁALNOŚCI, AWARIE TELEFONU LUB KOMPUTERA, SANKCJE, ROSZCZENIA OSÓB TRZECICH) WYNIKAJĄCE Z UŻYWANIA LUB NIEMOŻNOŚCI UŻYWANIA PROGRAMU, Z DECYZJI PODJĘTYCH NA PODSTAWIE JEGO WYNIKÓW (TAKICH JAK USUNIĘCIE APLIKACJI LUB OSKARŻENIE OSOBY), Z UŻYCIA NARZĘDZI I DANYCH STRON TRZECICH POBRANYCH PRZEZ PROGRAM LUB Z PRZESYŁANIA DANYCH DO USŁUG ZEWNĘTRZNYCH, NAWET JEŚLI POINFORMOWANO O MOŻLIWOŚCI WYSTĄPIENIA TAKICH SZKÓD. W krajach, które nie dopuszczają całkowitego wyłączenia, odpowiedzialność jest ograniczona w maksymalnym dopuszczalnym zakresie.

5. DANE, PRYWATNOŚĆ I USŁUGI STRON TRZECICH
Program działa lokalnie i nie wysyła żadnych danych do autora. Opcjonalne funkcje łączące się z usługami zewnętrznymi przekazują im tylko niezbędne dane: VirusTotal i MalwareBazaar otrzymują odcisk SHA-256 plików (nigdy same pliki), ThreatFox i URLhaus domeny do sprawdzenia, RDAP nazwy domen; ADB (Google), reguły YARA-Forge, wskaźniki stalkerware (Echap) i źródła abuse.ch są pobierane z ich oficjalnych źródeł. Usługi te podlegają własnym warunkom i politykom prywatności, które akceptujesz, korzystając z nich za pomocą własnych kluczy. Autor nie odpowiada za ich działanie, koszty, limity lub przerwy ani za dokładność zwracanych danych. Pliki APK skopiowane z telefonu są usuwane po zakończeniu skanowania; raporty pozostają w folderze reports/, dopóki ich nie usuniesz.

6. LICENCJE I KOMPONENTY STRON TRZECICH
Program jest rozpowszechniany na licencji GNU GPL v3 z dodatkowymi warunkami dotyczącymi uznania autorstwa (pliki LICENSE i NOTICE). Licencje dołączonych bibliotek oraz pobieranych danych i narzędzi (Android Platform-Tools na warunkach Android SDK, reguły YARA-Forge na licencji każdego autora, wskaźniki stalkerware Echap CC BY 4.0, źródła abuse.ch na ich warunkach dozwolonego użytku, VirusTotal, RDAP) są wymienione w THIRD_PARTY_LICENSES.md oraz w folderze licenses/. Musisz ich przestrzegać, w szczególności nie rozpowszechniać ADB ani pobranych danych. Niniejsze warunki uzupełniają GPL i nie ograniczają Twoich praw do kopiowania, modyfikowania i rozpowszechniania kodu; klauzule 3 i 4 powtarzają i uzupełniają sekcje 15 i 16 GPL v3.

7. ZMIANY, PRAWO WŁAŚCIWE I POSTANOWIENIA KOŃCOWE
Niniejsze warunki mogą być aktualizowane w kolejnych wersjach Programu; przy pierwszym uruchomieniu wersji z nowymi warunkami zostaną one ponownie przedstawione. Jeśli którakolwiek klauzula okaże się nieważna, pozostałe pozostają w mocy. Z zastrzeżeniem bezwzględnie obowiązujących przepisów chroniących Ciebie, zastosowanie ma prawo włoskie. Program nie jest przeznaczony dla osób niepełnoletnich ani do zastosowań, w których błąd mógłby spowodować szkody dla osób lub mienia.

Naciskając "Akceptuję" potwierdzasz, że przeczytałeś i zaakceptowałeś wszystkie powyższe punkty, że będziesz używać ApkScanner wyłącznie na własnych urządzeniach lub za zgodą oraz że ponosisz pełną odpowiedzialność za sposób jego użycia.
"""

_EL = """\
ΟΡΟΙ ΧΡΗΣΗΣ ΚΑΙ ΑΠΟΠΟΙΗΣΗ ΕΥΘΥΝΗΣ — ApkScanner
Έκδοση {v} της {d}

Διαβάστε προσεκτικά. Πατώντας "Αποδέχομαι" δηλώνετε ότι διαβάσατε, κατανοήσατε και αποδέχεστε πλήρως τους παρόντες όρους. Αν δεν τους αποδέχεστε, πατήστε "Απορρίπτω": το πρόγραμμα κλείνει και δεν μπορείτε να το χρησιμοποιήσετε.

1. ΤΙ ΕΙΝΑΙ ΤΟ APKSCANNER
Το ApkScanner (το "Πρόγραμμα") είναι εργαλείο για υπολογιστή που, μέσω ADB, διαβάζει την κατάσταση ενός τηλεφώνου Android συνδεδεμένου μέσω USB, αντιγράφει στον υπολογιστή τις εγκατεστημένες εφαρμογές (αρχεία APK) και τις αναλύει στατικά, χωρίς να τις εκτελεί: δικαιώματα, κώδικα, υπογραφές, κανόνες YARA, δείκτες stalkerware και δείκτες γνωστών απειλών. Παράγει βαθμολογία κινδύνου και αναφορά PDF/JSON. Το Πρόγραμμα δεν τροποποιεί το τηλέφωνο: τα ερωτήματα ADB είναι μόνο ανάγνωσης.

2. ΕΠΙΤΡΕΠΟΜΕΝΗ ΧΡΗΣΗ ΚΑΙ ΕΥΘΥΝΗ ΤΟΥ ΧΡΗΣΤΗ
Το Πρόγραμμα προορίζεται αποκλειστικά για την ανάλυση και την ασφάλεια συσκευών που σας ανήκουν ή για τις οποίες έχετε ρητή, τεκμηριωμένη και τρέχουσα άδεια του νόμιμου ιδιοκτήτη ή χρήστη. Εσείς μόνο είστε υπεύθυνοι: (α) να ελέγξετε ότι η χρήση σας είναι νόμιμη στη χώρα σας και στη χώρα όπου βρίσκεται η συσκευή· (β) να λάβετε κάθε συγκατάθεση ή άδεια που απαιτεί ο νόμος, συμπεριλαμβανομένων εκείνων για την προστασία δεδομένων προσωπικού χαρακτήρα και την πρόσβαση σε πληροφοριακά συστήματα· (γ) να φυλάσσετε σωστά τα αντιγραμμένα αρχεία, τις αναφορές και τις εξαγωγές, που μπορεί να περιέχουν προσωπικά δεδομένα και εμπιστευτικές πληροφορίες. Απαγορεύεται η χρήση του Προγράμματος για πρόσβαση χωρίς άδεια σε ξένες συσκευές, για παρακολούθηση προσώπων ή για οποιονδήποτε παράνομο σκοπό. Ο δημιουργός δεν ελέγχει και δεν μπορεί να ελέγξει τη χρήση που κάνετε.

3. ΚΑΜΙΑ ΕΓΓΥΗΣΗ ("ΩΣ ΕΧΕΙ")
ΣΤΟ ΜΕΓΙΣΤΟ ΒΑΘΜΟ ΠΟΥ ΕΠΙΤΡΕΠΕΙ Ο ΕΦΑΡΜΟΣΤΕΟΣ ΝΟΜΟΣ, ΤΟ ΠΡΟΓΡΑΜΜΑ ΠΑΡΕΧΕΤΑΙ "ΩΣ ΕΧΕΙ" ΚΑΙ "ΩΣ ΔΙΑΘΕΣΙΜΟ", ΧΩΡΙΣ ΚΑΜΙΑ ΡΗΤΗ Ή ΣΙΩΠΗΡΗ ΕΓΓΥΗΣΗ, ΣΥΜΠΕΡΙΛΑΜΒΑΝΟΜΕΝΩΝ ΤΩΝ ΣΙΩΠΗΡΩΝ ΕΓΓΥΗΣΕΩΝ ΕΜΠΟΡΕΥΣΙΜΟΤΗΤΑΣ, ΚΑΤΑΛΛΗΛΟΤΗΤΑΣ ΓΙΑ ΣΥΓΚΕΚΡΙΜΕΝΟ ΣΚΟΠΟ, ΜΗ ΠΑΡΑΒΙΑΣΗΣ, ΑΚΡΙΒΕΙΑΣ ΚΑΙ ΑΠΟΥΣΙΑΣ ΣΦΑΛΜΑΤΩΝ. ΟΛΟΣ Ο ΚΙΝΔΥΝΟΣ ΩΣ ΠΡΟΣ ΤΗΝ ΠΟΙΟΤΗΤΑ ΚΑΙ ΤΗΝ ΑΠΟΔΟΣΗ ΤΟΥ ΠΡΟΓΡΑΜΜΑΤΟΣ ΒΑΡΥΝΕΙ ΕΣΑΣ. Ειδικότερα δεν εγγυάται ότι: το Πρόγραμμα εντοπίζει όλες τις επιβλαβείς εφαρμογές, τα stalkerware ή τις απειλές· οι βαθμολογίες και τα επίπεδα κινδύνου (HIGH, MEDIUM, LOW) είναι σωστά· μια εφαρμογή που επισημαίνεται ως επικίνδυνη είναι πράγματι, ή ότι μια εφαρμογή που εμφανίζεται ως ασφαλής είναι αβλαβής· οι κανόνες YARA, οι δείκτες και οι ροές τρίτων είναι πλήρεις ή ενημερωμένες. Τα αποτελέσματα είναι ενδείξεις προς επαλήθευση, όχι αποδείξεις ή πραγματογνωμοσύνες.

4. ΑΠΟΠΟΙΗΣΗ ΕΥΘΥΝΗΣ
ΣΕ ΚΑΜΙΑ ΠΕΡΙΠΤΩΣΗ, ΕΚΤΟΣ ΑΝ ΤΟ ΕΠΙΒΑΛΛΕΙ ΑΝΑΓΚΑΣΤΙΚΟΣ ΝΟΜΟΣ, Ο ΔΗΜΙΟΥΡΓΟΣ, ΟΙ ΣΥΝΕΡΓΑΤΕΣ Ή ΟΙ ΔΙΑΝΟΜΕΙΣ ΤΟΥ ΠΡΟΓΡΑΜΜΑΤΟΣ ΔΕΝ ΕΥΘΥΝΟΝΤΑΙ ΕΝΑΝΤΙ ΣΑΣ Ή ΤΡΙΤΩΝ ΓΙΑ ΟΠΟΙΑΔΗΠΟΤΕ ΑΜΕΣΗ, ΕΜΜΕΣΗ, ΤΥΧΑΙΑ, ΕΙΔΙΚΗ, ΤΙΜΩΡΗΤΙΚΗ Ή ΠΑΡΕΠΟΜΕΝΗ ΖΗΜΙΑ (ΣΥΜΠΕΡΙΛΑΜΒΑΝΟΜΕΝΩΝ ΑΠΩΛΕΙΑΣ Ή ΑΛΛΟΙΩΣΗΣ ΔΕΔΟΜΕΝΩΝ, ΔΙΑΦΥΓΟΝΤΩΝ ΚΕΡΔΩΝ, ΔΙΑΚΟΠΗΣ ΔΡΑΣΤΗΡΙΟΤΗΤΑΣ, ΔΥΣΛΕΙΤΟΥΡΓΙΩΝ ΤΟΥ ΤΗΛΕΦΩΝΟΥ Ή ΤΟΥ ΥΠΟΛΟΓΙΣΤΗ, ΚΥΡΩΣΕΩΝ, ΑΞΙΩΣΕΩΝ ΤΡΙΤΩΝ) ΠΟΥ ΠΡΟΚΥΠΤΕΙ ΑΠΟ ΤΗ ΧΡΗΣΗ Ή ΤΗΝ ΑΔΥΝΑΜΙΑ ΧΡΗΣΗΣ ΤΟΥ ΠΡΟΓΡΑΜΜΑΤΟΣ, ΑΠΟ ΑΠΟΦΑΣΕΙΣ ΠΟΥ ΛΑΜΒΑΝΟΝΤΑΙ ΒΑΣΕΙ ΤΩΝ ΑΠΟΤΕΛΕΣΜΑΤΩΝ ΤΟΥ (ΟΠΩΣ Η ΑΦΑΙΡΕΣΗ ΜΙΑΣ ΕΦΑΡΜΟΓΗΣ Ή Η ΚΑΤΗΓΟΡΙΑ ΚΑΤΑ ΠΡΟΣΩΠΟΥ), ΑΠΟ ΤΗ ΧΡΗΣΗ ΕΡΓΑΛΕΙΩΝ ΚΑΙ ΔΕΔΟΜΕΝΩΝ ΤΡΙΤΩΝ ΠΟΥ ΚΑΤΕΒΑΖΕΙ ΤΟ ΠΡΟΓΡΑΜΜΑ Ή ΑΠΟ ΤΗΝ ΑΠΟΣΤΟΛΗ ΔΕΔΟΜΕΝΩΝ ΣΕ ΕΞΩΤΕΡΙΚΕΣ ΥΠΗΡΕΣΙΕΣ, ΑΚΟΜΗ ΚΑΙ ΑΝ ΕΧΕΙ ΓΙΝΕΙ ΓΝΩΣΤΗ Η ΠΙΘΑΝΟΤΗΤΑ ΤΕΤΟΙΩΝ ΖΗΜΙΩΝ. Σε χώρες που δεν επιτρέπουν πλήρη αποκλεισμό, η ευθύνη περιορίζεται στο μέγιστο επιτρεπόμενο βαθμό.

5. ΔΕΔΟΜΕΝΑ, ΙΔΙΩΤΙΚΟΤΗΤΑ ΚΑΙ ΥΠΗΡΕΣΙΕΣ ΤΡΙΤΩΝ
Το Πρόγραμμα λειτουργεί τοπικά και δεν στέλνει δεδομένα στον δημιουργό. Οι προαιρετικές λειτουργίες που επικοινωνούν με εξωτερικές υπηρεσίες τους στέλνουν μόνο τα απαραίτητα δεδομένα: το VirusTotal και το MalwareBazaar λαμβάνουν το αποτύπωμα SHA-256 των αρχείων (ποτέ τα αρχεία), το ThreatFox και το URLhaus τους τομείς προς έλεγχο, το RDAP τα ονόματα τομέων· το ADB (Google), οι κανόνες YARA-Forge, οι δείκτες stalkerware (Echap) και οι ροές abuse.ch κατεβαίνουν από τις επίσημες πηγές τους. Οι υπηρεσίες αυτές διέπονται από τους δικούς τους όρους και πολιτικές απορρήτου, τους οποίους αποδέχεστε χρησιμοποιώντας τις με τα δικά σας κλειδιά. Ο δημιουργός δεν ευθύνεται για τη συμπεριφορά, το κόστος, τα όρια ή τις διακοπές τους, ούτε για την ακρίβεια των δεδομένων που επιστρέφουν. Τα αρχεία APK που αντιγράφονται από το τηλέφωνο διαγράφονται στο τέλος της σάρωσης· οι αναφορές παραμένουν στον φάκελο reports/ μέχρι να τις διαγράψετε.

6. ΑΔΕΙΕΣ ΚΑΙ ΣΤΟΙΧΕΙΑ ΤΡΙΤΩΝ
Το Πρόγραμμα διανέμεται με την άδεια GNU GPL v3 με πρόσθετους όρους αναφοράς δημιουργού (αρχεία LICENSE και NOTICE). Οι άδειες των ενσωματωμένων βιβλιοθηκών και των δεδομένων και εργαλείων που κατεβαίνουν (Android Platform-Tools με τους όρους του Android SDK, κανόνες YARA-Forge με την άδεια κάθε δημιουργού, δείκτες stalkerware της Echap CC BY 4.0, ροές abuse.ch με τους όρους δίκαιης χρήσης τους, VirusTotal, RDAP) αναφέρονται στο THIRD_PARTY_LICENSES.md και στον φάκελο licenses/. Οφείλετε να τις τηρείτε, ιδίως να μην αναδιανέμετε το ADB και τα δεδομένα που κατεβάσατε. Οι παρόντες όροι προστίθενται στη GPL και δεν περιορίζουν τα δικαιώματά σας αντιγραφής, τροποποίησης και αναδιανομής του κώδικα· οι ρήτρες 3 και 4 επαναλαμβάνουν και συμπληρώνουν τις ενότητες 15 και 16 της GPL v3.

7. ΑΛΛΑΓΕΣ, ΕΦΑΡΜΟΣΤΕΟ ΔΙΚΑΙΟ ΚΑΙ ΤΕΛΙΚΕΣ ΔΙΑΤΑΞΕΙΣ
Οι παρόντες όροι μπορεί να ενημερωθούν σε επόμενες εκδόσεις του Προγράμματος· θα σας προταθούν ξανά την πρώτη φορά που θα ανοίξετε μια έκδοση με νέους όρους. Αν μια ρήτρα είναι άκυρη, οι υπόλοιπες παραμένουν σε ισχύ. Με την επιφύλαξη αναγκαστικών διατάξεων για την προστασία σας, εφαρμόζεται το ιταλικό δίκαιο. Το Πρόγραμμα δεν προορίζεται για ανηλίκους ούτε για χρήσεις όπου ένα σφάλμα θα μπορούσε να προκαλέσει βλάβη σε πρόσωπα ή πράγματα.

Πατώντας "Αποδέχομαι" επιβεβαιώνετε ότι διαβάσατε και αποδεχθήκατε όλα τα παραπάνω σημεία, ότι θα χρησιμοποιείτε το ApkScanner μόνο σε δικές σας συσκευές ή με άδεια και ότι αναλαμβάνετε πλήρως την ευθύνη για τη χρήση του.
"""

_SQ = """\
KUSHTET E PËRDORIMIT DHE PËRJASHTIMI I PËRGJEGJËSISË — ApkScanner
Versioni {v} i datës {d}

Lexojeni me kujdes. Duke shtypur "Pranoj" deklaroni se i keni lexuar, kuptuar dhe pranuar plotësisht këto kushte. Nëse nuk i pranoni, shtypni "Refuzoj": programi mbyllet dhe nuk mund ta përdorni.

1. ÇFARË ËSHTË APKSCANNER
ApkScanner ("Programi") është një mjet për kompjuter që, nëpërmjet ADB, lexon gjendjen e një telefoni Android të lidhur me USB, kopjon në kompjuter aplikacionet e instaluara (skedarët APK) dhe i analizon në mënyrë statike, pa i ekzekutuar: lejet, kodin, nënshkrimet, rregullat YARA, treguesit e stalkerware dhe të kërcënimeve të njohura. Prodhon një vlerësim rreziku dhe një raport PDF/JSON. Programi nuk e ndryshon telefonin: pyetjet ADB janë vetëm për lexim.

2. PËRDORIMI I LEJUAR DHE PËRGJEGJËSIA E PËRDORUESIT
Programi është i destinuar vetëm për analizën dhe sigurinë e pajisjeve që ju përkasin ose për të cilat keni autorizim të shprehur, të dokumentuar dhe aktual nga pronari ose përdoruesi i ligjshëm. Vetëm ju jeni përgjegjës për: (a) të verifikuar që përdorimi juaj është i ligjshëm në vendin tuaj dhe në vendin ku ndodhet pajisja; (b) të marrë çdo pëlqim ose autorizim të kërkuar nga ligji, përfshirë ato për mbrojtjen e të dhënave personale dhe hyrjen në sistemet informatike; (c) të ruajtur si duhet skedarët e kopjuar, raportet dhe eksportet, të cilat mund të përmbajnë të dhëna personale dhe informacione konfidenciale. Ndalohet përdorimi i Programit për të hyrë pa autorizim në pajisjet e të tjerëve, për të përgjuar persona ose për çdo qëllim të paligjshëm. Autori nuk e kontrollon dhe nuk mund ta kontrollojë përdorimin që i bëni.

3. ASNJË GARANCI ("SIÇ ËSHTË")
NË MASËN MAKSIMALE TË LEJUAR NGA LIGJI I ZBATUESHËM, PROGRAMI OFROHET "SIÇ ËSHTË" DHE "SIÇ ËSHTË I DISPONUESHËM", PA ASNJË GARANCI, TË SHPREHUR APO TË NËNKUPTUAR, PËRFSHIRË GARANCITË E NËNKUPTUARA TË TREGTUESHMËRISË, PËRSHTATSHMËRISË PËR NJË QËLLIM TË CAKTUAR, MOSSHKELJES, SAKTËSISË DHE MUNGESËS SË GABIMEVE. I GJITHË RREZIKU LIDHUR ME CILËSINË DHE PERFORMANCËN E PROGRAMIT ËSHTË I JUAJI. Në veçanti nuk garantohet që: Programi zbulon të gjitha aplikacionet e dëmshme, stalkerware ose kërcënimet; vlerësimet dhe nivelet e rrezikut (HIGH, MEDIUM, LOW) janë të sakta; një aplikacion i shënuar si i rrezikshëm është vërtet i tillë, ose që një aplikacion i treguar si i sigurt është i padëmshëm; rregullat YARA, treguesit dhe burimet e palëve të treta janë të plota ose të përditësuara. Rezultatet janë tregues për t'u verifikuar, jo prova apo ekspertiza.

4. PËRJASHTIMI I PËRGJEGJËSISË
NË ASNJË RAST, PËRVEÇ RASTEVE KUR LIGJI E KËRKON DETYRIMISHT, AUTORI, BASHKËPUNËTORËT OSE SHPËRNDARËSIT E PROGRAMIT NUK MBAJNË PËRGJEGJËSI NDAJ JUSH OSE PALËVE TË TRETA PËR ÇDO DËM TË DREJTPËRDREJTË, TË TËRTHORTË, RASTËSOR, TË VEÇANTË, NDËSHKUES OSE PASUES (PËRFSHIRË HUMBJEN OSE DËMTIMIN E TË DHËNAVE, HUMBJEN E FITIMEVE, NDËRPRERJEN E VEPRIMTARISË, MOSFUNKSIONIMIN E TELEFONIT OSE TË KOMPJUTERIT, SANKSIONET, PRETENDIMET E PALËVE TË TRETA) QË RRJEDHIN NGA PËRDORIMI OSE PAMUNDËSIA E PËRDORIMIT TË PROGRAMIT, NGA VENDIMET E MARRA MBI BAZËN E REZULTATEVE TË TIJ (SI HEQJA E NJË APLIKACIONI OSE AKUZIMI I NJË PERSONI), NGA PËRDORIMI I MJETEVE DHE TË DHËNAVE TË PALËVE TË TRETA TË SHKARKUARA NGA PROGRAMI OSE NGA DËRGIMI I TË DHËNAVE NË SHËRBIME TË JASHTME, EDHE NËSE ËSHTË NJOFTUAR MUNDËSIA E DËMEVE TË TILLA. Në vendet që nuk lejojnë përjashtim të plotë, përgjegjësia kufizohet në masën maksimale të lejuar.

5. TË DHËNAT, PRIVATËSIA DHE SHËRBIMET E PALËVE TË TRETA
Programi punon në mënyrë lokale dhe nuk i dërgon të dhëna autorit. Funksionet opsionale që kontaktojnë shërbime të jashtme u dërgojnë atyre vetëm të dhënat e nevojshme: VirusTotal dhe MalwareBazaar marrin gjurmën SHA-256 të skedarëve (kurrë skedarët), ThreatFox dhe URLhaus domenet për t'u kontrolluar, RDAP emrat e domeneve; ADB (Google), rregullat YARA-Forge, treguesit e stalkerware (Echap) dhe burimet e abuse.ch shkarkohen nga burimet e tyre zyrtare. Këto shërbime u nënshtrohen kushteve dhe politikave të tyre të privatësisë, të cilat i pranoni duke i përdorur me çelësat tuaj. Autori nuk është përgjegjës për sjelljen, kostot, kufijtë ose ndërprerjet e tyre, as për saktësinë e të dhënave që kthejnë. Skedarët APK të kopjuar nga telefoni fshihen në fund të skanimit; raportet mbeten në dosjen reports/ derisa t'i fshini.

6. LICENCAT DHE KOMPONENTËT E PALËVE TË TRETA
Programi shpërndahet me licencën GNU GPL v3 me kushte shtesë atribuimi (skedarët LICENSE dhe NOTICE). Licencat e bibliotekave të përfshira dhe të të dhënave e mjeteve të shkarkuara (Android Platform-Tools sipas kushteve të Android SDK, rregullat YARA-Forge sipas licencës së çdo autori, treguesit e stalkerware të Echap CC BY 4.0, burimet e abuse.ch sipas kushteve të tyre të përdorimit të drejtë, VirusTotal, RDAP) renditen në THIRD_PARTY_LICENSES.md dhe në dosjen licenses/. Jeni të detyruar t'i respektoni, në veçanti duke mos rishpërndarë ADB dhe të dhënat e shkarkuara. Këto kushte i shtohen GPL-së dhe nuk i kufizojnë të drejtat tuaja për të kopjuar, ndryshuar dhe rishpërndarë kodin; klauzolat 3 dhe 4 përsërisin dhe plotësojnë seksionet 15 dhe 16 të GPL v3.

7. NDRYSHIMET, LIGJI I ZBATUESHËM DHE DISPOZITAT PËRFUNDIMTARE
Këto kushte mund të përditësohen në versionet e mëvonshme të Programit; do t'ju propozohen përsëri herën e parë që hapni një version me kushte të reja. Nëse një klauzolë është e pavlefshme, të tjerat mbeten në fuqi. Me përjashtim të rregullave detyruese që ju mbrojnë, zbatohet ligji italian. Programi nuk është i destinuar për të mitur ose për përdorime ku një gabim mund të shkaktojë dëme ndaj personave ose pasurisë.

Duke shtypur "Pranoj" konfirmoni se i keni lexuar dhe pranuar të gjitha pikat e mësipërme, se do ta përdorni ApkScanner vetëm në pajisjet tuaja ose me autorizim dhe se merrni përsipër të gjithë përgjegjësinë për përdorimin e tij.
"""

TEXTS = {"it": _IT, "en": _EN, "de": _DE, "fr": _FR, "es": _ES, "nl": _NL, "pl": _PL, "el": _EL, "sq": _SQ}

# (titolo, Accetto, Rifiuto, Scegli la lingua, nota sotto il testo)
LABELS = {
    "it": ("Termini d'uso", "Accetto", "Rifiuto", "Scegli la lingua", "Leggi i termini fino in fondo: con Rifiuto il programma si chiude."),
    "en": ("Terms of use", "I accept", "I decline", "Choose your language", "Read the terms to the end: with Decline the program closes."),
    "de": ("Nutzungsbedingungen", "Ich akzeptiere", "Ich lehne ab", "Sprache wählen", "Lesen Sie die Bedingungen bis zum Ende: mit Ablehnen wird das Programm beendet."),
    "fr": ("Conditions d'utilisation", "J'accepte", "Je refuse", "Choisissez la langue", "Lisez les conditions jusqu'au bout : avec Refuser, le programme se ferme."),
    "es": ("Términos de uso", "Acepto", "Rechazo", "Elija el idioma", "Lea los términos hasta el final: con Rechazo el programa se cierra."),
    "nl": ("Gebruiksvoorwaarden", "Ik accepteer", "Ik weiger", "Kies uw taal", "Lees de voorwaarden tot het einde: met Weigeren sluit het programma af."),
    "pl": ("Warunki użytkowania", "Akceptuję", "Odrzucam", "Wybierz język", "Przeczytaj warunki do końca: po Odrzucam program się zamknie."),
    "el": ("Όροι χρήσης", "Αποδέχομαι", "Απορρίπτω", "Επιλέξτε γλώσσα", "Διαβάστε τους όρους μέχρι το τέλος: με Απορρίπτω το πρόγραμμα κλείνει."),
    "sq": ("Kushtet e përdorimit", "Pranoj", "Refuzoj", "Zgjidhni gjuhën", "Lexoni kushtet deri në fund: me Refuzoj programi mbyllet."),
}


def text(lang: str) -> str:
    """Il testo completo dei termini nella lingua (inglese se la lingua non c'e')."""
    return TEXTS.get(lang, _EN).format(v=TERMS_VERSION, d=TERMS_DATE)


def labels(lang: str) -> tuple:
    """(titolo, Accetto, Rifiuto, Scegli la lingua, nota) nella lingua."""
    return LABELS.get(lang, LABELS["en"])


def markdown() -> str:
    """TERMS.md: tutte le lingue, una sezione per lingua."""
    from i18n import LANGUAGES
    out = ["# ApkScanner — Terms of use / Termini d'uso", "",
           f"Version {TERMS_VERSION} ({TERMS_DATE}). Generated from `terms.py` (`python terms.py > TERMS.md`). "
           "The program shows these terms in the chosen language on first launch and keeps the acceptance "
           "(version and date) in `config.json`; they are shown again when the version changes. "
           "They can be read at any time from the About page.", ""]
    for code in ("it", "en", "de", "fr", "es", "nl", "pl", "el", "sq"):
        out += [f"## {LANGUAGES[code]} ({code})", "", "```text", text(code).rstrip(), "```", ""]
    return "\n".join(out)


if __name__ == "__main__":
    import sys
    sys.stdout.write(markdown())
