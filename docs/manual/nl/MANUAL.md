# ApkScanner — Gebruikershandleiding

ApkScanner controleert de apps die zijn geïnstalleerd op een Android-telefoon die met een USB-kabel op de pc is aangesloten. Het kopieert de APK-bestanden van de apps naar de pc, analyseert ze **zonder ze uit te voeren** (machtigingen, code, handtekeningen, YARA-regels, stalkerware-indicatoren en indicatoren van bekende dreigingen), geeft elke app een risicoscore en maakt een PDF- en JSON-rapport. De telefoon wordt niet gewijzigd: ADB-opvragingen zijn alleen-lezen en de gekopieerde bestanden worden aan het einde van de scan verwijderd.

## Inhoud

1. [Voordat u begint](#1-voordat-u-begint)
2. [Eerste start: taal en gebruiksvoorwaarden](#2-eerste-start-taal-en-gebruiksvoorwaarden)
3. [Het hoofdvenster](#3-het-hoofdvenster)
4. [Hulpmiddelen: ADB, rapporten, telefoon en taal](#4-hulpmiddelen-adb-rapporten-telefoon-en-taal)
5. [YARA-regels](#5-yara-regels)
6. [Stalkerware](#6-stalkerware)
7. [Threat Intel](#7-threat-intel)
8. [Scan: voorscan en keuze van de apps](#8-scan-voorscan-en-keuze-van-de-apps)
9. [De resultaten](#9-de-resultaten)
10. [De rapporten](#10-de-rapporten)
11. [Score en risiconiveaus](#11-score-en-risiconiveaus)
12. [Handleiding en Info](#12-handleiding-en-info)
13. [Privacy en licenties](#13-privacy-en-licenties)
14. [Veelvoorkomende problemen](#14-veelvoorkomende-problemen)

---

## 1. Voordat u begint

U hebt nodig:

- een pc met Windows 10 of 11 (ApkScanner werkt ook op Linux en macOS, zonder het Windows 11-kader);
- een Android-telefoon en een USB-**datakabel** (sommige kabels laden alleen op);
- op de telefoon **USB-foutopsporing** ingeschakeld: *Instellingen › Over de telefoon*, tik zeven keer op *Buildnummer* om de *Opties voor ontwikkelaars* vrij te geven en schakel daar *USB-foutopsporing* in.

Bij de eerste verbinding vraagt de telefoon **"USB-foutopsporing toestaan?"**: ontgrendel het scherm, vink *Altijd toestaan vanaf deze computer* aan en tik op *OK*.

ApkScanner installeert niets in het systeem: ADB en de databases staan in de map `tools` naast het programma en worden gedownload vanaf de pagina's van het programma (zie de hoofdstukken [4](#4-hulpmiddelen-adb-rapporten-telefoon-en-taal), [5](#5-yara-regels), [6](#6-stalkerware) en [7](#7-threat-intel)). Zonder ADB is geen scan mogelijk: download het eerst.

> Gebruik ApkScanner alleen op telefoons die van u zijn of die u mag analyseren. Rapporten kunnen persoonsgegevens bevatten: bewaar ze zorgvuldig.

## 2. Eerste start: taal en gebruiksvoorwaarden

Bij de eerste keer openen verschijnt een venster dat niet kan worden gesloten of achter de andere kan worden gezet.

1. **Kies de taal.** De knoppen tonen de negen beschikbare talen: Italiano, English, Deutsch, Français, Español, Nederlands, Polski, Ελληνικά, Shqip. De taal geldt voor de interface, voor deze handleiding en voor de PDF-rapporten; ze kan later worden gewijzigd op de pagina Hulpmiddelen.

   ![Taalkeuze](01-language.png)

2. **Lees de gebruiksvoorwaarden.** De tekst is in de gekozen taal. De knop **Ik accepteer** wordt pas actief nadat u de tekst tot het einde hebt gescrold. **Ik weiger** sluit het programma. De koppeling *Kies uw taal* linksonder gaat terug naar stap 1.

   ![Gebruiksvoorwaarden](02-terms.png)

De aanvaarding wordt opgeslagen in `config.json` met de versie van de voorwaarden en de datum: het venster verschijnt alleen opnieuw als de voorwaarden een nieuwe versie krijgen. De voorwaarden kunnen op elk moment opnieuw worden gelezen op de pagina [Info](#12-handleiding-en-info).

## 3. Het hoofdvenster

![De pagina Scan](03-scan.png)

Het venster bestaat uit drie delen.

- **Kop**: het logo, de versie en rechts de **status van ADB en van de telefoon**. De stip blijft rood totdat een telefoon klaar is. De knop ↻ zoekt de telefoon opnieuw.
- **Linkerbalk**: de pagina's van het programma. De knop ≡ onderaan verkleint de balk tot de afkortingen.
- **Pagina**: de inhoud van het gekozen item.

Vier items van de balk hebben een **statusstip**:

| Item | Groen | Geel | Rood |
|------|-------|------|------|
| YARA-regels | YARA-Forge-regels minder dan 30 dagen geleden bijgewerkt | meer dan 30 dagen geleden gedownload | niet gedownload |
| Stalkerware | indicatoren minder dan 30 dagen geleden bijgewerkt | ouder dan 30 dagen | niet gedownload |
| Threat Intel | feeds minder dan 30 dagen geleden bijgewerkt | ouder dan 30 dagen | niet gedownload |
| Hulpmiddelen | — | — | ADB niet gedownload |

Dezelfde datums verschijnen, in dezelfde kleur, op de kaarten van de betreffende pagina's. Als u met de muis over de stip gaat, leest u de volledige status.

Onderaan toont de **voettekst** links het laatste statusbericht en rechts de auteur van het programma.

## 4. Hulpmiddelen: ADB, rapporten, telefoon en taal

![Hulpmiddelen](10-tools.png)

- **Android Platform-Tools (ADB)**: het hulpmiddel waarmee de pc met de telefoon praat. **ADB downloaden / bijwerken** downloadt het van de officiële site van Google naar `tools\platform-tools`. Zolang het ontbreekt, zijn de kaart en het item *Hulpmiddelen* rood en start de scan niet. Als ADB al op het systeem is geïnstalleerd, wordt dat gebruikt.
- **Rapporten**: elke scan heeft een eigen map in `reports\` (zie [hoofdstuk 10](#10-de-rapporten)). **Rapportenmap openen** opent die in de Verkenner.
- **Apparaat**: **Apparaat vernieuwen** zoekt de telefoon opnieuw, bijvoorbeeld nadat u USB-foutopsporing op het scherm hebt toegestaan.
- **Taal · Language**: wijzigt de taal van de interface, van de handleiding en van de rapporten van de volgende scans. Het venster wordt meteen opnieuw opgebouwd, zonder logboek en resultaten te verliezen.

## 5. YARA-regels

![YARA-regels](07-yara.png)

YARA-regels beschrijven bytereeksen en tekenreeksen die typisch zijn voor malware en spyware. ApkScanner past ze toe op elke APK en op de uitvoerbare bestanden erin.

- **Eigen YARA-regels (yara.conf)**: een editor voor uw eigen regels, in het bestand `yara.conf` naast het programma. **Laden** leest het bestand opnieuw, **Valideren** compileert het en meldt fouten met regelnummer, **Opslaan** schrijft het weg. Naast de knoppen ziet u hoeveel regels het bevat en de datum van de laatste wijziging.
- **YARA-Forge-regels**: de openbare verzameling van YARAHQ, al gefilterd op de handtekeningen die nuttig zijn voor Android. **Android YARA-regels downloaden** downloadt (of werkt bij) ze naar `tools\yara-forge`. De kaart toont hoeveel regels actief zijn en de datum van de laatste update, groen als die recent is en geel na 30 dagen. Elke verzameling behoudt haar eigen licentie.

In het rapport wordt elke YARA-treffer vermeld met de naam van de regel, en het onderdeel *Engines en databases* geeft de YARA-versie en de datum van de gebruikte regels.

## 6. Stalkerware

![Stalkerware](08-stalkerware.png)

Stalkerware zijn verborgen bespiedingsapps. De pagina beheert de database met **indicatoren** die wordt bijgehouden door Echap (Coalition Against Stalkerware): pakketnamen, handtekeningcertificaten en commandoservers van de bekende families.

- **Database met stalkerware-indicatoren**: **Indicatoren downloaden / bijwerken** downloadt ze naar `tools\stalkerware-indicators`. De kaart toont hoeveel families ze bevat en de datum van de update, groen of geel zoals op de andere pagina's.
- **Bekende families**: de lijst van families, met het zoekvak op naam, pakket of domein.
- **Eigen indicatoren**: een editor in hetzelfde formaat als het officiële bestand (`stalkerware_custom.yaml`) om families toe te voegen die u in uw eigen zaken hebt gezien. **Laden**, **Valideren** en **Opslaan** zoals bij de YARA-regels.

Tijdens de scan wordt elke app vergeleken met pakketten, certificaten en servers: een treffer is een sterk signaal, verschijnt al in de [voorscan](#8-scan-voorscan-en-keuze-van-de-apps) en brengt de app op het niveau HOOG. Als de indicatoren niet zijn gedownload, wordt de controle overgeslagen en vermeldt het rapport dat.

## 7. Threat Intel

![Threat Intel](09-intel.png)

De pagina bundelt de controles tegen databases van bekende dreigingen en de tragere optionele analyses.

- **abuse.ch · ThreatFox, URLhaus, MalwareBazaar**: voer uw gratis **Auth-Key** in (te verkrijgen op abuse.ch) en druk op **Opslaan**. **Feeds downloaden / bijwerken** downloadt naar `tools\threat-intel` de commandoservers van malware, de sites die malware verspreiden en de vingerafdrukken van bekende kwaadaardige bestanden; de vergelijking gebeurt op de pc, de domeinen waarmee de apps contact maken verlaten de computer niet. Het vakje **Online opzoekingen** voegt voor elke app het opzoeken toe van de APK-vingerafdruk op MalwareBazaar en van de ongebruikelijke domeinen op ThreatFox en URLhaus. Bij sites voor bestandsdeling telt alleen de exacte link, nooit de hele site.
- **Leeftijd van het domein (RDAP)**: met het vakje aangevinkt worden voor elke app de registratiedatums van maximaal 15 ongebruikelijke domeinen opgezocht: een domein dat enkele dagen geleden is geregistreerd, is een verdacht signaal. De resultaten blijven 30 dagen in de cache.
- **Diepe code-analyse**: reconstrueert met androguard wie de gevoelige API's aanroept (sms, opname, locatie, contacten…). Ze is traag: met het veld **MB** kunt u apps overslaan waarvan de code groter is.
- **Caches**: de resultaten van VirusTotal en abuse.ch/RDAP worden het ingestelde aantal dagen hergebruikt, zodat herhaalde scans de quota van de sleutels niet opgebruiken. **Vernieuwen** leest de groottes opnieuw, de twee knoppen **Wissen** verwijderen de caches.

De functies die externe diensten benaderen zijn allemaal optioneel en sturen alleen het nodige: SHA-256-vingerafdrukken en domeinnamen, nooit bestanden.

## 8. Scan: voorscan en keuze van de apps

De pagina **Scan** (zie de afbeelding in [hoofdstuk 3](#3-het-hoofdvenster)) heeft vier kaarten.

**Scanopties**

- **Systeem-apps opnemen**: analyseert ook de vooraf geïnstalleerde apps (veel, en meestal met laag risico).
- **APK's zoeken in /sdcard**: zoekt APK-bestanden die in het geheugen van de telefoon zijn opgeslagen en niet geïnstalleerd.
- **App-limiet**: analyseert alleen de eerste N gekozen apps (0 = geen limiet).

**VirusTotal**: voer uw API-sleutel in, druk op **Sleutel opslaan** en vink **VirusTotal-controle inschakelen** aan. Alleen de SHA-256-vingerafdruk van elke APK wordt verzonden, nooit het bestand. Gratis sleutels staan 4 controles per minuut toe: de resultaten blijven in de cache voor het aantal dagen dat op de pagina Threat Intel is ingesteld.

**Scan uitvoeren**

1. Sluit de telefoon aan en wacht tot de kop *ADB ready* met de naam van de telefoon toont.
2. Druk op **Voorscan**: het programma toont de geïnstalleerde apps, alfabetisch, op het tabblad **App-selectie**. Systeem-apps verschijnen alleen als u *Systeem-apps opnemen* hebt aangevinkt. Een app die overeenkomt met bekende stalkerware wordt meteen rood gemarkeerd.

   ![App-selectie na de voorscan](04-selection.png)

3. Vink de apps aan die u wilt analyseren. De knoppen **Alle**, **Geen** en **Niet uit een store** (alleen de apps die niet uit een officiële store zijn geïnstalleerd, de meest verdachte) helpen bij het kiezen; het veld **Filter** beperkt de lijst op naam of op installatiebron.
4. Druk op **Scan starten**. De balk vordert en het tabblad **Logboek** beschrijft elke stap: de gebruikte of overgeslagen modules (`[USED]`, `[SKIPPED]`, `[OFF]`), de gekopieerde apps, de gevonden treffers. De scan loopt op de achtergrond: het venster blijft bruikbaar. Het programma sluiten tijdens een scan vraagt om bevestiging.

Als u het programma sluit en opnieuw opent, vergelijkt de volgende scan de apps met de vorige scan van dezelfde telefoon en meldt het rapport de **nieuwe**, **verwijderde** en **gewijzigde** apps.

## 9. De resultaten

![Resultaten](05-results.png)

Aan het einde van de scan toont de kaart **Resultaten** de tabel van de apps, met de tabbladen **Alle apps**, **Hoog**, **Gemiddeld** en **Laag** (het getal ernaast geeft aan hoeveel apps er in elke groep zijn). Voor elke app: risiconiveau, score, naam, pakket en de belangrijkste signalen.

Met een **dubbelklik** op een rij opent u de details van de app:

![Details van een app](06-detail.png)

- **Sterke signalen**: de belangrijkste redenen voor het risiconiveau (verborgen pictogram, actieve toegankelijkheidsdienst, bekende stalkerware, exfiltratiekanaal…).
- **Bewijzen**: alle waarnemingen, met de punten die ze aan de score hebben toegevoegd.
- **YARA**: de regels die de app hebben herkend.
- **VirusTotal**, **SHA-256**, **Geïnstalleerd door**, **Pad** op de telefoon.

**Detail-PDF openen** opent het rapport van die ene app; **Rapport openen** op de kaart *Scan uitvoeren* opent de samenvatting van de hele scan.

## 10. De rapporten

Elke scan maakt een map in `reports\` met:

| Bestand | Inhoud |
|---------|--------|
| `00_summary.pdf` | samenvatting: toestand van de telefoon, apps per risiconiveau, kritieke signalen, wijzigingen sinds de vorige scan, methode en bronnen, met de koppelingen naar de detail-PDF's |
| `apps\*.pdf` | één PDF per geanalyseerde app: machtigingen, componenten, verdachte tekenreeksen, YARA, indicatoren, threat intel, bestandshashes en certificaten |
| `scan.json` | alle gegevens van de scan in een machineleesbaar formaat |
| IOC-exports | gevonden domeinen, IP-adressen en hashes, voor andere hulpmiddelen |

Elke PDF bevat het onderdeel **Gebruikte engines en databases**: voor ApkScanner, ADB, androguard, YARA, de YARA-Forge-regels, de stalkerware-indicatoren, de abuse.ch-feeds, VirusTotal, RDAP en de diepe analyse geeft het de versie of datum en of de module is **gebruikt**, **overgeslagen** (niet gedownload) of **uitgeschakeld**. Zo kan een resultaat altijd worden herleid tot de regels en indicatoren die die dag in gebruik waren.

De rapporten zijn in de taal die op het moment van de scan was ingesteld.

## 11. Score en risiconiveaus

Elke waarneming voegt punten toe aan de score van de app: gevaarlijke machtigingen, toegankelijkheids- of apparaatbeheerdiensten, automatisch starten, verborgen pictogram, dynamisch laden van code, shell-opdrachten, packers, exfiltratiekanalen (Telegram-bots, Discord-webhooks, ngrok, pastebin…), YARA-treffers, stalkerware-indicatoren, detecties van VirusTotal en abuse.ch, recent geregistreerde domeinen, nabootsing van de naam van een bekende app.

| Niveau | Onbekende apps | Apps van vertrouwde uitgevers |
|--------|----------------|-------------------------------|
| **HOOG** (rood) | score ≥ 35 | score ≥ 25 |
| **GEMIDDELD** (geel) | score ≥ 15 | score ≥ 12 |
| **LAAG** | daaronder | daaronder |

Systeem-apps zijn altijd LAAG, behalve bij sterke signalen. Sommige signalen (bekende stalkerware, bekend kwaadaardig exemplaar, stalkerware-profiel met verborgen pictogram en actieve bespiedingsrechten) leiden rechtstreeks tot het niveau HOOG.

> De resultaten zijn aanwijzingen die moeten worden gecontroleerd, geen bewijs: een app op niveau HOOG verdient een controle, maar is niet automatisch schadelijk, en een app op niveau LAAG is niet gegarandeerd onschadelijk.

## 12. Handleiding en Info

![De handleiding in het programma](11-manual.png)

De pagina **Handleiding** toont deze tekst in de taal van de interface. Links staan de inhoudsopgave van de hoofdstukken (klik om ernaartoe te springen) en het zoekvak: typ minstens twee letters, de treffers worden gemarkeerd in de tekst en in de tabellen, **Enter** of ▼ gaat naar de volgende, **Shift+Enter** of ▲ naar de vorige, **Esc** wist de zoekopdracht. Een klik op een afbeelding opent die op ware grootte. De bestanden van de handleiding staan in `docs\manual\<taal>\MANUAL.md`.

![Info](12-about.png)

De pagina **Info** toont versie, auteur en licentie, met de koppelingen om de **Gebruiksvoorwaarden** opnieuw te lezen, de **Licenties van derden** en de **Map met licenties** te openen, en de datum waarop u de voorwaarden hebt aanvaard.

## 13. Privacy en licenties

ApkScanner werkt lokaal en stuurt niets naar de auteur. De optionele functies die externe diensten benaderen sturen alleen de nodige gegevens: VirusTotal en MalwareBazaar ontvangen de SHA-256-vingerafdruk van de bestanden, ThreatFox, URLhaus en RDAP de domeinnamen. De van de telefoon gekopieerde APK-bestanden worden aan het einde van de scan verwijderd; de rapporten blijven in `reports\` totdat u ze verwijdert.

Het programma wordt verspreid onder de GNU GPL v3 met aanvullende naamsvermeldingsvoorwaarden (bestanden `LICENSE` en `NOTICE`). ADB, de YARA-Forge-regels, de stalkerware-indicatoren en de abuse.ch-feeds zijn niet in het programma opgenomen: ze worden gedownload van de officiële bronnen en behouden hun eigen licenties (`THIRD_PARTY_LICENSES.md` en map `licenses`).

## 14. Veelvoorkomende problemen

**De kop zegt "Geen apparaat verbonden".** Controleer de kabel (het moet een datakabel zijn), of USB-foutopsporing is ingeschakeld en of u op de telefoon *OK* hebt geantwoord op het verzoek om toestemming. Druk daarna op ↻ of op **Apparaat vernieuwen** op de pagina Hulpmiddelen. Sommige telefoons vereisen dat de USB-verbinding op *Bestandsoverdracht* staat.

**"Unauthorized" (niet geautoriseerd).** Ontgrendel het scherm van de telefoon en accepteer het verzoek om USB-foutopsporing; als het niet verschijnt, schakel USB-foutopsporing dan uit en weer in of trek de USB-autorisaties in bij de *Opties voor ontwikkelaars*.

**Het item Hulpmiddelen is rood.** ADB is niet gedownload: open Hulpmiddelen en druk op **ADB downloaden / bijwerken**.

**Een stip is geel.** De database is ouder dan 30 dagen: open de pagina en druk op de bijwerkknop. De scan werkt toch met de gegevens die u hebt.

**In het rapport is een module "overgeslagen".** Die was niet gedownload op het moment van de scan: download ze en scan opnieuw.

**VirusTotal antwoordt met een quotafout.** Gratis sleutels staan 4 verzoeken per minuut en 500 per dag toe: kies minder apps of wacht; al verkregen resultaten blijven in de cache.

**De scan is traag.** De diepe analyse en de online opzoekingen maken de scan langer: schakel ze uit op de pagina Threat Intel, of verhoog de MB-limiet om de grootste apps over te slaan.

**De rapporten zijn in de verkeerde taal.** De taal geldt voor scans die na de wijziging zijn gestart: wijzig de taal bij Hulpmiddelen en scan opnieuw.
