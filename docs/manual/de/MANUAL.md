# ApkScanner — Benutzerhandbuch

ApkScanner prüft die Apps, die auf einem per USB-Kabel mit dem PC verbundenen Android-Telefon installiert sind. Es kopiert die APK-Dateien der Apps auf den PC, analysiert sie **ohne sie auszuführen** (Berechtigungen, Code, Signaturen, YARA-Regeln, Stalkerware-Indikatoren und Indikatoren bekannter Bedrohungen), gibt jeder App eine Risikobewertung und erstellt einen PDF- und JSON-Bericht. Das Telefon wird nicht verändert: ADB-Abfragen sind rein lesend, und die kopierten Dateien werden am Ende des Scans gelöscht.

## Inhalt

1. [Bevor Sie beginnen](#1-bevor-sie-beginnen)
2. [Erster Start: Sprache und Nutzungsbedingungen](#2-erster-start-sprache-und-nutzungsbedingungen)
3. [Das Hauptfenster](#3-das-hauptfenster)
4. [Werkzeuge: ADB, Berichte, Telefon und Sprache](#4-werkzeuge-adb-berichte-telefon-und-sprache)
5. [YARA-Regeln](#5-yara-regeln)
6. [Stalkerware](#6-stalkerware)
7. [Threat Intel](#7-threat-intel)
8. [Scan: Vorscan und Auswahl der Apps](#8-scan-vorscan-und-auswahl-der-apps)
9. [Die Ergebnisse](#9-die-ergebnisse)
10. [Die Berichte](#10-die-berichte)
11. [Bewertung und Risikostufen](#11-bewertung-und-risikostufen)
12. [Handbuch und Info](#12-handbuch-und-info)
13. [Datenschutz und Lizenzen](#13-datenschutz-und-lizenzen)
14. [Häufige Probleme](#14-häufige-probleme)

---

## 1. Bevor Sie beginnen

Sie brauchen:

- einen PC mit Windows 10 oder 11 (ApkScanner läuft auch unter Linux und macOS, ohne den Windows-11-Rahmen);
- ein Android-Telefon und ein USB-**Datenkabel** (manche Kabel laden nur);
- auf dem Telefon aktiviertes **USB-Debugging**: *Einstellungen › Über das Telefon*, siebenmal auf *Build-Nummer* tippen, um die *Entwickleroptionen* freizuschalten, dann in den *Entwickleroptionen* *USB-Debugging* aktivieren.

Beim ersten Verbinden fragt das Telefon **„USB-Debugging zulassen?“**: Bildschirm entsperren, *Von diesem Computer immer zulassen* ankreuzen und auf *OK* tippen.

ApkScanner installiert nichts im System: ADB und die Datenbanken liegen im Ordner `tools` neben dem Programm und werden über die Seiten des Programms heruntergeladen (siehe Kapitel [4](#4-werkzeuge-adb-berichte-telefon-und-sprache), [5](#5-yara-regeln), [6](#6-stalkerware) und [7](#7-threat-intel)). Ohne ADB ist kein Scan möglich: laden Sie es zuerst herunter.

> Verwenden Sie ApkScanner nur auf eigenen Telefonen oder auf solchen, die Sie analysieren dürfen. Berichte können personenbezogene Daten enthalten: bewahren Sie sie sicher auf.

## 2. Erster Start: Sprache und Nutzungsbedingungen

Beim ersten Öffnen erscheint ein Fenster, das sich weder schließen noch hinter die anderen legen lässt.

1. **Sprache wählen.** Die Schaltflächen zeigen die neun verfügbaren Sprachen: Italiano, English, Deutsch, Français, Español, Nederlands, Polski, Ελληνικά, Shqip. Die Sprache gilt für die Oberfläche, für dieses Handbuch und für die PDF-Berichte; sie kann später auf der Seite Werkzeuge geändert werden.

   ![Sprachwahl](01-language.png)

2. **Nutzungsbedingungen lesen.** Der Text ist in der gewählten Sprache. Die Schaltfläche **Ich akzeptiere** wird erst aktiv, wenn Sie den Text bis zum Ende gescrollt haben. **Ich lehne ab** beendet das Programm. Der Link *Sprache wählen* unten links führt zurück zu Schritt 1.

   ![Nutzungsbedingungen](02-terms.png)

Die Annahme wird mit Version und Datum der Bedingungen in `config.json` gespeichert: Das Fenster erscheint nur wieder, wenn die Bedingungen eine neue Version erhalten. Die Bedingungen können jederzeit auf der Seite [Info](#12-handbuch-und-info) nachgelesen werden.

## 3. Das Hauptfenster

![Die Seite Scan](03-scan.png)

Das Fenster hat drei Teile.

- **Kopfzeile**: Logo, Version und rechts der **Status von ADB und Telefon**. Der Punkt bleibt rot, bis ein Telefon bereit ist. Die Schaltfläche ↻ sucht das Telefon erneut.
- **Linke Leiste**: die Seiten des Programms. Die Schaltfläche ≡ unten reduziert sie auf die Kürzel.
- **Seite**: der Inhalt des gewählten Eintrags.

Vier Einträge der Leiste haben einen **Statuspunkt**:

| Eintrag | Grün | Gelb | Rot |
|---------|------|------|-----|
| YARA-Regeln | YARA-Forge-Regeln vor weniger als 30 Tagen aktualisiert | vor mehr als 30 Tagen heruntergeladen | nicht heruntergeladen |
| Stalkerware | Indikatoren vor weniger als 30 Tagen aktualisiert | älter als 30 Tage | nicht heruntergeladen |
| Threat Intel | Feeds vor weniger als 30 Tagen aktualisiert | älter als 30 Tage | nicht heruntergeladen |
| Werkzeuge | — | — | ADB nicht heruntergeladen |

Dieselben Daten erscheinen in derselben Farbe in den Karten der jeweiligen Seiten. Beim Zeigen auf den Punkt wird der vollständige Status angezeigt.

Unten zeigt die **Fußzeile** links die letzte Statusmeldung und rechts den Autor des Programms.

## 4. Werkzeuge: ADB, Berichte, Telefon und Sprache

![Werkzeuge](10-tools.png)

- **Android Platform-Tools (ADB)**: das Werkzeug, mit dem der PC mit dem Telefon spricht. **ADB herunterladen / aktualisieren** lädt es von der offiziellen Google-Seite in `tools\platform-tools`. Solange es fehlt, sind die Karte und der Eintrag *Werkzeuge* rot, und der Scan startet nicht. Ist ADB bereits im System installiert, wird dieses verwendet.
- **Berichte**: Jeder Scan hat einen eigenen Ordner in `reports\` (siehe [Kapitel 10](#10-die-berichte)). **Berichtsordner öffnen** öffnet ihn im Explorer.
- **Gerät**: **Gerät aktualisieren** sucht das Telefon erneut, zum Beispiel nachdem Sie das USB-Debugging auf dem Bildschirm erlaubt haben.
- **Sprache · Language**: ändert die Sprache der Oberfläche, des Handbuchs und der Berichte der nächsten Scans. Das Fenster wird sofort neu aufgebaut, ohne Protokoll und Ergebnisse zu verlieren.

## 5. YARA-Regeln

![YARA-Regeln](07-yara.png)

YARA-Regeln beschreiben Bytefolgen und Zeichenketten, die für Malware und Spyware typisch sind. ApkScanner wendet sie auf jede APK und auf die ausführbaren Dateien darin an.

- **Eigene YARA-Regeln (yara.conf)**: ein Editor für Ihre Regeln in der Datei `yara.conf` neben dem Programm. **Laden** liest die Datei neu, **Prüfen** kompiliert sie und meldet Fehler mit Zeilennummer, **Speichern** schreibt sie. Neben den Schaltflächen sehen Sie, wie viele Regeln sie enthält und das Datum der letzten Änderung.
- **YARA-Forge-Regeln**: die öffentliche Sammlung von YARAHQ, bereits auf die für Android nützlichen Signaturen gefiltert. **Android-YARA-Regeln herunterladen** lädt (oder aktualisiert) sie nach `tools\yara-forge`. Die Karte zeigt, wie viele Regeln aktiv sind, und das Datum der letzten Aktualisierung, grün wenn aktuell und gelb nach 30 Tagen. Jede Sammlung behält ihre eigene Lizenz.

Im Bericht wird jeder YARA-Treffer mit dem Regelnamen aufgeführt, und der Abschnitt *Engines und Datenbanken* nennt die YARA-Version und das Datum der verwendeten Regeln.

## 6. Stalkerware

![Stalkerware](08-stalkerware.png)

Stalkerware sind versteckte Überwachungs-Apps. Die Seite verwaltet die von Echap (Coalition Against Stalkerware) gepflegte Datenbank der **Indikatoren**: Paketnamen, Signaturzertifikate und Befehlsserver der bekannten Familien.

- **Datenbank der Stalkerware-Indikatoren**: **Indikatoren herunterladen / aktualisieren** lädt sie nach `tools\stalkerware-indicators`. Die Karte zeigt, wie viele Familien sie enthält, und das Datum der Aktualisierung, grün oder gelb wie auf den anderen Seiten.
- **Bekannte Familien**: die Liste der Familien mit dem Suchfeld nach Name, Paket oder Domain.
- **Eigene Indikatoren**: ein Editor im selben Format wie die offizielle Datei (`stalkerware_custom.yaml`), um Familien aus eigenen Fällen hinzuzufügen. **Laden**, **Prüfen** und **Speichern** wie bei den YARA-Regeln.

Während des Scans wird jede App mit Paketen, Zertifikaten und Servern verglichen: Ein Treffer ist ein starkes Signal, erscheint bereits im [Vorscan](#8-scan-vorscan-und-auswahl-der-apps) und bringt die App auf die Stufe HOCH. Sind die Indikatoren nicht heruntergeladen, wird die Prüfung übersprungen, und der Bericht sagt das.

## 7. Threat Intel

![Threat Intel](09-intel.png)

Die Seite bündelt die Prüfungen gegen Datenbanken bekannter Bedrohungen und die langsameren optionalen Analysen.

- **abuse.ch · ThreatFox, URLhaus, MalwareBazaar**: Geben Sie Ihren kostenlosen **Auth-Key** ein (erhältlich auf abuse.ch) und drücken Sie **Speichern**. **Feeds herunterladen / aktualisieren** lädt nach `tools\threat-intel` die Befehlsserver von Malware, die Seiten, die Malware verteilen, und die Fingerabdrücke bekannter schädlicher Dateien; der Vergleich findet auf dem PC statt, die von den Apps kontaktierten Domains verlassen den Computer nicht. Das Kästchen **Online-Abfragen** fügt für jede App die Suche des APK-Fingerabdrucks auf MalwareBazaar und der ungewöhnlichen Domains auf ThreatFox und URLhaus hinzu. Bei Filesharing-Seiten zählt nur der exakte Link, nie die ganze Seite.
- **Domainalter (RDAP)**: Mit aktiviertem Kästchen werden für jede App die Registrierungsdaten von bis zu 15 ungewöhnlichen Domains abgefragt: Eine vor wenigen Tagen registrierte Domain ist ein verdächtiges Signal. Die Ergebnisse bleiben 30 Tage im Cache.
- **Tiefe Code-Analyse**: rekonstruiert mit androguard, wer die sensiblen APIs aufruft (SMS, Aufnahme, Standort, Kontakte…). Sie ist langsam: Mit dem Feld **MB** können Sie Apps überspringen, deren Code diese Größe überschreitet.
- **Caches**: Die Ergebnisse von VirusTotal und abuse.ch/RDAP werden für die eingestellte Anzahl von Tagen wiederverwendet, damit wiederholte Scans die Kontingente der Schlüssel nicht aufbrauchen. **Aktualisieren** liest die Größen neu, die beiden Schaltflächen **Leeren** löschen die Caches.

Die Funktionen, die externe Dienste kontaktieren, sind alle optional und senden nur das Nötige: SHA-256-Fingerabdrücke und Domainnamen, nie Dateien.

## 8. Scan: Vorscan und Auswahl der Apps

Die Seite **Scan** (siehe Abbildung in [Kapitel 3](#3-das-hauptfenster)) hat vier Karten.

**Scan-Optionen**

- **System-Apps einbeziehen**: analysiert auch die vorinstallierten Apps (viele und meist risikoarm).
- **APKs in /sdcard suchen**: sucht im Telefonspeicher gespeicherte, nicht installierte APK-Dateien.
- **App-Limit**: analysiert nur die ersten N gewählten Apps (0 = kein Limit).

**VirusTotal**: Geben Sie Ihren API-Schlüssel ein, drücken Sie **Schlüssel speichern** und kreuzen Sie **VirusTotal-Prüfung aktivieren** an. Es wird nur der SHA-256-Fingerabdruck jeder APK gesendet, nie die Datei. Kostenlose Schlüssel erlauben 4 Abfragen pro Minute: Die Ergebnisse bleiben für die auf der Seite Threat Intel eingestellten Tage im Cache.

**Scan ausführen**

1. Verbinden Sie das Telefon und warten Sie, bis die Kopfzeile *ADB ready* mit dem Namen des Telefons zeigt.
2. Drücken Sie **Vorscan**: Das Programm listet die installierten Apps alphabetisch im Reiter **App-Auswahl** auf. System-Apps erscheinen nur, wenn Sie *System-Apps einbeziehen* angekreuzt haben. Eine App, die einer bekannten Stalkerware entspricht, wird sofort rot markiert.

   ![App-Auswahl nach dem Vorscan](04-selection.png)

3. Kreuzen Sie die zu analysierenden Apps an. Die Schaltflächen **Alle**, **Keine** und **Nicht aus einem Store** (nur die nicht aus einem offiziellen Store installierten, also die verdächtigsten Apps) helfen bei der Auswahl; das Feld **Filter** grenzt die Liste nach Name oder Installationsquelle ein.
4. Drücken Sie **Scan starten**. Der Balken rückt vor, und der Reiter **Protokoll** beschreibt jeden Schritt: die verwendeten oder übersprungenen Module (`[USED]`, `[SKIPPED]`, `[OFF]`), die kopierten Apps, die gefundenen Treffer. Der Scan läuft im Hintergrund: Das Fenster bleibt bedienbar. Das Schließen des Programms während eines Scans verlangt eine Bestätigung.

Wenn Sie das Programm schließen und wieder öffnen, vergleicht der nächste Scan die Apps mit dem vorherigen Scan desselben Telefons und meldet im Bericht die **neuen**, **entfernten** und **geänderten** Apps.

## 9. Die Ergebnisse

![Ergebnisse](05-results.png)

Am Ende des Scans zeigt die Karte **Ergebnisse** die Tabelle der Apps mit den Reitern **Alle Apps**, **Hoch**, **Mittel** und **Niedrig** (die Zahl daneben gibt an, wie viele Apps in jeder Gruppe sind). Für jede App: Risikostufe, Bewertung, Name, Paket und die wichtigsten Signale.

Ein **Doppelklick** auf eine Zeile öffnet die Details der App:

![Details einer App](06-detail.png)

- **Starke Signale**: die Hauptgründe für die Risikostufe (verstecktes Symbol, aktiver Bedienungshilfen-Dienst, bekannte Stalkerware, Exfiltrationskanal…).
- **Belege**: alle Beobachtungen mit den Punkten, die sie zur Bewertung beigetragen haben.
- **YARA**: die Regeln, die die App erkannt haben.
- **VirusTotal**, **SHA-256**, **Installiert von**, **Pfad** auf dem Telefon.

**Detail-PDF öffnen** öffnet den Bericht der einzelnen App; **Bericht öffnen** in der Karte *Scan ausführen* öffnet die Zusammenfassung des gesamten Scans.

## 10. Die Berichte

Jeder Scan erstellt einen Ordner in `reports\` mit:

| Datei | Inhalt |
|-------|--------|
| `00_summary.pdf` | Zusammenfassung: Zustand des Telefons, Apps nach Risikostufe, kritische Signale, Änderungen seit dem vorherigen Scan, Methode und Quellen, mit Links zu den Detail-PDFs |
| `apps\*.pdf` | ein PDF pro analysierter App: Berechtigungen, Komponenten, verdächtige Zeichenketten, YARA, Indikatoren, Threat Intel, Datei-Hashes und Zertifikate |
| `scan.json` | alle Daten des Scans in maschinenlesbarem Format |
| IOC-Exporte | gefundene Domains, IPs und Hashes für andere Werkzeuge |

Jedes PDF enthält den Abschnitt **Verwendete Engines und Datenbanken**: Für ApkScanner, ADB, androguard, YARA, die YARA-Forge-Regeln, die Stalkerware-Indikatoren, die abuse.ch-Feeds, VirusTotal, RDAP und die tiefe Analyse nennt er Version oder Datum und ob das Modul **verwendet**, **übersprungen** (nicht heruntergeladen) oder **deaktiviert** war. So lässt sich ein Ergebnis immer auf die an jenem Tag verwendeten Regeln und Indikatoren zurückführen.

Die Berichte sind in der Sprache, die zum Zeitpunkt des Scans eingestellt war.

## 11. Bewertung und Risikostufen

Jede Beobachtung addiert Punkte zur Bewertung der App: gefährliche Berechtigungen, Bedienungshilfen- oder Geräteadministrator-Dienste, Autostart, verstecktes Symbol, dynamisches Laden von Code, Shell-Befehle, Packer, Exfiltrationskanäle (Telegram-Bots, Discord-Webhooks, ngrok, Pastebin…), YARA-Treffer, Stalkerware-Indikatoren, Meldungen von VirusTotal und abuse.ch, kürzlich registrierte Domains, Nachahmung des Namens einer bekannten App.

| Stufe | Unbekannte Apps | Apps vertrauenswürdiger Anbieter |
|-------|-----------------|----------------------------------|
| **HOCH** (rot) | Bewertung ≥ 35 | Bewertung ≥ 25 |
| **MITTEL** (gelb) | Bewertung ≥ 15 | Bewertung ≥ 12 |
| **NIEDRIG** | darunter | darunter |

System-Apps sind immer NIEDRIG, außer bei starken Signalen. Einige Signale (bekannte Stalkerware, bekanntes schädliches Muster, Stalkerware-Profil mit verstecktem Symbol und aktiven Überwachungsrechten) führen direkt zur Stufe HOCH.

> Die Ergebnisse sind zu überprüfende Hinweise, keine Beweise: Eine App auf Stufe HOCH verdient eine Prüfung, ist aber nicht automatisch schädlich, und eine App auf Stufe NIEDRIG ist nicht garantiert harmlos.

## 12. Handbuch und Info

![Das Handbuch im Programm](11-manual.png)

Die Seite **Handbuch** zeigt diesen Text in der Sprache der Oberfläche. Links stehen das Inhaltsverzeichnis der Kapitel (Klick springt dorthin) und das Suchfeld: Geben Sie mindestens zwei Buchstaben ein, die Treffer werden im Text und in den Tabellen hervorgehoben, **Eingabe** oder ▼ geht zum nächsten, **Umschalt+Eingabe** oder ▲ zum vorherigen, **Esc** leert die Suche. Ein Klick auf ein Bild öffnet es in voller Größe. Die Handbuchdateien liegen in `docs\manual\<Sprache>\MANUAL.md`.

![Info](12-about.png)

Die Seite **Info** nennt Version, Autor und Lizenz, mit den Links, um die **Nutzungsbedingungen** erneut zu lesen, die **Lizenzen Dritter** und den **Lizenzordner** zu öffnen, sowie das Datum, an dem Sie die Bedingungen akzeptiert haben.

## 13. Datenschutz und Lizenzen

ApkScanner arbeitet lokal und sendet nichts an den Autor. Die optionalen Funktionen, die externe Dienste kontaktieren, senden nur die nötigen Daten: VirusTotal und MalwareBazaar erhalten den SHA-256-Fingerabdruck der Dateien, ThreatFox, URLhaus und RDAP die Domainnamen. Die vom Telefon kopierten APK-Dateien werden am Ende des Scans gelöscht; die Berichte bleiben in `reports\`, bis Sie sie löschen.

Das Programm wird unter der GNU GPL v3 mit zusätzlichen Namensnennungsbedingungen vertrieben (Dateien `LICENSE` und `NOTICE`). ADB, die YARA-Forge-Regeln, die Stalkerware-Indikatoren und die abuse.ch-Feeds sind nicht im Programm enthalten: Sie werden von den offiziellen Quellen heruntergeladen und behalten ihre eigenen Lizenzen (`THIRD_PARTY_LICENSES.md` und Ordner `licenses`).

## 14. Häufige Probleme

**Die Kopfzeile sagt „Kein Gerät verbunden“.** Prüfen Sie das Kabel (es muss ein Datenkabel sein), ob USB-Debugging aktiv ist und ob Sie auf dem Telefon die Berechtigungsanfrage mit *OK* beantwortet haben. Drücken Sie dann ↻ oder **Gerät aktualisieren** auf der Seite Werkzeuge. Manche Telefone verlangen, die USB-Verbindung auf *Dateiübertragung* zu stellen.

**„Unauthorized“ (nicht autorisiert).** Entsperren Sie den Bildschirm des Telefons und akzeptieren Sie die USB-Debugging-Anfrage; erscheint sie nicht, deaktivieren und reaktivieren Sie USB-Debugging oder widerrufen Sie die USB-Berechtigungen in den *Entwickleroptionen*.

**Der Eintrag Werkzeuge ist rot.** ADB wurde nicht heruntergeladen: Öffnen Sie Werkzeuge und drücken Sie **ADB herunterladen / aktualisieren**.

**Ein Punkt ist gelb.** Die Datenbank ist älter als 30 Tage: Öffnen Sie die Seite und drücken Sie die Aktualisierungsschaltfläche. Der Scan funktioniert trotzdem mit den vorhandenen Daten.

**Im Bericht ist ein Modul „übersprungen“.** Es war zum Zeitpunkt des Scans nicht heruntergeladen: Laden Sie es herunter und scannen Sie erneut.

**VirusTotal antwortet mit einem Kontingentfehler.** Kostenlose Schlüssel erlauben 4 Anfragen pro Minute und 500 pro Tag: Wählen Sie weniger Apps oder warten Sie; bereits erhaltene Ergebnisse bleiben im Cache.

**Der Scan ist langsam.** Die tiefe Analyse und die Online-Abfragen verlängern die Dauer: Deaktivieren Sie sie auf der Seite Threat Intel oder erhöhen Sie das MB-Limit, um die größten Apps zu überspringen.

**Die Berichte sind in der falschen Sprache.** Die Sprache gilt für nach der Änderung gestartete Scans: Ändern Sie die Sprache unter Werkzeuge und scannen Sie erneut.
