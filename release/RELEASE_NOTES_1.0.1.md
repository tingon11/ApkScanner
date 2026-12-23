# ApkScanner 1.0.1

**Android APK Risk Scanner for Windows 11** · bug-fix release · open source (GNU GPL v3)

## What's fixed

- **Threat Intel feeds no longer hang.** Downloading or updating the
  ThreatFox and URLhaus feeds could stay on "Downloading…" forever when the
  abuse.ch server stopped sending data mid-transfer. A stalled connection is
  now dropped after 60 seconds and the download resumes where it stopped (up to
  4 attempts, 15 minutes at most); if it still fails, the error is shown in the
  log and the button is enabled again.
- The date of each feed is saved as soon as that feed finishes, so a failure on
  URLhaus no longer hides a successful ThreatFox update.
- A progress bar under the Download button shows MB downloaded, percentage and speed.

## Download and start

1. Download `ApkScanner-1.0.1-windows-x64.zip` and extract it to a folder.
2. Run `ApkScanner.exe`, choose the language and accept the terms of use.
3. In **Tools**, press **Download / Update ADB**. Optionally download the
   YARA-Forge rules, stalkerware indicators and threat-intel feeds from their
   pages.
4. Enable USB debugging on the phone, connect it and start the scan.

ADB, the rules and the feeds are not included in the package: they keep their
own licenses and are downloaded from their official sources only when you ask.

## Verify the download

The SHA-256 checksum of the zip is in `ApkScanner-1.0.1-windows-x64.zip.sha256`.
In PowerShell:

```powershell
Get-FileHash .\ApkScanner-1.0.1-windows-x64.zip -Algorithm SHA256
```

## Requirements

Windows 10 or 11, 64-bit. An Android phone with USB debugging enabled.

## License

GNU GPL v3 with additional attribution terms (section 7). The source code is
available in this repository. Use ApkScanner only on phones you own or are
authorised to analyse.

See `CHANGELOG.md` for the full list of changes.

---

# ApkScanner 1.0.1 (italiano)

**Scanner di rischio per APK Android, per Windows 11** · versione correttiva · open source (GNU GPL v3)

## Correzioni

- **I feed di Threat Intel non si bloccano più.** Il download o
  l'aggiornamento dei feed ThreatFox e URLhaus poteva restare per sempre su
  "Download in corso…" quando il server di abuse.ch smetteva di inviare dati a
  metà. Ora una connessione ferma viene chiusa dopo 60 secondi e il download
  riprende dal punto raggiunto (fino a 4 tentativi, al massimo 15 minuti); se
  non riesce, l'errore compare nel log e il pulsante torna attivo.
- La data di ciascun feed viene salvata appena quel feed è completo, così un
  errore su URLhaus non nasconde più un aggiornamento riuscito di ThreatFox.
- Una barra di avanzamento sotto il pulsante Download mostra MB scaricati, percentuale e velocità.

## Download e avvio

1. Scarica `ApkScanner-1.0.1-windows-x64.zip` ed estrailo in una cartella.
2. Avvia `ApkScanner.exe`, scegli la lingua e accetta le condizioni d'uso.
3. In **Strumenti** premi **Scarica / Aggiorna ADB**. Se vuoi, scarica dalle
   rispettive pagine le regole YARA-Forge, gli indicatori stalkerware e i feed
   di threat intelligence.
4. Attiva il debug USB sul telefono, collegalo e avvia la scansione.

ADB, le regole e i feed non sono inclusi nel pacchetto: hanno licenze proprie e
si scaricano dalle fonti ufficiali solo quando lo chiedi tu.

## Verifica del download

L'impronta SHA-256 dello zip è nel file `ApkScanner-1.0.1-windows-x64.zip.sha256`.
In PowerShell:

```powershell
Get-FileHash .\ApkScanner-1.0.1-windows-x64.zip -Algorithm SHA256
```

## Requisiti

Windows 10 o 11 a 64 bit. Un telefono Android con il debug USB attivo.

## Licenza

GNU GPL v3 con termini aggiuntivi di attribuzione (sezione 7). Il codice
sorgente è disponibile in questo repository. Usa ApkScanner solo su telefoni
tuoi o che sei autorizzato ad analizzare.

L'elenco completo delle modifiche è in `CHANGELOG.md`.
