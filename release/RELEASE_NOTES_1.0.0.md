# ApkScanner 1.0.0

**Android APK Risk Scanner for Windows 11** · first public release · open source (GNU GPL v3)

ApkScanner connects to an Android phone over USB, copies the installed apps to
the PC and analyses them without running them. It flags apps that may be
harmful, such as stalkerware, spyware, banking trojans and adware, and writes a
PDF and JSON report for each scan. The phone is never modified.

## Highlights

- Windows 11 interface in nine languages, with a full illustrated manual.
- Static analysis of permissions, manifest and code, with optional deep
  analysis of sensitive API calls (androguard).
- Custom YARA rules and the YARA-Forge rule sets.
- Known stalkerware detection (Echap indicators) and threat intelligence from
  abuse.ch, RDAP and, optionally, VirusTotal (hashes only).
- Every report states which engines and databases were used, with versions and
  dates.

## Download and start

1. Download `ApkScanner-1.0.0-windows-x64.zip` and extract it to a folder.
2. Run `ApkScanner.exe`, choose the language and accept the terms of use.
3. In **Tools**, press **Download / Update ADB**. Optionally download the
   YARA-Forge rules, stalkerware indicators and threat-intel feeds from their
   pages.
4. Enable USB debugging on the phone, connect it and start the scan.

ADB, the rules and the feeds are not included in the package: they keep their
own licenses and are downloaded from their official sources only when you ask.

## Verify the download

The SHA-256 checksum of the zip is in `ApkScanner-1.0.0-windows-x64.zip.sha256`.
In PowerShell:

```powershell
Get-FileHash .\ApkScanner-1.0.0-windows-x64.zip -Algorithm SHA256
```

## Requirements

Windows 10 or 11, 64-bit. An Android phone with USB debugging enabled.

## License

GNU GPL v3 with additional attribution terms (section 7). The source code is
available in this repository. Use ApkScanner only on phones you own or are
authorised to analyse.

See `CHANGELOG.md` for the full list of changes.

---

# ApkScanner 1.0.0 (italiano)

**Scanner di rischio per APK Android, per Windows 11** · prima versione pubblica · open source (GNU GPL v3)

ApkScanner si collega a un telefono Android via USB, copia sul PC le app
installate e le analizza senza eseguirle. Segnala le app potenzialmente
dannose, come stalkerware, spyware, trojan bancari e adware, e produce un
report PDF e JSON per ogni scansione. Il telefono non viene mai modificato.

## In evidenza

- Interfaccia per Windows 11 in nove lingue, con manuale completo e illustrato.
- Analisi statica di permessi, manifest e codice, con analisi approfondita
  facoltativa delle chiamate sensibili (androguard).
- Regole YARA personalizzate e set di regole YARA-Forge.
- Riconoscimento degli stalkerware noti (indicatori Echap) e threat
  intelligence da abuse.ch, RDAP e, facoltativamente, VirusTotal (solo hash).
- Ogni report indica motori e banche dati usati, con versioni e date.

## Download e avvio

1. Scarica `ApkScanner-1.0.0-windows-x64.zip` ed estrailo in una cartella.
2. Avvia `ApkScanner.exe`, scegli la lingua e accetta le condizioni d'uso.
3. In **Strumenti** premi **Scarica / Aggiorna ADB**. Se vuoi, scarica dalle
   rispettive pagine le regole YARA-Forge, gli indicatori stalkerware e i feed
   di threat intelligence.
4. Attiva il debug USB sul telefono, collegalo e avvia la scansione.

ADB, le regole e i feed non sono inclusi nel pacchetto: hanno licenze proprie e
si scaricano dalle fonti ufficiali solo quando lo chiedi tu.

## Verifica del download

L'impronta SHA-256 dello zip è nel file `ApkScanner-1.0.0-windows-x64.zip.sha256`.
In PowerShell:

```powershell
Get-FileHash .\ApkScanner-1.0.0-windows-x64.zip -Algorithm SHA256
```

## Requisiti

Windows 10 o 11 a 64 bit. Un telefono Android con il debug USB attivo.

## Licenza

GNU GPL v3 con termini aggiuntivi di attribuzione (sezione 7). Il codice
sorgente è disponibile in questo repository. Usa ApkScanner solo su telefoni
tuoi o che sei autorizzato ad analizzare.

L'elenco completo delle modifiche è in `CHANGELOG.md`.
