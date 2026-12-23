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

The SHA-256 checksum of the zip is in `ApkScanner-1.0.1-windows-x64.zip.sha256`:

```
10cef15ba59f753602f082d20abfe0068f44f2bc9ae39e4590670e0637f34bf5
```

To check it in PowerShell:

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
