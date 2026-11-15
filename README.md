# ApkScanner

**Android APK Risk Scanner for Windows 11** · [Leggi in italiano](README.it.md)

ApkScanner connects to an Android phone over USB (ADB), copies the installed
apps to the PC and analyses them **statically**, without running them. It flags
apps that may be harmful (stalkerware, spyware, banking trojans, adware) and
produces a PDF and JSON report for each scan.

The phone is never modified: every ADB query is read-only, and the copied APK
files are deleted when the scan ends.

## What it checks

- **Permissions and manifest**: dangerous permissions, accessibility and
  device-admin services, boot receivers, hidden launcher icon.
- **Code**: dynamic code loading, shell commands and root access, packers,
  data-exfiltration channels (Telegram bots, Discord webhooks, ngrok, pastebin…),
  embedded URLs and IP addresses.
- **YARA**: custom rules in `yara.conf` and, optionally, the YARA-Forge rule
  sets.
- **Stalkerware**: package names, signing certificates and C2 servers of known
  stalkerware (Echap indicators, CC BY 4.0).
- **Threat intelligence**: ThreatFox, URLhaus and MalwareBazaar (abuse.ch),
  domain age via RDAP, and optionally VirusTotal by hash only.
- **Phone state**: Android version and patch level, developer options, unknown
  sources, active device admins and accessibility services.
- **Deep analysis** (optional, slower): a call graph of sensitive APIs built
  with androguard.

Every report lists the versions of the engines and databases used for the scan
(YARA, YARA-Forge, stalkerware indicators, threat-intel feeds), and whether each
one was used or skipped.

## Requirements

- Windows 10 or 11 (also runs on Linux and macOS, without the Windows 11 frame)
- Python 3.11 or newer
- An Android phone with **USB debugging** enabled

## Installation

```bash
pip install -r requirements.txt
python scan.py
```

On first launch ApkScanner asks for the **language** (English, Italiano,
Deutsch, Français, Español, Nederlands, Polski, Ελληνικά, Shqip) and shows the
**terms of use**, which must be read and accepted to continue.

The modules below are downloaded from their official sources, from the pages
on the left, and are not included with the program:

| Page | Module | Status colour |
|------|--------|---------------|
| Tools | ADB (Google Platform-Tools) | red if missing |
| YARA Rules | YARA-Forge rules | green ≤ 30 days, yellow older, red missing |
| Stalkerware | Echap indicators | green ≤ 30 days, yellow older, red missing |
| Threat Intel | abuse.ch feeds (free Auth-Key) | green ≤ 30 days, yellow older, red missing |

## Usage

1. Connect the phone with USB debugging enabled and accept the prompt on the
   phone.
2. On the **Scan** page press **Pre-scan** to list the apps, choose the ones to
   analyse (or all of them) and press **Start Scan**.
3. When the scan finishes, the results table opens. Double-click an app to see
   the details, or open the PDF report from `reports/`.

## Manual

The **Manual** page in the left bar shows the full user manual, with screenshots, in the language of the interface (`docs/manual/<language>/MANUAL.md`, nine languages). It has a chapter index and a text search (Ctrl+F).

## Building the executable

```bash
pip install -r requirements-build.txt
python build.py
```

The result is in `final_dist/ApkScanner/`: a normal PyInstaller executable
with the unmodified source modules (no encryption or obfuscation). The build includes `LICENSE`,
`NOTICE`, `THIRD_PARTY_LICENSES.md`, `TERMS.md` and the `licenses/` folder with
the license of every bundled library. It never includes ADB, the downloaded
rules and feeds, the reports or `config.json`.

## Privacy

ApkScanner works locally and sends nothing to the author. Optional online
checks send only what they need: file hashes to VirusTotal and MalwareBazaar,
domains to ThreatFox, URLhaus and RDAP. Reports can contain personal data from
the analysed phone: keep them safe.

Use ApkScanner only on phones you own or are authorised to analyse.

## License

GNU GPL v3 with additional attribution terms (section 7): see
[`LICENSE`](LICENSE) and [`NOTICE`](NOTICE). Third-party components:
[`THIRD_PARTY_LICENSES.md`](THIRD_PARTY_LICENSES.md). Terms of use:
[`TERMS.md`](TERMS.md).

Andrea Cumini - andrea@osintinfo.net - www.osintinfo.net
