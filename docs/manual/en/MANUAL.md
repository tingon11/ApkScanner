# ApkScanner — User manual

ApkScanner checks the apps installed on an Android phone connected to the PC with a USB cable. It copies the APK files of the apps to the PC, analyses them **without running them** (permissions, code, signatures, YARA rules, stalkerware and known-threat indicators), gives each app a risk score and produces a PDF and JSON report. The phone is not modified: ADB queries are read-only and the copied files are deleted when the scan ends.

## Contents

1. [Before you start](#1-before-you-start)
2. [First launch: language and terms of use](#2-first-launch-language-and-terms-of-use)
3. [The main window](#3-the-main-window)
4. [Tools: ADB, reports, phone and language](#4-tools-adb-reports-phone-and-language)
5. [YARA rules](#5-yara-rules)
6. [Stalkerware](#6-stalkerware)
7. [Threat Intel](#7-threat-intel)
8. [Scan: pre-scan and app selection](#8-scan-pre-scan-and-app-selection)
9. [The results](#9-the-results)
10. [The reports](#10-the-reports)
11. [Score and risk levels](#11-score-and-risk-levels)
12. [Manual and About](#12-manual-and-about)
13. [Privacy and licenses](#13-privacy-and-licenses)
14. [Troubleshooting](#14-troubleshooting)

---

## 1. Before you start

You need:

- a PC with Windows 10 or 11 (ApkScanner also runs on Linux and macOS, without the Windows 11 frame);
- an Android phone and a USB **data** cable (some cables only charge);
- on the phone, **USB debugging** enabled: *Settings › About phone*, tap *Build number* seven times to unlock *Developer options*, then in *Developer options* enable *USB debugging*.

At the first connection the phone asks **"Allow USB debugging?"**: unlock the screen, tick *Always allow from this computer* and tap *OK*.

ApkScanner installs nothing in the system: ADB and the databases live in the `tools` folder next to the program and are downloaded from the program's pages (see chapters [4](#4-tools-adb-reports-phone-and-language), [5](#5-yara-rules), [6](#6-stalkerware) and [7](#7-threat-intel)). Without ADB no scan is possible: download it first.

> Use ApkScanner only on phones you own or are authorised to analyse. Reports can contain personal data: keep them safe.

## 2. First launch: language and terms of use

The first time you open the program a window appears that cannot be closed or sent behind the others.

1. **Choose the language.** The buttons show the nine available languages: Italiano, English, Deutsch, Français, Español, Nederlands, Polski, Ελληνικά, Shqip. The language applies to the interface, to this manual and to the PDF reports; it can be changed later on the Tools page.

   ![Language choice](01-language.png)

2. **Read the terms of use.** The text is in the chosen language. The **I accept** button is enabled only after you have scrolled the text to the end. **I decline** closes the program. The *Choose your language* link at the bottom left goes back to step 1.

   ![Terms of use](02-terms.png)

The acceptance is saved in `config.json` with the version of the terms and the date: the window appears again only when the terms change version. The terms can be read again at any time from the [About](#12-manual-and-about) page.

## 3. The main window

![The Scan page](03-scan.png)

The window has three parts.

- **Header**: the logo, the version and, on the right, the **status of ADB and of the phone**. The dot stays red until a phone is ready. The ↻ button looks for the phone again.
- **Left bar**: the pages of the program. The ≡ button at the bottom collapses it to the short codes.
- **Page**: the content of the chosen entry.

Four entries of the bar have a **status dot**:

| Entry | Green | Yellow | Red |
|-------|-------|--------|-----|
| YARA Rules | YARA-Forge rules updated less than 30 days ago | downloaded more than 30 days ago | not downloaded |
| Stalkerware | indicators updated less than 30 days ago | older than 30 days | not downloaded |
| Threat Intel | feeds updated less than 30 days ago | older than 30 days | not downloaded |
| Tools | — | — | ADB not downloaded |

The same dates appear, in the same colour, in the cards of the respective pages. Hovering the dot shows the full status.

At the bottom, the **footer** shows the last status message on the left and the author of the program on the right.

## 4. Tools: ADB, reports, phone and language

![Tools](10-tools.png)

- **Android Platform-Tools (ADB)**: the tool the PC uses to talk to the phone. **Download / Update ADB** downloads it from Google's official site into `tools\platform-tools`. While it is missing, the card and the *Tools* entry are red and the scan does not start. If ADB is already installed on the system, that one is used.
- **Reports**: each scan has its own folder in `reports\` (see [chapter 10](#10-the-reports)). **Open reports folder** opens it in File Explorer.
- **Device**: **Refresh device** looks for the phone again, for example after authorising USB debugging on the screen.
- **Language**: changes the language of the interface, of the manual and of the reports of the next scans. The window is rebuilt immediately, without losing the log and the results.

## 5. YARA rules

![YARA rules](07-yara.png)

YARA rules describe byte sequences and strings typical of malware and spyware. ApkScanner applies them to every APK and to the executable files inside it.

- **Custom YARA rules (yara.conf)**: an editor for your own rules, in the `yara.conf` file next to the program. **Load** re-reads the file, **Validate** compiles it and reports errors with the line number, **Save** writes it. Next to the buttons you see how many rules it contains and the date of the last change.
- **YARA-Forge rules**: the public collection by YARAHQ, already filtered to the signatures useful for Android. **Download Android YARA Rules** downloads (or updates) it into `tools\yara-forge`. The card shows how many rules are active and the date of the last update, green if recent and yellow after 30 days. Each ruleset keeps its own license.

In the report, every YARA match is listed by rule name, and the *Engines and databases* section gives the YARA version and the date of the rules used.

## 6. Stalkerware

![Stalkerware](08-stalkerware.png)

Stalkerware are hidden surveillance apps. The page manages the database of **indicators** maintained by Echap (Coalition Against Stalkerware): package names, signing certificates and command servers of the known families.

- **Stalkerware indicators database**: **Download / Update indicators** downloads it into `tools\stalkerware-indicators`. The card shows how many families it contains and the date of the update, green or yellow as on the other pages.
- **Known families**: the list of the families, with the search box by name, package or domain.
- **Custom indicators**: an editor in the same format as the official file (`stalkerware_custom.yaml`) to add families seen in your own cases. **Load**, **Validate** and **Save** as for the YARA rules.

During the scan every app is compared with packages, certificates and servers: a match is a strong signal, already appears in the [pre-scan](#8-scan-pre-scan-and-app-selection) and takes the app to the HIGH level. If the indicators are not downloaded, the check is skipped and the report says so.

## 7. Threat Intel

![Threat Intel](09-intel.png)

The page gathers the checks against known-threat databases and the slower optional analyses.

- **abuse.ch · ThreatFox, URLhaus, MalwareBazaar**: enter your free **Auth-Key** (obtained on abuse.ch) and press **Save**. **Download / Update feeds** downloads into `tools\threat-intel` the malware command servers, the malware-distribution sites and the fingerprints of known malicious files; the comparison happens on the PC, the domains contacted by the apps never leave the computer. The **Online lookups** box adds, for each app, the lookup of the APK fingerprint on MalwareBazaar and of the unusual domains on ThreatFox and URLhaus. On file-sharing sites only the exact link counts, never the whole site.
- **Domain age (RDAP)**: with the box ticked, for each app the registration dates of up to 15 non-mainstream domains are looked up: a domain registered a few days ago is a suspicious signal. Results are cached for 30 days.
- **Deep code analysis**: reconstructs, with androguard, who calls the sensitive APIs (SMS, recording, location, contacts…). It is slow: with the **MB** field you can skip the apps whose code exceeds that size.
- **Caches**: VirusTotal and abuse.ch/RDAP results are reused for the number of days set, so repeated scans do not use up the quotas of the keys. **Refresh** re-reads the sizes, the two **Clear** buttons delete the caches.

The features that contact external services are all optional and send only what they need: SHA-256 fingerprints and domain names, never files.

## 8. Scan: pre-scan and app selection

The **Scan** page (see the figure in [chapter 3](#3-the-main-window)) has four cards.

**Scan options**

- **Include system apps**: also analyses the preinstalled apps (many, and usually low risk).
- **Scan /sdcard for APKs**: looks for APK files saved in the phone storage, not installed.
- **App limit**: analyses only the first N chosen apps (0 = no limit).

**VirusTotal**: enter your API key, press **Save key** and tick **Enable VirusTotal lookup**. Only the SHA-256 fingerprint of each APK is sent, never the file. Free keys allow 4 lookups per minute: results are cached for the number of days set on the Threat Intel page.

**Run scan**

1. Connect the phone and wait until the header shows *ADB ready* with the name of the phone.
2. Press **Pre-scan**: the program lists the installed apps, in alphabetical order, in the **App selection** tab. System apps appear only if you ticked *Include system apps*. An app matching a known stalkerware is marked in red right away.

   ![App selection after the pre-scan](04-selection.png)

3. Tick the apps to analyse. The **All**, **None** and **Not from a store** buttons (only the apps not installed from an official store, the most suspicious ones) help choosing; the **Filter** field narrows the list by name or by installer.
4. Press **Start Scan**. The bar advances and the **Log** tab tells every step: the modules used or skipped (`[USED]`, `[SKIPPED]`, `[OFF]`), the apps copied, the matches found. The scan runs in the background: the window stays usable. Closing the program during a scan asks for confirmation.

If you close and reopen the program, the next scan compares the apps with the previous scan of the same phone and reports the **new**, **removed** and **changed** apps.

## 9. The results

![Results](05-results.png)

When the scan ends the **Results** card shows the table of the apps, with the **All apps**, **High**, **Medium** and **Low** tabs (the number next to each one tells how many apps are in that group). For each app: risk level, score, name, package and the main signals.

A **double-click** on a row opens the app's detail:

![Detail of an app](06-detail.png)

- **Strong signals**: the main reasons for the risk level (hidden icon, active accessibility service, known stalkerware, exfiltration channel…).
- **Evidence**: all the observations, with the points they added to the score.
- **YARA**: the rules that recognised the app.
- **VirusTotal**, **SHA-256**, **Installer**, **Path** on the phone.

**Open detail PDF** opens the report of the single app; **Open report** in the *Run scan* card opens the summary of the whole scan.

## 10. The reports

Each scan creates a folder in `reports\` with:

| File | Content |
|------|---------|
| `00_summary.pdf` | summary: phone state, apps by risk level, critical signals, changes since the previous scan, method and sources, with the links to the detail PDFs |
| `apps\*.pdf` | one PDF for each analysed app: permissions, components, suspicious strings, YARA, indicators, threat intel, file hashes and certificates |
| `scan.json` | all the data of the scan in a machine-readable format |
| IOC exports | domains, IPs and hashes found, for other tools |

Every PDF contains the **Engines and databases used** section: for ApkScanner, ADB, androguard, YARA, the YARA-Forge rules, the stalkerware indicators, the abuse.ch feeds, VirusTotal, RDAP and the deep analysis it gives the version or date and whether the module was **used**, **skipped** (not downloaded) or **off**. So a result can always be traced back to the rules and indicators in use that day.

Reports are in the language set at the time of the scan.

## 11. Score and risk levels

Every observation adds points to the app's score: dangerous permissions, accessibility or device-admin services, start at boot, hidden icon, dynamic code loading, shell commands, packers, exfiltration channels (Telegram bots, Discord webhooks, ngrok, pastebin…), YARA matches, stalkerware indicators, VirusTotal and abuse.ch detections, recently registered domains, imitation of the name of a famous app.

| Level | Unknown apps | Apps by trusted publishers |
|-------|--------------|----------------------------|
| **HIGH** (red) | score ≥ 35 | score ≥ 25 |
| **MEDIUM** (yellow) | score ≥ 15 | score ≥ 12 |
| **LOW** | below | below |

System apps are always LOW, unless there are strong signals. Some signals (known stalkerware, known malicious sample, stalkerware-like profile with hidden icon and active monitoring privileges) lead directly to the HIGH level.

> The results are indications to verify, not proof: an app at the HIGH level deserves a check, it is not automatically harmful, and an app at the LOW level is not guaranteed harmless.

## 12. Manual and About

![The manual inside the program](11-manual.png)

The **Manual** page shows this text in the language of the interface. On the left are the index of the chapters (click to jump) and the search box: type at least two letters, the matches are highlighted in the text and in the tables, **Enter** or ▼ goes to the next one, **Shift+Enter** or ▲ to the previous one, **Esc** clears the search. Clicking an image opens it at full size. The manual files are in `docs\manual\<language>\MANUAL.md`.

![About](12-about.png)

The **About** page gives version, author and license, with the links to read the **Terms of use** again, open the **Third-party licenses** and the **Licenses folder**, and the date on which you accepted the terms.

## 13. Privacy and licenses

ApkScanner works locally and sends nothing to the author. The optional features that contact external services send only the necessary data: VirusTotal and MalwareBazaar receive the SHA-256 fingerprint of the files, ThreatFox, URLhaus and RDAP the domain names. The APK files copied from the phone are deleted at the end of the scan; the reports stay in `reports\` until you delete them.

The program is distributed under the GNU GPL v3 with additional attribution terms (files `LICENSE` and `NOTICE`). ADB, the YARA-Forge rules, the stalkerware indicators and the abuse.ch feeds are not included in the program: they are downloaded from the official sources and keep their own licenses (`THIRD_PARTY_LICENSES.md` and the `licenses` folder).

## 14. Troubleshooting

**The header says "No device connected".** Check the cable (it must be a data cable), that USB debugging is enabled and that on the phone you answered *OK* to the authorisation request. Then press ↻ or **Refresh device** on the Tools page. Some phones need the USB connection set to *File transfer*.

**"Unauthorized".** Unlock the phone screen and accept the USB debugging request; if it does not appear, disable and re-enable USB debugging or revoke the USB authorisations in *Developer options*.

**The Tools entry is red.** ADB has not been downloaded: open Tools and press **Download / Update ADB**.

**A dot is yellow.** The database is older than 30 days: open the page and press the update button. The scan still works with the data you have.

**In the report a module is "skipped".** It was not downloaded at the time of the scan: download it and scan again.

**VirusTotal answers with a quota error.** Free keys allow 4 requests per minute and 500 per day: choose fewer apps or wait; results already obtained stay in the cache.

**The scan is slow.** Deep analysis and online lookups take longer: disable them on the Threat Intel page, or raise the MB limit to skip the largest apps.

**The reports are in the wrong language.** The language applies to scans started after the change: change the language in Tools and scan again.
