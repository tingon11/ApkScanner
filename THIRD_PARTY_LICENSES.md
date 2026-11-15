# Third-party licenses — ApkScanner

ApkScanner itself is licensed under the **GNU GPL v3** with additional
attribution terms (see [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE)). Its terms of
use and disclaimer, accepted at first launch, are in [`TERMS.md`](TERMS.md)
(generated from `terms.py`).

This file lists the third-party components ApkScanner uses, bundles, or
downloads, and their licenses, with a note on GPLv3 compatibility. The full
license texts of everything bundled in the executable are collected in the
[`licenses/`](licenses/) folder by `scripts/collect_licenses.py` (run
automatically by `build.py`; `licenses/INDEX.md` lists name, version and
license of each package).

## Downloaded at runtime (never bundled)

| Component | Role | License | Source |
|-----------|------|---------|--------|
| Android SDK Platform-Tools (ADB) | talk to the phone | Android SDK License Agreement. Redistribution of the Google package is restricted, so ApkScanner downloads it from Google on the user's PC and never ships it | <https://developer.android.com/tools/releases/platform-tools> |
| YARA-Forge rules | detection signatures | Aggregate: each ruleset keeps its own license (Apache-2.0, MIT, BSD, DRL, CC-BY, GPL, …); the licenses travel with the `.yar` files | <https://github.com/YARAHQ/yara-forge> |
| Stalkerware indicators (Echap / Coalition Against Stalkerware) | package names, signing certificates and C2 servers of known stalkerware | **CC BY 4.0**: attribution shown in the Stalkerware page and in the "Method and sources" section of every report that uses the data; files stored unmodified | <https://github.com/AssoEchap/stalkerware-indicators> |
| ThreatFox / URLhaus / MalwareBazaar (abuse.ch) | malware C2 domains/IPs, malware-distribution hosts, known malware hashes | abuse.ch **fair use**: free for non-commercial use with the user's own free Auth-Key; commercial use may require a subscription; attribution shown in reports | <https://abuse.ch/> |
| RDAP (rdap.org and registry RDAP servers) | domain registration dates | public service, no key; attribution shown in reports | <https://rdap.org/> |
| VirusTotal | hash lookups (no upload) | VirusTotal API terms, user's own key | <https://www.virustotal.com/> |

These are separate programs and data, downloaded from their official sources
into `tools/` on the user's PC. They are **not** part of ApkScanner, are
**not** relicensed under the GPL, and are **not** included in the source
package or in the executable (`build.py` creates an empty `tools/`). ADB runs
as a separate executable (not linked), so its license does not affect
ApkScanner's.

## Python libraries used at runtime (`requirements.txt`)

| Library | License | GPLv3-compatible |
|---------|---------|:---:|
| androguard | Apache-2.0 | yes |
| CustomTkinter | MIT (includes the Roboto fonts, Apache-2.0) | yes |
| loguru | MIT | yes |
| Pillow | MIT-CMU (HPND) | yes |
| PyYAML | MIT | yes |
| reportlab | BSD-3-Clause (ReportLab) | yes |
| requests | Apache-2.0 | yes |
| yara-python | Apache-2.0 (libyara: BSD-3-Clause) | yes |

Main indirect dependencies (installed by pip with the libraries above; the
exact list depends on the androguard version and is in `licenses/INDEX.md`):

| Library | License | GPLv3-compatible |
|---------|---------|:---:|
| darkdetect | BSD-3-Clause | yes |
| packaging | Apache-2.0 / BSD-2-Clause | yes |
| certifi | **MPL-2.0** (file-level copyleft: the CA bundle stays under MPL, unmodified; source at <https://github.com/certifi/python-certifi>) | yes |
| urllib3, charset-normalizer | MIT | yes |
| idna | BSD-3-Clause | yes |
| cryptography | Apache-2.0 / BSD-3-Clause | yes |
| asn1crypto, colorama, mutf8 | MIT | yes |
| lxml | BSD-3-Clause (libxml2/libxslt: MIT) | yes |
| networkx, click, pydot | BSD-3-Clause / MIT | yes |
| matplotlib | PSF-based Matplotlib License | yes |
| numpy | BSD-3-Clause | yes |
| frida (androguard dependency, not used by ApkScanner) | wxWindows Library Licence 3.1 | yes |

Apache-2.0 is one-way compatible with GPLv3: combining these libraries with a
GPLv3 program results in a GPLv3 work, which is what ApkScanner is. MIT, BSD,
HPND, PSF and MPL-2.0 are compatible.

## Bundled in the standalone executable (`build.py` / PyInstaller)

| Component | License | Notes |
|-----------|---------|-------|
| CPython | PSF License Agreement | GPL-compatible |
| Tcl/Tk | Tcl/Tk License (BSD-style) | GPL-compatible |
| the libraries above | see tables | included in the frozen app |

## Build-time only (not shipped)

| Tool | License |
|------|---------|
| PyInstaller | GPL-2.0-or-later **with** the bootloader exception (permits shipping the frozen app under any license) |
| Panchang (ITF) | ITF Free Font License: used to render `assets/logo.png` and `assets/apkscanner.ico`, and at runtime only if installed on the PC; the font file is **not** distributed |

## Notes / checklist

- **Attribution** (GPL §7(b)): the author line *Andrea Cumini -
  andrea@osintinfo.net - www.osintinfo.net* is shown in the window footer and
  on the About page, and must stay legible in redistributed copies.
- **Name/logo** (GPL §7(e)): a modified version distributed to others must use
  a **different** name and logo than "ApkScanner".
- **`config.json` holds personal data** (VirusTotal / abuse.ch keys, language,
  terms acceptance). It is created on first launch and must not be published
  or included in a distribution; each user enters their own keys.
- **Source offer** (GPL §6): `build.py` packs the unmodified modules into the
  executable with PyInstaller (no encryption or obfuscation). Whoever
  distributes the `.exe` must also make the corresponding source (this
  repository) available to recipients, for example with a link next to the
  download.
- **Terms of use** (`terms.py`): accepted at first launch, saved with version
  and date in `config.json`, shown again when `TERMS_VERSION` changes, readable
  from the About page.
