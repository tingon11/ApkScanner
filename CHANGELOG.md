# Changelog

All notable changes to ApkScanner are listed here.
The format follows [Keep a Changelog](https://keepachangelog.com/) and the
project uses [Semantic Versioning](https://semver.org/).

## [1.0.1] - 2026-12-23

### Fixed

- Threat Intel: downloading or updating the ThreatFox and URLhaus feeds could
  hang forever on "Downloading…" when the abuse.ch server stopped sending data
  mid-transfer. A watchdog now drops a stalled connection after 60 seconds and
  resumes the download where it stopped (up to 4 attempts, 15 minutes at most),
  then reports an error in the log instead of hanging.
- Threat Intel: the date of each feed is saved as soon as that feed finishes,
  so a failure on URLhaus no longer hides a successful ThreatFox update.

### Changed

- Threat Intel: a progress bar under the Download button shows the feed being downloaded, MB done out of the total, percentage and speed; progress is also written to the log every 5 MB.

## [1.0.0] - 2026-11-15

First public release, open source under the GNU GPL v3 with additional
attribution terms (see `LICENSE` and `NOTICE`).

### Added

- Windows 11 interface: frameless dark window, rounded corners, left
  navigation bar with coloured status dots for each module.
- Nine interface languages: English, Italiano, Deutsch, Français, Español,
  Nederlands, Polski, Ελληνικά, Shqip. The language is chosen at first launch.
- Terms of use and disclaimer, accepted at first launch and readable again from
  the About page.
- User manual in all nine languages, with screenshots, shown on the Manual page
  with a chapter index and text search.
- Stalkerware indicators (Echap) and threat-intelligence feeds (ThreatFox,
  URLhaus) checked during the scan when they have been downloaded.
- Every report lists the versions and dates of the engines and databases used
  (ADB, androguard, YARA, YARA-Forge, stalkerware indicators, feeds), with the
  reason when one was skipped.
- Status colours for downloadable modules: green when updated within 30 days,
  yellow when older, red when missing.
- Third-party licenses page and NOTICE shown in the built-in document viewer.
- `licenses/` folder with the license text of every bundled library.

### Changed

- ADB, YARA-Forge rules, stalkerware indicators and threat-intel feeds are
  downloaded only when the user presses their download button. Nothing is
  downloaded automatically at start-up.
- `build.py` produces a plain PyInstaller executable with the unmodified source
  modules: no encryption, obfuscation or anti-debug code.

### Fixed

- androguard failed to load in the Windows executable: its data files were not
  bundled, and it needs a valid standard output, which a windowed executable
  does not have. APK parsing now works in the executable.

### Removed

- Unused code and files, and the build-only dependencies pycryptodome, psutil
  and python-minifier.
