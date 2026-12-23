# !/usr/bin/env python3
# ApkScanner — scanner di rischio per app Android.  Copyright (C) 2026 Andrea Cumini <andrea@osintinfo.net>
# SPDX-License-Identifier: GPL-3.0-only
# GNU GPL v3 con termini aggiuntivi (attribuzione dell'autore): vedi LICENSE e NOTICE.
#
# Interfaccia grafica nello stile di AndrOsint (tema scuro "Seity"), dello stesso autore.
"""
ApkScanner – Android APK Risk Scanner – GUI (dark) with customtkinter + PDF report
---------------------------------------------------------------------------


• Extended threat detection beyond APK files
• Added VPN configuration checks
• Improved permission analysis
• Added file type detection for various threat vectors
"""
import csv
import os
import re
import sys
import json
import time
import shutil
import hashlib
import zipfile
import threading
import queue
import subprocess
import urllib.request
import platform
from dataclasses import dataclass, field
from typing import List, Optional, Tuple, Dict, Any, Set

# ---------------------------
# Third-party libs (optional)
# ---------------------------

import customtkinter as ctk

import scanner_ui as ui  # tema/interfaccia nello stile di AndrOsint
import apk_checks        # controlli statici aggiuntivi (manifest, esfiltrazione, packer...)
import device_checks     # stato del telefono e privilegi attivi via ADB
import indicators        # indicatori di stalkerware (Echap, CC BY 4.0)
import threat_intel      # ThreatFox / URLhaus / MalwareBazaar / RDAP
import deep_analysis     # call graph delle API sensibili (opzionale, lento)
import report_pdf        # report PDF con la grafica del programma
import i18n              # traduzioni (come DroidSnex): tr() e tr_auto()
import welcome           # primo avvio: lingua e termini d'uso (terms.py)
import manual            # manuale utente (docs/manual/<lingua>/MANUAL.md) dentro il programma
from i18n import tr, tr_auto


REPORTLAB_OK = True   # reportlab e' importato da report_pdf


# Messaggi di debug in console solo su richiesta: set APKSCANNER_DEBUG=1
DEBUG = os.environ.get("APKSCANNER_DEBUG", "").strip().lower() in ("1", "true", "yes", "on")


def _dbg(*args: Any) -> None:
    if DEBUG:
        print(*args)


# Eseguibile senza console (PyInstaller --windowed): sys.stdout e sys.stderr sono None.
# androguard legge sys.stdout.write quando viene importato (core/androconf.py) e loguru
# scrive su sys.stderr: senza un flusso valido l'import fallisce e gli APK non vengono letti.
for _stream in ("stdout", "stderr"):
    if getattr(sys, _stream, None) is None:
        setattr(sys, _stream, open(os.devnull, "w", encoding="utf-8"))

# Androguard import: support v4+ and v3.x
ANDRO_OK, ANDRO_ERR = False, ""
try:
    from androguard.core.apk import APK  # v4+
    ANDRO_OK = True
except Exception as _ag_exc:  # noqa: BLE001
    # si conserva l'errore della v4: quello della v3 (modulo inesistente) lo nasconderebbe
    ANDRO_ERR = f"{type(_ag_exc).__name__}: {_ag_exc}"
    try:
        from androguard.core.bytecodes.apk import APK  # v3.x
        ANDRO_OK, ANDRO_ERR = True, ""
    except Exception:  # noqa: BLE001
        pass

# androguard (tramite loguru) scrive migliaia di righe DEBUG/INFO/WARNING per ogni APK:
# rallentano la console e nascondono i messaggi utili. Tornano visibili con APKSCANNER_DEBUG=1.
try:
    from loguru import logger as _loguru_logger
    if not DEBUG:
        _loguru_logger.disable("androguard")
except Exception:
    pass


try:
    import yara  # type: ignore
    YARA_OK = True
except Exception:
    yara = None  # type: ignore
    YARA_OK = False



import requests  # type: ignore


# --- app identity (ApkScanner) ---
APP_NAME = "ApkScanner"
APP_VERSION = "1.0.1"
AUTHOR = "Andrea Cumini"
AUTHOR_EMAIL = "andrea@osintinfo.net"
AUTHOR_URL = "www.osintinfo.net"
# Dicitura di paternita' (vedi NOTICE): mostrata nel piede della finestra.
CREDITS = f"{AUTHOR} - {AUTHOR_EMAIL} - {AUTHOR_URL}"

# Su Windows i processi figli (adb) non devono aprire una finestra console.
_SUBPROCESS_FLAGS = getattr(subprocess, "CREATE_NO_WINDOW", 0) if platform.system() == "Windows" else 0


def _open_url(url: str) -> None:
    try:
        import webbrowser
        webbrowser.open(url)
    except Exception:
        pass

# ---- YARA-Forge helpers ----

def forge_dir() -> str:
    return os.path.join(script_dir(), "tools", "yara-forge")

def get_forge_rules_info() -> dict:
    """
    Legge tools/yara-forge/forge_info.json (se esiste) e calcola anche
    la data reale del file .yar più recente nella cartella.
    Ritorna: {
      downloaded: bool, count: int, date: str,
      newest_file: str, newest_file_time: str
    }
    """
    d = forge_dir()
    info = {"downloaded": False, "count": 0, "date": ""}
    # forge_info.json (metadati download)
    try:
        with open(os.path.join(d, "forge_info.json"), "r", encoding="utf-8") as f:
            info.update(json.load(f))
    except Exception:
        pass

    newest_path = None
    newest_mtime = 0.0
    if os.path.isdir(d):
        for name in os.listdir(d):
            if name.lower().endswith((".yar", ".yara")):
                p = os.path.join(d, name)
                try:
                    m = os.path.getmtime(p)
                    if m > newest_mtime:
                        newest_mtime = m
                        newest_path = p
                except Exception:
                    pass

    if newest_path:
        info["newest_file"] = os.path.basename(newest_path)
        info["newest_file_time"] = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(newest_mtime))
        # Se nel json non c'è il conteggio, calcolalo
        if not info.get("count"):
            try:
                info["count"] = sum(1 for n in os.listdir(d) if n.lower().endswith((".yar", ".yara")))
            except Exception:
                info["count"] = 0
        info["downloaded"] = True

    return info



# ---------------------------
# Enhanced threat detection patterns
# ---------------------------
DANGEROUS_PERMS = {
    "android.permission.READ_SMS",
    "android.permission.RECEIVE_SMS",
    "android.permission.SEND_SMS",
    "android.permission.READ_PHONE_STATE",
    "android.permission.CALL_PHONE",
    "android.permission.ANSWER_PHONE_CALLS",
    "android.permission.READ_CALL_LOG",
    "android.permission.WRITE_CALL_LOG",
    "android.permission.READ_CONTACTS",
    "android.permission.WRITE_CONTACTS",
    "android.permission.READ_CALENDAR",
    "android.permission.WRITE_CALENDAR",
    "android.permission.RECORD_AUDIO",
    "android.permission.CAMERA",
    "android.permission.ACCESS_FINE_LOCATION",
    "android.permission.ACCESS_COARSE_LOCATION",
    "android.permission.MANAGE_EXTERNAL_STORAGE",
    "android.permission.WRITE_SETTINGS",
    "android.permission.REQUEST_INSTALL_PACKAGES",
    "android.permission.SYSTEM_ALERT_WINDOW",
    "android.permission.PACKAGE_USAGE_STATS",
    "android.permission.RECEIVE_BOOT_COMPLETED",
    "android.permission.BIND_ACCESSIBILITY_SERVICE",
    "android.permission.QUERY_ALL_PACKAGES",
}



SUSPICIOUS_STRINGS = [
    "DexClassLoader", "PathClassLoader", "Runtime.getRuntime().exec", "ProcessBuilder",
    "/system/bin/sh", "chmod ", "chown ", "mount ", "/su/bin/su",
    "magisk", "xposed", "frida", "ptrace", "LD_PRELOAD",
    "socket(", "SSLSocket", "TrustManager", "HostnameVerifier", "Cipher.getInstance",
    "pm install", "pm uninstall", "am start", "am broadcast",
    "openvpn", "strongswan", "ipsec", "proxy", "tunnel",
    "X509TrustManager", "checkServerTrusted", "SSLContext",
    # EICAR and malware test signatures
    "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*",
    "EICAR-STANDARD-ANTIVIRUS-TEST-FILE",
    # Common malware strings
    "sendTextMessage", "abortBroadcast", "getSubscriberId", "getDeviceId",
    "/system/bin/su", "Superuser", "android.permission.SEND_SMS",
    # Crypto/banking malware
    "overlay", "accessibility", "keylogger", "screen_record",
    # Remote access
    "vnc", "rdp", "teamviewer", "anydesk",
]
# ============================================================================
# SISTEMA DI RILEVAMENTO APP UFFICIALI
# ============================================================================

# 1. DATABASE APP UFFICIALI ESTESO
OFFICIAL_APPS = {
    # Amazon
    "com.amazon.mShop.android.shopping": {"company": "Amazon", "trust_level": "HIGH"},
    "com.amazon.mp3": {"company": "Amazon", "trust_level": "HIGH"},
    "com.amazon.kindle": {"company": "Amazon", "trust_level": "HIGH"},
    "com.amazon.avod.thirdpartyclient": {"company": "Amazon Prime Video", "trust_level": "HIGH"},
    "com.amazon.windowshop": {"company": "Amazon", "trust_level": "HIGH"},
    "com.amazon.alexa.tablet": {"company": "Amazon", "trust_level": "HIGH"},

    # Google
    "com.google.android.apps.photos": {"company": "Google", "trust_level": "HIGH"},
    "com.google.android.apps.docs": {"company": "Google", "trust_level": "HIGH"},
    "com.google.android.apps.youtube.music": {"company": "Google", "trust_level": "HIGH"},
    "com.google.android.youtube": {"company": "Google", "trust_level": "HIGH"},
    "com.google.android.apps.maps": {"company": "Google", "trust_level": "HIGH"},
    "com.google.android.gm": {"company": "Google", "trust_level": "HIGH"},
    "com.google.android.apps.messaging": {"company": "Google", "trust_level": "HIGH"},

    # Meta/Facebook
    "com.facebook.katana": {"company": "Meta", "trust_level": "HIGH"},
    "com.facebook.orca": {"company": "Meta", "trust_level": "HIGH"},
    "com.instagram.android": {"company": "Meta", "trust_level": "HIGH"},
    "com.whatsapp": {"company": "Meta", "trust_level": "HIGH"},

    # Microsoft
    "com.microsoft.office.outlook": {"company": "Microsoft", "trust_level": "HIGH"},
    "com.microsoft.teams": {"company": "Microsoft", "trust_level": "HIGH"},
    "com.microsoft.office.word": {"company": "Microsoft", "trust_level": "HIGH"},

    # Other trusted
    "com.spotify.music": {"company": "Spotify", "trust_level": "HIGH"},
    "com.netflix.mediaclient": {"company": "Netflix", "trust_level": "HIGH"},
    "com.twitter.android": {"company": "Twitter", "trust_level": "HIGH"},
    "com.linkedin.android": {"company": "LinkedIn", "trust_level": "HIGH"},
    "com.adobe.reader": {"company": "Adobe", "trust_level": "HIGH"},
    "com.dropbox.android": {"company": "Dropbox", "trust_level": "HIGH"},

    # Questionable but popular
    "com.zhiliaoapp.musically": {"company": "ByteDance", "trust_level": "MEDIUM"},  # TikTok
    "com.tencent.mm": {"company": "Tencent", "trust_level": "MEDIUM"},  # WeChat
    "com.snapchat.android": {"company": "Snap Inc", "trust_level": "MEDIUM"},
}

URL_REGEX = re.compile(r"(?:https?://)[^\s'\"<>]+")
IP_REGEX = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
ASCII_RUN = re.compile(rb"[ -~]{6,}")

# Enhanced YARA rules with EICAR and malware detection
# Regole di default (yara.conf). Girano sul codice compilato: nei file .dex le
# classi compaiono come descrittori ("Ldalvik/system/DexClassLoader;") e i metodi
# come nomi separati, quindi le stringhe "da sorgente" tipo "Runtime.getRuntime().exec"
# non comparirebbero mai. Ogni regola richiede più indizi insieme, così non scatta
# su quasi tutte le app (come faceva la vecchia regola basata su "http://" e "https://").
BUILTIN_YARA_RULES = r"""
rule EICAR_Test_File {
    meta:
        description = "EICAR anti-virus test string: used only to check that detection works"
        reference = "https://www.eicar.org/"
    strings:
        $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    condition:
        $eicar
}

rule Android_SMS_Interception {
    meta:
        description = "Can send SMS and intercept incoming SMS: normal in apps that verify your phone number by SMS (messengers), suspicious in apps with no reason to (SMS fraud, theft of one-time codes)"
    strings:
        $send = "sendTextMessage"
        $abort = "abortBroadcast"
        $rx = "android.provider.Telephony.SMS_RECEIVED"
    condition:
        $send and $abort and $rx
}

rule Android_Accessibility_Automation {
    meta:
        description = "Accessibility service that reads other apps' screens and acts on them (typical of banking trojans and remote-control malware; also used by some automation tools)"
    strings:
        $svc = "Landroid/accessibilityservice/AccessibilityService;"
        $root = "getRootInActiveWindow"
        $glob = "performGlobalAction"
        $act = "performAction"
        $gest = "dispatchGesture"
    condition:
        $svc and $root and $glob and ($act or $gest)
}

rule Android_Native_Shell_Execution {
    meta:
        description = "Native library that launches a shell to run commands"
    strings:
        $sh = "/system/bin/sh"
        $execve = "execve"
        $popen = "popen"
    condition:
        uint32(0) == 0x464C457F and $sh and ($execve or $popen)
}
"""

# ---------------------------
# Platform tools URLs
# ---------------------------
PLATFORM_TOOLS_URLS = {
    "Windows": "https://dl.google.com/android/repository/platform-tools-latest-windows.zip",
    "Linux": "https://dl.google.com/android/repository/platform-tools-latest-linux.zip",
    "Darwin": "https://dl.google.com/android/repository/platform-tools-latest-darwin.zip",
}

YF_URL = "https://github.com/YARAHQ/yara-forge/releases/latest/download/yara-forge-rules-full.zip"


# ---------------------------
# Enhanced dataclass
# ---------------------------
@dataclass
class AppFinding:
    package: str
    app_name: Optional[str]
    version_name: Optional[str]
    version_code: Optional[str]
    apk_path_device: Optional[str]
    apk_sha256: Optional[str]
    permissions: List[str]
    urls: List[str]
    ips: List[str]
    suspicious_strings: List[str]
    yara_matches: List[str]
    debug_build: Optional[bool]
    score: int
    risk: str
    evidence: List[str]
    # file analizzati con i loro hash: APK (base + split) e file eseguibili interni
    files: List[Dict[str, Any]] = field(default_factory=list)
    # certificati di firma: sha256, sha1, subject, issuer
    certificates: List[Dict[str, str]] = field(default_factory=list)
    installer: Optional[str] = None      # package che ha installato l'app (es. Google Play)
    is_system: bool = False              # app preinstallata (verificata dal package manager)
    trust: Dict[str, Any] = field(default_factory=dict)   # esito della verifica di fiducia
    vt: Optional[Dict[str, Any]] = None  # esito VirusTotal (None = non controllato)
    capabilities: Dict[str, Any] = field(default_factory=dict)  # componenti dichiarati nel manifest
    runtime: Dict[str, Any] = field(default_factory=dict)       # stato sul telefono (date, permessi concessi...)
    active: List[str] = field(default_factory=list)             # privilegi ATTIVI (accessibilita' accesa...)
    exfil: List[Dict[str, Any]] = field(default_factory=list)   # canali di esfiltrazione nelle stringhe
    packers: List[Dict[str, str]] = field(default_factory=list)
    payloads: List[Dict[str, Any]] = field(default_factory=list)  # file nascosti negli assets
    label_impersonation: Optional[str] = None
    ioc_hits: List[Dict[str, str]] = field(default_factory=list)  # indicatori di stalkerware
    flags: List[str] = field(default_factory=list)              # segnali forti (per il report)
    source: str = "installed"                                   # "installed" o percorso del file
    activity: Dict[str, Any] = field(default_factory=dict)      # processi, servizi, allarmi, traffico
    threat_intel: Dict[str, Any] = field(default_factory=dict)  # ThreatFox/URLhaus/MalwareBazaar/RDAP
    deep: Dict[str, Any] = field(default_factory=dict)          # analisi profonda del codice (opzionale)
    detail_file: str = ""                                       # PDF di dettaglio, relativo alla cartella del report








# ---------------------------
# Helper functions
# ---------------------------
def os_key() -> str:
    k = platform.system()
    return k if k in ("Windows", "Linux", "Darwin") else "Linux"


def script_dir() -> str:
    if getattr(sys, 'frozen', False):
        # Se l'app è congelata (eseguibile), la directory è quella dell'eseguibile
        return os.path.dirname(sys.executable)
    else:
        # Altrimenti, la directory dello script
        return os.path.abspath(os.path.dirname(__file__))


def tools_dir() -> str:
    return os.path.join(script_dir(), "tools")


def local_temp_dir() -> str:
    tbase = os.path.join(script_dir(), "temp")
    os.makedirs(tbase, exist_ok=True)
    tdir = os.path.join(tbase, f"apk_scan_{int(time.time())}")
    os.makedirs(tdir, exist_ok=True)
    return tdir


def yara_conf_path() -> str:
    return os.path.join(script_dir(), "yara.conf")


def ensure_yara_conf_seeded() -> None:
    p = yara_conf_path()
    if not os.path.isfile(p) or os.path.getsize(p) == 0:
        with open(p, "w", encoding="utf-8") as f:
            f.write(BUILTIN_YARA_RULES.strip() + "\n")


def run(cmd: List[str], timeout: int = 60) -> Tuple[int, str, str]:
    try:
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           text=True, timeout=timeout, creationflags=_SUBPROCESS_FLAGS)
        return p.returncode, p.stdout, p.stderr
    except subprocess.TimeoutExpired:
        return -1, "", "Timeout expired"
    except Exception as e:
        return -1, "", str(e)


def getprop(adb_path: str, prop: str) -> Optional[str]:
    code, out, err = run([adb_path, "shell", "getprop", prop], timeout=10)
    if code == 0:
        v = out.strip()
        return v if v and v != "" else None
    return None


def find_adb() -> str:
    """Percorso di adb gia' presente (tools/platform-tools o PATH), stringa vuota se manca.

    Non scarica nulla: i platform-tools si scaricano solo dalla scheda Strumenti,
    per scelta dell'utente (pulsante "Download / Update ADB").
    """
    adb_name = "adb.exe" if os_key() == "Windows" else "adb"
    local_adb = os.path.join(tools_dir(), "platform-tools", adb_name)
    if os.path.isfile(local_adb):
        return local_adb
    return shutil.which("adb") or ""


def download_platform_tools(log=None) -> str:
    """Scarica (sempre) ed estrae i platform-tools ufficiali di Google in tools/.

    Sorgente: dl.google.com (pacchetto ufficiale per il sistema in uso). Nessuna
    installazione globale, nessuna modifica al PATH. Ritorna il percorso di adb,
    stringa vuota se non trovato dopo l'estrazione.
    """
    def say(m: str) -> None:
        if log:
            log(m)
        else:
            print(m)

    url = PLATFORM_TOOLS_URLS[os_key()]
    os.makedirs(tools_dir(), exist_ok=True)
    zpath = os.path.join(tools_dir(), "platform-tools.zip")
    try:
        say("Downloading platform-tools from Google…")
        req = urllib.request.Request(url, headers={"User-Agent": f"{APP_NAME}/{APP_VERSION}"})
        with urllib.request.urlopen(req, timeout=120) as r, open(zpath, "wb") as f:
            shutil.copyfileobj(r, f)
        say(f"Downloaded {os.path.getsize(zpath)} bytes, extracting…")
        with zipfile.ZipFile(zpath, "r") as z:
            z.extractall(tools_dir())
    finally:
        if os.path.exists(zpath):
            try:
                os.remove(zpath)
            except Exception:
                pass
    adb_name = "adb.exe" if os_key() == "Windows" else "adb"
    local_adb = os.path.join(tools_dir(), "platform-tools", adb_name)
    if os.path.isfile(local_adb):
        try:
            os.chmod(local_adb, 0o755)
        except Exception:
            pass
        return local_adb
    return ""


def ensure_device(adb_path: str) -> Tuple[bool, str]:

    try:
        code, out, err = run([adb_path, "devices"], timeout=10)
        if code != 0:
            return False, f"ADB error: {err.strip()}"

        lines = [l for l in out.splitlines() if "\tdevice" in l]
        if not lines:
            return False, "No device connected. Enable USB debugging."

        model = getprop(adb_path, "ro.product.model") or "Unknown"
        android = getprop(adb_path, "ro.build.version.release") or "Unknown"

        msg = f"Connected: {model} (Android {android})"
        return True, msg

    except Exception as e:
        return False, f"Device check error: {str(e)}"


# app di terze parti presenti SOLO in un altro utente o profilo (profilo di lavoro, Cartella
# sicura, app clonate, secondo spazio): {pacchetto: {"user", "kind", "name", "path"}}.
# Le riempie list_installed(); servono per copiare gli APK e leggere lo stato con --user.
OTHER_PROFILE_APPS: Dict[str, Dict[str, Any]] = {}


def list_installed(adb_path: str, include_system: bool) -> List[Tuple[str, str]]:
    """
    FIX SPECIFICO per il parsing dei path APK malformati.
    Il problema: parsing sbagliato dell'output di 'pm list packages -f'
    """

    def run_adb(args, timeout=20):
        return run([adb_path] + args, timeout=timeout)

    pairs: List[Tuple[str, str]] = []
    seen: Set[str] = set()

    _dbg(f"[DEBUG] Listing {'all' if include_system else 'user'} packages...")

    # Comandi da provare
    if include_system:
        commands = [
            ['shell', 'cmd', 'package', 'list', 'packages', '-f'],
            ['shell', 'pm', 'list', 'packages', '-f']
        ]
    else:
        commands = [
            ['shell', 'cmd', 'package', 'list', 'packages', '-f', '-3'],
            ['shell', 'pm', 'list', 'packages', '-f', '-3']
        ]

    for cmd in commands:
        _dbg(f"[DEBUG] Trying: {' '.join(cmd)}")
        code, out, err = run_adb(cmd, timeout=30)

        if code != 0:
            _dbg(f"[DEBUG] Command failed: {err.strip()}")
            continue

        if not out.strip():
            _dbg(f"[DEBUG] Empty output")
            continue

        # DEBUG: mostra le prime righe dell'output
        lines = out.splitlines()
        _dbg(f"[DEBUG] Got {len(lines)} lines")
        for i, line in enumerate(lines[:3]):
            _dbg(f"[DEBUG] Line {i + 1}: {repr(line)}")

        # PARSING CORRETTO
        for line_num, line in enumerate(lines):
            line = line.strip()
            if not line.startswith("package:"):
                continue

            try:
                # Rimuovi "package:" dall'inizio
                rest = line[8:]  # Toglie "package:"

                _dbg(f"[DEBUG] Line {line_num + 1} after removing 'package:': {repr(rest)}")

                # Trova l'ULTIMA occorrenza di "=" (il separatore tra path e nome package)
                # Perché il path può contenere "=" (es: /data/app/com.app-xyz==/base.apk)
                last_equal_pos = rest.rfind('=')
                if last_equal_pos == -1:
                    _dbg(f"[DEBUG] No '=' found in line: {rest}")
                    continue

                # Split sull'ultima '='
                apk_path = rest[:last_equal_pos]
                pkg_name = rest[last_equal_pos + 1:]

                _dbg(f"[DEBUG] Parsed - Path: '{apk_path}', Package: '{pkg_name}'")

                # Validazione
                if not pkg_name.strip():
                    _dbg(f"[DEBUG] Empty package name")
                    continue

                pkg_name = pkg_name.strip()
                apk_path = apk_path.strip()

                # Verifica che il path sia sensato
                if not apk_path.startswith('/'):
                    _dbg(f"[DEBUG] Path doesn't start with '/': {apk_path}")
                    # Prova a recuperare il path corretto
                    _dbg(f"[DEBUG] Trying to get correct path for {pkg_name}")
                    code2, out2, err2 = run_adb(['shell', 'pm', 'path', pkg_name], timeout=8)
                    if code2 == 0 and out2.strip().startswith("package:"):
                        apk_path = out2.strip()[8:]  # Rimuovi "package:"
                        _dbg(f"[DEBUG] Got correct path: {apk_path}")
                    else:
                        _dbg(f"[DEBUG] Cannot get path for {pkg_name}, skipping")
                        continue

                # Aggiungi alla lista
                if pkg_name not in seen:
                    seen.add(pkg_name)
                    pairs.append((pkg_name, apk_path))
                    _dbg(f"[DEBUG] Added: {pkg_name} -> {apk_path}")

            except Exception as e:
                _dbg(f"[DEBUG] Parse error on line {line_num + 1}: {e}")
                _dbg(f"[DEBUG] Problematic line: {repr(line)}")
                continue

        if pairs:
            _dbg(f"[DEBUG] Success! Found {len(pairs)} packages")
            break
        else:
            _dbg(f"[DEBUG] No packages found with this command")

    # Fallback se nessun comando ha funzionato
    if not pairs:
        _dbg("[DEBUG] Fallback: getting packages without paths first")
        cmd = ['shell', 'pm', 'list', 'packages']
        if not include_system:
            cmd.append('-3')

        code, out, err = run_adb(cmd)
        if code == 0 and out:
            for line in out.splitlines():
                if line.startswith("package:"):
                    pkg = line[8:].strip()
                    if pkg and pkg not in seen:
                        # Get path separately
                        code2, out2, err2 = run_adb(['shell', 'pm', 'path', pkg], timeout=8)
                        if code2 == 0 and out2.strip().startswith("package:"):
                            path = out2.strip()[8:]
                            pairs.append((pkg, path))
                            seen.add(pkg)

    # app presenti solo in un altro utente o profilo: dall'utente principale non si vedono,
    # ma si analizzano lo stesso (una stalkerware nella Cartella sicura resta una stalkerware)
    OTHER_PROFILE_APPS.clear()
    try:
        OTHER_PROFILE_APPS.update(device_checks.other_user_apps(adb_path))
    except Exception as e:  # noqa: BLE001
        _dbg(f"[DEBUG] other users not readable: {e}")
    for pkg, info in OTHER_PROFILE_APPS.items():
        if pkg not in seen and str(info.get("path", "")).startswith("/"):
            seen.add(pkg)
            pairs.append((pkg, info["path"]))

    pairs.sort(key=lambda x: x[0])

    _dbg(f"[DEBUG] Final result: {len(pairs)} packages")
    if pairs:
        _dbg("[DEBUG] First 3 results:")
        for pkg, path in pairs[:3]:
            _dbg(f"[DEBUG]   {pkg} -> {path}")

    return pairs


def debug_package_parsing(adb_path: str):
    """
    Funzione di debug per capire esattamente cosa restituisce il comando ADB
    """
    print("=== DEBUG PACKAGE PARSING ===")

    # Testa il comando che sta fallendo
    cmd = ['shell', 'cmd', 'package', 'list', 'packages', '-f', '-3']
    code, out, err = run([adb_path] + cmd, timeout=30)

    print(f"Command: adb {' '.join(cmd)}")
    print(f"Return code: {code}")
    print(f"Error: {err}")
    print(f"Output length: {len(out) if out else 0} chars")
    print("First 10 lines of output:")

    if out:
        for i, line in enumerate(out.splitlines()[:10]):
            print(f"{i + 1:2d}: {repr(line)}")

    print("=== END DEBUG ===")



def file_hashes(path: str) -> Dict[str, Any]:
    """SHA-256, SHA-1 e MD5 di un file (letto a blocchi) e dimensione in byte."""
    h256, h1, h5 = hashlib.sha256(), hashlib.sha1(), hashlib.md5()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h256.update(chunk)
            h1.update(chunk)
            h5.update(chunk)
    return {"sha256": h256.hexdigest(), "sha1": h1.hexdigest(), "md5": h5.hexdigest(),
            "size": os.path.getsize(path)}


def _zip_entry_sha256(z: zipfile.ZipFile, info: zipfile.ZipInfo) -> str:
    """SHA-256 di un file dentro uno zip, senza caricarlo tutto in memoria."""
    h = hashlib.sha256()
    with z.open(info) as src:
        for chunk in iter(lambda: src.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _apk_debuggable(apk_obj: Any) -> Optional[bool]:
    """android:debuggable dal manifest (androguard 4 non ha piu' is_debuggable())."""
    fn = getattr(apk_obj, "is_debuggable", None)
    try:
        if callable(fn):
            return bool(fn())
        value = apk_obj.get_attribute_value("application", "debuggable")
        return str(value).strip().lower() in ("true", "1", "-1")
    except Exception:
        return None


def _cert_name(x: Any) -> str:
    try:
        return x.human_friendly
    except Exception:
        return str(x)


def extract_certificates(apk_obj: Any) -> List[Dict[str, str]]:
    """Certificati di firma dell'APK (schemi v1/v2/v3) con le loro impronte."""
    out: List[Dict[str, str]] = []
    seen: set = set()
    try:
        certs = apk_obj.get_certificates() or []
    except Exception:
        certs = []
    for c in certs:
        try:
            der = c.dump()
        except Exception:
            continue
        fp256 = hashlib.sha256(der).hexdigest()
        if fp256 in seen:
            continue
        seen.add(fp256)
        out.append({"sha256": fp256, "sha1": hashlib.sha1(der).hexdigest(),
                    "subject": _cert_name(c.subject), "issuer": _cert_name(c.issuer)})
    return out


# ---------------------------
# Fiducia verificata (non basata sul solo nome del pacchetto)
# ---------------------------
# Store ufficiali: garantiscono che un nome di pacchetto appartenga a un solo sviluppatore.
TRUSTED_STORES = {
    "com.android.vending": "Google Play",
    "com.google.android.feedback": "Google Play",
    "com.sec.android.app.samsungapps": "Galaxy Store",
    "com.huawei.appmarket": "Huawei AppGallery",
    "com.xiaomi.market": "Xiaomi GetApps",
    "com.xiaomi.mipicks": "Xiaomi GetApps",
    "com.amazon.venezia": "Amazon Appstore",
    "com.heytap.market": "OPPO App Market",
    "com.oppo.market": "OPPO App Market",
    "com.bbk.appstore": "vivo App Store",
}

# Installatori che non sono store: come mostrarli nell'elenco della prescansione
INSTALLER_LABELS = {
    "com.google.android.packageinstaller": "APK file (manual install)",
    "com.android.packageinstaller": "APK file (manual install)",
    "com.samsung.android.packageinstaller": "APK file (manual install)",
    "com.miui.packageinstaller": "APK file (manual install)",
    "com.android.shell": "ADB",
}


def installer_label(installer: Optional[str], is_system: bool) -> str:
    """Chi ha installato l'app, in parole: store, installazione manuale, ADB..."""
    if installer in TRUSTED_STORES:
        return TRUSTED_STORES[installer]
    if installer in INSTALLER_LABELS:
        return INSTALLER_LABELS[installer]
    if installer:
        return installer
    return "preinstalled" if is_system else "unknown"


# Impronte (SHA-256 o SHA-1 del certificato, esadecimale minuscolo) di firme note.
# Se ne possono aggiungere altre in trusted_signers.json accanto al programma:
#     {"<impronta sha256 o sha1>": "Nome azienda", ...}
# (l'impronta di ogni app analizzata e' riportata nel report).
KNOWN_SIGNERS = {
    "f0fd6c5b410f25cb25c3b53346c8972fae30f8ee7411df910480ad6b2d60db83": "Google",
    "38918a453d07199354f8b19af05ec6562ced5788": "Google",
    "24bb24c05e47e0aefa68a58a766179d9b613a600": "Google",  # YouTube, Photos, ...
    "8a3c4b262d721acd49a4bf97d5213199c86fa2b9": "Meta (Facebook)",
    # ricavate dai pacchetti ufficiali delle app (certificato SHA-256)
    "3987d043d10aefaf5a8710b3671418fe57e0e19b653c9df82558feb5ffce5d44": "Meta (WhatsApp)",
    "38a0f7d505fe18fec64fbf343ecaaaf310dbd799": "Meta (WhatsApp)",
    "5f3e50f435583c9ae626302a71f7340044087a7e2c60adacfc254205a993e305": "Meta (Instagram)",
    "2f1caafca1ed30d0b4e38863eefabea0e815711fa4cf79b822519a8259d95a58": "Snap Inc (Snapchat)",
    "9041803e91bcb814b4b4399fb5c85a91640b755e5e8ba76813814bf4cf2ab5ba": "ByteDance (TikTok)",
    "49c1522548ebacd46ce322b6fd47f6092bb745d0f88082145caf35e14dcc38e1": "Telegram",
    "6e9857865c0d4568e02ef76dc838ed282a3d24b12c7027b3926190d99b42fe09": "Rakuten Viber",
}

# Nomi di pacchetto che "richiamano" un'azienda: (prefisso, azienda, sconto, livello)
CLAIMED_PREFIXES = (
    ("com.google.android", "Google", -20, "HIGH"),
    ("com.android.", "Android", -20, "HIGH"),
    ("com.amazon.", "Amazon", -20, "HIGH"),
    ("com.microsoft.", "Microsoft", -18, "HIGH"),
    ("com.samsung.", "Samsung", -12, "MEDIUM"),
    ("com.sec.", "Samsung", -12, "MEDIUM"),
    ("com.facebook.", "Meta", -10, "MEDIUM"),
    ("com.instagram.", "Meta", -10, "MEDIUM"),
    ("com.spotify.", "Spotify", -8, "MEDIUM"),
    ("com.netflix.", "Netflix", -8, "MEDIUM"),
)

# Partizioni di sola lettura: un'app che sta qui e' preinstallata nel firmware.
SYSTEM_PATH_PREFIXES = ("/system/", "/product/", "/vendor/", "/system_ext/", "/apex/")


def _norm_fp(fp: Any) -> str:
    return re.sub(r"[^0-9a-f]", "", str(fp).lower())


def trusted_signers() -> Dict[str, str]:
    """Firme note: quelle incorporate piu' quelle aggiunte in trusted_signers.json."""
    table = dict(KNOWN_SIGNERS)
    p = os.path.join(script_dir(), "trusted_signers.json")
    try:
        with open(p, "r", encoding="utf-8") as f:
            for k, v in (json.load(f) or {}).items():
                fp = _norm_fp(k)
                if len(fp) in (40, 64):
                    table[fp] = str(v)
    except FileNotFoundError:
        pass
    except Exception as e:
        print(f"[!] trusted_signers.json not readable: {e}")
    return table


def _signer_matches(claimed: str, signer: str) -> bool:
    """La firma appartiene all'azienda indicata dal nome? ("Meta (WhatsApp)" -> "Meta")."""
    root = signer.split(" (")[0].strip().lower()
    cl = claimed.strip().lower()
    if cl == "android":  # pacchetti com.android.* fuori dal firmware: solo se firmati da Google
        return root == "google"
    return root in cl or cl in root


def claimed_company(pkg: str) -> Optional[Tuple[str, int, str, str]]:
    """Azienda a cui fa pensare il NOME del pacchetto: (azienda, sconto, livello, tipo)."""
    if pkg in OFFICIAL_APPS:
        info = OFFICIAL_APPS[pkg]
        adj = -25 if info["trust_level"] == "HIGH" else -15
        return info["company"], adj, info["trust_level"], "exact"
    for prefix, company, adj, level in CLAIMED_PREFIXES:
        if pkg.startswith(prefix):
            return company, adj, level, "prefix"
    return None


def firmware_signers(adb_path: str, system_pkgs: Set[str], company: str, work_dir: str,
                     cache: Dict[str, Set[str]], max_apps: int = 6, like: str = "") -> Set[str]:
    """Impronte dei certificati che firmano le app di sistema di `company` su QUESTO telefono.

    Un'app con lo stesso nome-prefisso del produttore, installata in /data ma firmata
    con il certificato delle app del firmware, e' genuina (es. le app Samsung
    preinstallate fuori dalla partizione di sistema). Si leggono al massimo
    `max_apps` APK di sistema, una sola volta per produttore.
    """
    if company in cache:
        return cache[company]
    found: Set[str] = set()
    cache[company] = found
    prefixes = tuple(p for p, comp, _a, _l in CLAIMED_PREFIXES if comp == company)
    if not prefixes or not ANDRO_OK:
        return found
    # i produttori usano piu' certificati: si parte dalle app di sistema con il nome
    # piu' simile a quella da verificare (stessa "famiglia", stesso certificato)
    def similarity(p: str) -> int:
        n = 0
        for a, b in zip(p, like):
            if a != b:
                break
            n += 1
        return n
    candidates = sorted((p for p in system_pkgs if p.startswith(prefixes)),
                        key=lambda p: (-similarity(p), p))
    pulled = 0
    dest = os.path.join(work_dir, "_firmware")
    os.makedirs(dest, exist_ok=True)
    for pkg in candidates:
        if pulled >= max_apps:
            break
        code, out, _err = run([adb_path, "shell", "pm", "path", pkg], timeout=20)
        paths = [l.strip()[8:] for l in out.splitlines() if l.strip().startswith("package:")] if code == 0 else []
        base = next((p for p in paths if p.startswith(SYSTEM_PATH_PREFIXES)), None)
        if not base:
            continue  # aggiornata in /data: non e' la copia del firmware
        local = os.path.join(dest, re.sub(r"[^A-Za-z0-9_.-]", "_", pkg) + ".apk")
        code, _o, _e = run([adb_path, "pull", base, local], timeout=300)
        if code != 0 or not os.path.isfile(local):
            continue
        try:
            for c in extract_certificates(APK(local)):
                found.add(c["sha256"])
                found.add(c["sha1"])
            pulled += 1
        except Exception:
            pass
    return found


def trust_verified_hint(meta: Dict[str, Any]) -> bool:
    """Prima della valutazione completa: l'app e' quasi certamente verificata?"""
    return bool(meta.get("is_system") or meta.get("preloaded"))


def evaluate_trust(pkg: str, certs: List[Dict[str, str]], is_system: bool,
                   installer: Optional[str], installer_known: bool = True,
                   firmware_certs: Optional[Set[str]] = None, preloaded: bool = False) -> Dict[str, Any]:
    """Fiducia basata su cio' che si puo' verificare, non sul nome del pacchetto.

    Conferme accettate:
      - app di sistema (preinstallata): lo dice il package manager, che impone che
        gli aggiornamenti siano firmati con lo stesso certificato del firmware;
      - certificato di firma noto (KNOWN_SIGNERS o trusted_signers.json);
      - certificato uguale a quello delle app di sistema del produttore su questo
        telefono (firmware_certs);
      - pacchetto ufficiale installato da uno store (lo store garantisce che quel
        nome appartenga a un solo sviluppatore).
    Un'app che usa il nome di una grande azienda senza alcuna conferma, e non
    arriva da uno store, viene segnalata come possibile imitazione.
    """
    store = TRUSTED_STORES.get(installer or "")
    signers = trusted_signers()
    signer = next((signers[fp] for c in certs
                   for fp in (c.get("sha256", ""), c.get("sha1", "")) if fp in signers), None)
    firmware_signed = bool(firmware_certs) and any(
        c.get(k, "") in firmware_certs for c in certs for k in ("sha256", "sha1"))
    claim = claimed_company(pkg)
    result: Dict[str, Any] = {
        "adjust": 0, "level": "UNKNOWN", "verified": False, "impersonation": False,
        "store": store, "signer": signer, "claimed": claim[0] if claim else None,
        "installer_known": installer_known, "reason": "",
    }

    if is_system:
        result.update(adjust=-30, level="SYSTEM", verified=True,
                      reason="Preinstalled system app (verified by the package manager)")
        return result
    if preloaded:
        result.update(adjust=-20, level="HIGH", verified=True,
                      reason="Preloaded with the firmware (its installation date is the firmware "
                             "build date, not a user installation)")
        return result
    if claim:
        company, adj, level, kind = claim
        if firmware_signed:
            result.update(adjust=adj, level=level, verified=True,
                          reason=f"{company} app, signed with the same certificate as this phone's "
                                 f"firmware apps")
        elif signer and _signer_matches(company, signer):
            result.update(adjust=adj, level=level, verified=True,
                          reason=f"{company} app, signing certificate verified ({signer})")
        elif signer:
            # firma nota ma di un'altra azienda: il nome del pacchetto mente
            result.update(adjust=15, level="IMPERSONATION", impersonation=True,
                          reason=f"Package name claims {company}, but the app is signed by "
                                 f"{signer}")
        elif store and (kind == "exact" or store == "Google Play"):
            # Google Play garantisce che un nome di pacchetto appartenga a un solo
            # sviluppatore e riserva i prefissi dei grandi marchi
            result.update(adjust=adj, level=level, verified=True,
                          reason=f"Official {company} package installed from {store}")
        elif store:
            result["reason"] = (f"Package name suggests {company}, but the signer is not verified "
                                f"(installed from {store}): no trust bonus")
        elif not installer_known:
            result["reason"] = (f"Package name suggests {company}; cannot verify it "
                                f"(installer information not available): no trust bonus")
        else:
            result.update(adjust=15, level="IMPERSONATION", impersonation=True,
                          reason=f"Package name claims {company}, but the app is not verified: "
                                 f"unknown signing certificate and not installed from an official store")
        return result
    if signer:
        result.update(adjust=-15, level="HIGH", verified=True,
                      reason=f"Signing certificate verified ({signer})")
        return result
    if firmware_signed:
        result.update(adjust=-15, level="HIGH", verified=True,
                      reason="Signed with the same certificate as this phone's firmware apps")
        return result
    if store:
        result["reason"] = f"Unknown publisher, installed from {store}"
    elif installer_known:
        result["reason"] = "Unknown publisher, not installed from an official store (sideloaded)"
    else:
        result["reason"] = "Unknown publisher (installer information not available)"
    return result


def package_meta(adb_path: str) -> Dict[str, Any]:
    """App di sistema e installatore di ogni app: due sole chiamate al package manager."""
    system: set = set()
    installers: Dict[str, Optional[str]] = {}
    code, out, _err = run([adb_path, "shell", "pm", "list", "packages", "-s"], timeout=60)
    if code == 0:
        for line in out.splitlines():
            line = line.strip()
            if line.startswith("package:"):
                system.add(line[8:].strip())
    code, out, _err = run([adb_path, "shell", "pm", "list", "packages", "-i"], timeout=60)
    if code == 0:
        for line in out.splitlines():
            m = re.match(r"\s*package:(\S+)\s+installer=(\S*)", line)
            if m:
                inst = m.group(2)
                installers[m.group(1)] = None if inst in ("", "null") else inst
    for uid in sorted({i["user"] for i in OTHER_PROFILE_APPS.values()}):
        code, out, _err = run([adb_path, "shell", "pm", "list", "packages", "-i", "--user", str(uid)],
                              timeout=60)
        if code == 0:
            for line in out.splitlines():
                m = re.match(r"\s*package:(\S+)\s+installer=(\S*)", line)
                if m and m.group(1) not in installers:
                    inst = m.group(2)
                    installers[m.group(1)] = None if inst in ("", "null") else inst
    return {"system": system, "installers": installers}


def pull_all(adb_path: str, pkg: str, fallback_path: Optional[str],
             dest_root: str) -> List[Tuple[str, str]]:
    """Copia sul PC TUTTI gli APK dell'app (base + split).

    Ritorna [(percorso sul telefono, percorso sul PC)], con il base.apk per primo.
    """
    paths: List[str] = []
    code, out, _err = run([adb_path, "shell", "pm", "path", pkg], timeout=30)
    if code == 0:
        paths = [l.strip()[8:] for l in out.splitlines() if l.strip().startswith("package:")]
    if not paths and pkg in OTHER_PROFILE_APPS:
        code, out, _err = run([adb_path, "shell", "pm", "path", "--user",
                               str(OTHER_PROFILE_APPS[pkg]["user"]), pkg], timeout=30)
        if code == 0:
            paths = [l.strip()[8:] for l in out.splitlines() if l.strip().startswith("package:")]
    if not paths and fallback_path:
        paths = [fallback_path]
    paths.sort(key=lambda p: 0 if os.path.basename(p) == "base.apk" else 1)
    dest = os.path.join(dest_root, re.sub(r"[^A-Za-z0-9_.-]", "_", pkg))
    os.makedirs(dest, exist_ok=True)
    pulled: List[Tuple[str, str]] = []
    for p in paths:
        if not p.startswith("/"):
            continue
        name = re.sub(r"[^A-Za-z0-9_.-]", "_", os.path.basename(p)) or "base.apk"
        local = os.path.join(dest, name)
        code, out, err = run([adb_path, "pull", p, local], timeout=600)
        if code == 0 and os.path.isfile(local):
            pulled.append((p, local))
        else:
            _dbg(f"[DEBUG] Pull failed for {pkg}: {p} ({(err or out).strip()})")
    return pulled


def _unpack_bundle(local: str, remote: str) -> List[Tuple[str, str]]:
    """Estrae gli APK da un pacchetto .apks/.xapk/.apkm; base.apk per primo."""
    out_dir = local + "_unpacked"
    os.makedirs(out_dir, exist_ok=True)
    items: List[Tuple[str, str]] = []
    try:
        with zipfile.ZipFile(local) as z:
            for info in z.infolist():
                if info.is_dir() or not info.filename.lower().endswith(".apk"):
                    continue
                name = re.sub(r"[^A-Za-z0-9_.-]", "_", os.path.basename(info.filename))
                target = os.path.join(out_dir, name)
                with z.open(info) as src, open(target, "wb") as dst:
                    shutil.copyfileobj(src, dst, 1 << 20)
                items.append((f"{remote}!{info.filename}", target))
    except Exception:
        return []
    items.sort(key=lambda t: 0 if os.path.basename(t[1]) == "base.apk" else 1)
    return items


def _apk_package_name(path: str) -> str:
    if not ANDRO_OK:
        return ""
    try:
        return APK(path).get_package() or ""
    except Exception:
        return ""


# ---------------------------
# VirusTotal (solo per hash: nessun file viene caricato)
# ---------------------------
VT_FILE_URL = "https://www.virustotal.com/api/v3/files/{}"
VT_GUI_URL = "https://www.virustotal.com/gui/file/{}"


class VirusTotalClient:
    """Interroga VirusTotal con lo SHA-256 dell'APK. Nessun file viene inviato.

    Rispetta il limite delle chiavi gratuite (4 richieste al minuto; si cambia con
    "virustotal_requests_per_minute" in config.json) e tiene una cache su disco
    (vt_cache.json) per non riconsumare la quota sugli stessi file.
    """

    CACHE_DAYS_FOUND = 7
    CACHE_DAYS_NOT_FOUND = 1

    def __init__(self, api_key: str, per_minute: int = 4,
                 cache_path: Optional[str] = None, log=None,
                 cache_days_found: Optional[int] = None, cache_days_not_found: Optional[int] = None):
        self.api_key = api_key.strip()
        self.interval = 60.0 / max(1, per_minute) + 0.5
        if cache_days_found:
            self.CACHE_DAYS_FOUND = max(1, int(cache_days_found))
        if cache_days_not_found:
            self.CACHE_DAYS_NOT_FOUND = max(1, int(cache_days_not_found))
        self.cache_path = cache_path or os.path.join(script_dir(), "vt_cache.json")
        self.log = log or print
        self.disabled = ""
        self._last = 0.0
        try:
            with open(self.cache_path, "r", encoding="utf-8") as f:
                self.cache: Dict[str, Any] = json.load(f) or {}
        except Exception:
            self.cache = {}

    def _save(self) -> None:
        try:
            with open(self.cache_path, "w", encoding="utf-8") as f:
                json.dump(self.cache, f)
        except Exception as e:
            self.log(f"VirusTotal: cache not saved ({e})")

    def _cached(self, sha256: str) -> Optional[Dict[str, Any]]:
        item = self.cache.get(sha256)
        if not item:
            return None
        found = item.get("result", {}).get("status") == "found"
        days = self.CACHE_DAYS_FOUND if found else self.CACHE_DAYS_NOT_FOUND
        if time.time() - item.get("ts", 0) > days * 86400:
            return None
        res = dict(item["result"])
        res["cached"] = True
        return res

    def lookup(self, sha256: str) -> Dict[str, Any]:
        sha256 = (sha256 or "").lower()
        base = {"sha256": sha256, "link": VT_GUI_URL.format(sha256)}
        cached = self._cached(sha256)
        if cached:
            return cached
        if self.disabled:
            return {**base, "status": "skipped", "error": self.disabled}
        res: Optional[Dict[str, Any]] = None
        for attempt in range(2):
            wait = self._last + self.interval - time.time()
            if wait > 0:
                time.sleep(wait)
            self._last = time.time()
            try:
                r = requests.get(VT_FILE_URL.format(sha256),
                                 headers={"x-apikey": self.api_key}, timeout=30)
            except Exception as e:
                return {**base, "status": "error", "error": f"network error: {e}"}
            if r.status_code == 200:
                res = {**base, **self._parse(r.json())}
                break
            if r.status_code == 404:
                res = {**base, "status": "not_found"}
                break
            if r.status_code in (401, 403):
                self.disabled = "API key rejected"
                self.log("VirusTotal: API key rejected - lookups disabled for this scan")
                return {**base, "status": "error", "error": self.disabled}
            if r.status_code == 429 and attempt == 0:
                self.log("VirusTotal: rate limit reached, waiting 60 s and retrying")
                time.sleep(60)
                continue
            if r.status_code == 429:
                self.disabled = "quota exceeded (free keys: 500 lookups per day)"
                self.log("VirusTotal: quota exceeded - lookups disabled for this scan")
                return {**base, "status": "error", "error": self.disabled}
            return {**base, "status": "error", "error": f"HTTP {r.status_code}"}
        if res is None:
            return {**base, "status": "error", "error": "no answer"}
        self.cache[sha256] = {"ts": time.time(), "result": res}
        self._save()
        return res

    @classmethod
    def cache_stats(cls, cache_path: Optional[str] = None) -> Dict[str, Any]:
        """Contenuto della cache: quanti hash, quanti negativi/positivi/sconosciuti, eta'."""
        path = cache_path or os.path.join(script_dir(), "vt_cache.json")
        try:
            with open(path, "r", encoding="utf-8") as f:
                cache = json.load(f) or {}
        except Exception:
            cache = {}
        now = time.time()
        stats = {"entries": len(cache), "clean": 0, "flagged": 0, "not_found": 0, "oldest_days": 0.0}
        for item in cache.values():
            res = item.get("result") or {}
            if res.get("status") == "found":
                stats["flagged" if res.get("malicious") else "clean"] += 1
            elif res.get("status") == "not_found":
                stats["not_found"] += 1
            stats["oldest_days"] = max(stats["oldest_days"], (now - item.get("ts", now)) / 86400)
        stats["oldest_days"] = round(stats["oldest_days"], 1)
        return stats

    @staticmethod
    def _parse(data: Dict[str, Any]) -> Dict[str, Any]:
        attrs = ((data or {}).get("data") or {}).get("attributes") or {}
        stats = attrs.get("last_analysis_stats") or {}
        malicious = int(stats.get("malicious", 0) or 0)
        suspicious = int(stats.get("suspicious", 0) or 0)
        total = sum(int(stats.get(k, 0) or 0)
                    for k in ("malicious", "suspicious", "undetected", "harmless"))
        results = attrs.get("last_analysis_results") or {}
        engines = sorted(f"{eng}: {r.get('result')}" for eng, r in results.items()
                         if (r or {}).get("category") == "malicious" and r.get("result"))
        label = (attrs.get("popular_threat_classification") or {}).get("suggested_threat_label") or ""
        return {"status": "found", "malicious": malicious, "suspicious": suspicious,
                "total": total, "label": label, "engines": engines[:8]}

def extract_ascii_strings(data: bytes) -> List[str]:
    try:
        return [m.group().decode("latin1", errors="ignore") for m in ASCII_RUN.finditer(data)]
    except Exception:
        return []


def read_yara_conf_text() -> str:
    ensure_yara_conf_seeded()
    p = yara_conf_path()
    try:
        with open(p, "r", encoding="utf-8") as f:
            return f.read()
    except Exception:
        return ""


def write_yara_conf_text(text: str) -> None:
    with open(yara_conf_path(), "w", encoding="utf-8") as f:
        f.write(text)


def compile_yara_from_sources(extra_text: Optional[str] = None,
                              use_forge: bool = False,
                              forge_limit: int = 1000) -> Optional[Any]:
    """
    Compila le regole YARA a partire da sorgenti in memoria.

    - extra_text: stringa con regole YARA aggiuntive (opzionale)
    - use_forge: se True, include tutte le regole presenti in tools/yara-forge
    - forge_limit: massimo numero di file da caricare dalla cartella Forge

    NOTE: per compatibilità con alcune versioni di yara-python, questa funzione
    compila SOLO con `sources=` (niente `filepaths=`) per evitare l'errore
    "compile is receiving too many arguments".
    """
    try:
        import yara  # import locale per evitare hard-deps a livello modulo
    except Exception as e:
        print(f"[!] YARA not available: {e}")
        return None

    sources: Dict[str, str] = {}

    # 1) Regole extra passate dall'utente
    if extra_text:
        try:
            sources["extra_inline"] = str(extra_text)
        except Exception as e:
            print(f"[!] Unable to add extra inline rules: {e}")

    # 2) Regole YARA-Forge (lettura file -> testo in `sources`)
    if use_forge:
        try:
            forge_dir = os.path.join(script_dir(), "tools", "yara-forge")
            loaded = 0
            if os.path.isdir(forge_dir):
                files = [f for f in os.listdir(forge_dir)
                         if f.lower().endswith((".yar", ".yara"))]
                files.sort()
                if forge_limit > 0:
                    files = files[:forge_limit]

                # nomi univoci per i sorgenti (aiuta nel debug degli errori)
                used_keys = set(sources.keys())
                for fname in files:
                    fpath = os.path.join(forge_dir, fname)
                    try:
                        with open(fpath, "r", encoding="utf-8", errors="ignore") as fh:
                            key = f"forge::{fname}"
                            if key in used_keys:
                                root, ext = os.path.splitext(fname)
                                i = 1
                                while key in used_keys:
                                    key = f"forge::{root}_{i}{ext}"
                                    i += 1
                            sources[key] = fh.read()
                            used_keys.add(key)
                            loaded += 1
                    except Exception as fe:
                        print(f"[!] Unable to read {fpath}: {fe}")
            print(f"[i] Loaded {loaded} YARA-Forge rule files")
        except Exception as e:
            print(f"[!] YARA-Forge loading error: {e}")

    # 3) Compilazione (SOLO `sources`)
    if not sources:
        print("[!] No YARA rules to compile (sources is empty)")
        return None

    # Via veloce: compila tutte le sorgenti insieme (ogni chiave e' un namespace,
    # quindi nomi di regola uguali in file diversi non danno conflitto).
    try:
        return yara.compile(sources=sources)
    except Exception as e:
        print(f"[!] YARA bulk compile failed ({e}); validating rules individually…")

    # Ripiego robusto: una sola regola malformata (troncata o con dipendenze
    # mancanti) non deve far fallire l'intero motore. Si scartano solo quelle
    # che non compilano, si tiene tutto il resto.
    good: Dict[str, str] = {}
    dropped = 0
    for key, text in sources.items():
        try:
            yara.compile(source=text)
            good[key] = text
        except Exception:
            dropped += 1
    if not good:
        print("[!] No compilable YARA rules remained.")
        return None
    try:
        rules = yara.compile(sources=good)
        print(f"[i] YARA compiled: {len(good)} rule sources OK, {dropped} skipped (invalid).")
        return rules
    except Exception as e:
        print(f"[!] YARA compile error after filtering: {e}")
        return None


def split_yara_rules_balanced(yara_text: str) -> List[Tuple[str, str]]:
    """Divide un file YARA consolidato in singole regole, sempre complete.

    Conta le graffe ignorando commenti (// e /* */), stringhe ("..." e '...'),
    regex /.../ e blocchi hex { .. }: così non tronca mai una regola prima della
    sua `condition`, a differenza di uno split basato solo su regex di riga.
    Ritorna una lista di (nome_regola, testo_regola_completo).
    """
    text = yara_text
    n = len(text)
    i = 0
    rules: List[Tuple[str, str]] = []
    # Intestazione: "rule <nome>" (con eventuali global/private e tag). La graffa
    # di apertura puo' stare su una riga successiva, quindi non la si richiede qui.
    header_re = re.compile(
        r'(?m)^[ \t]*(?:global[ \t]+|private[ \t]+)*rule[ \t]+([A-Za-z_][A-Za-z0-9_]*)\b')

    def prev_non_ws(idx: int):
        k = idx - 1
        while k >= 0 and text[k].isspace():
            k -= 1
        return text[k] if k >= 0 else None

    while True:
        m = header_re.search(text, i)
        if not m:
            break
        rule_name = m.group(1)
        header_start = m.start()
        brace_start = text.find('{', m.end())
        if brace_start == -1:
            i = m.end()
            continue
        j = brace_start
        depth = 0
        in_line_comment = in_block_comment = in_sq = in_dq = in_regex = in_hex = False
        hex_depth = 0
        closed = False
        while j < n:
            ch = text[j]
            nxt = text[j + 1] if j + 1 < n else ''
            if in_line_comment:
                if ch == '\n':
                    in_line_comment = False
                j += 1
                continue
            if in_block_comment:
                if ch == '*' and nxt == '/':
                    in_block_comment = False
                    j += 2
                else:
                    j += 1
                continue
            if in_sq:
                if ch == '\\':
                    j += 2
                    continue
                if ch == "'":
                    in_sq = False
                j += 1
                continue
            if in_dq:
                if ch == '\\':
                    j += 2
                    continue
                if ch == '"':
                    in_dq = False
                j += 1
                continue
            if in_regex:
                if ch == '\\':
                    j += 2
                    continue
                if ch == '/':
                    in_regex = False
                j += 1
                continue
            if ch == '/':
                if nxt == '/':
                    in_line_comment = True
                    j += 2
                    continue
                if nxt == '*':
                    in_block_comment = True
                    j += 2
                    continue
                in_regex = True
                j += 1
                continue
            if ch == "'":
                in_sq = True
                j += 1
                continue
            if ch == '"':
                in_dq = True
                j += 1
                continue
            if ch == '{':
                if in_hex:
                    hex_depth += 1
                elif prev_non_ws(j) == '=':
                    in_hex = True
                    hex_depth = 1
                else:
                    depth += 1
                j += 1
                continue
            if ch == '}':
                if in_hex:
                    hex_depth -= 1
                    if hex_depth <= 0:
                        in_hex = False
                else:
                    depth -= 1
                    if depth == 0:
                        end_idx = j + 1
                        rules.append((rule_name, text[header_start:end_idx]))
                        i = end_idx
                        closed = True
                        break
                j += 1
                continue
            j += 1
        if not closed:
            break  # regola non chiusa: resto del file malformato, ci fermiamo
    return rules


def analyze_apk(local_apk: str, device_path: Optional[str], pkg_name_hint: Optional[str],
                yrules: Optional[Any], extra_apks: Optional[List[Tuple[str, str]]] = None,
                meta: Optional[Dict[str, Any]] = None) -> AppFinding:
    """Analizza un'app: il base.apk piu' gli eventuali split (extra_apks).

    meta (facoltativo): is_system, installer, installer_known e vt_lookup
    (funzione sha256 -> esito VirusTotal).
    """
    meta = meta or {}
    extra_apks = extra_apks or []
    is_system = bool(meta.get("is_system"))
    installer = meta.get("installer")
    installer_known = bool(meta.get("installer_known", True))
    vt_lookup = meta.get("vt_lookup")
    runtime: Dict[str, Any] = meta.get("runtime") or {}       # stato dell'app sul telefono
    device_active: Dict[str, Any] = meta.get("active") or {}  # privilegi attivi sul telefono
    ioc: Optional[Any] = meta.get("ioc")                      # indicatori di stalkerware
    activity: Dict[str, Any] = meta.get("activity") or {}     # attivita' in corso sul telefono
    ti: Optional[Any] = meta.get("ti")                        # threat_intel.ThreatIntel
    pkg = pkg_name_hint or ""

    # --- Metadati / raccolta evidenze ---
    app_name: Optional[str] = None
    version_name: Optional[str] = None
    version_code: Optional[str] = None
    debug_build: Optional[bool] = None

    permissions: List[str] = []
    urls: List[str] = []
    ips: List[str] = []
    suspicious_hits: List[str] = []
    yara_hits: List[str] = []
    evidence: List[str] = []
    files: List[Dict[str, Any]] = []
    certificates: List[Dict[str, str]] = []

    base_hashes = file_hashes(local_apk)
    apk_sha = base_hashes["sha256"]

    # Androguard (se disponibile): dati dell'app e certificati di firma dal base.apk
    andro_parsed = False
    if ANDRO_OK:
        try:
            a = APK(local_apk)
            andro_parsed = True
        except Exception as e:
            a = None
            evidence.append(f"Androguard parse error: {e}")
        if a is not None:
            # ogni lettura e' indipendente: un errore non deve far perdere le altre
            try:
                app_name = a.get_app_name()
                version_name = a.get_androidversion_name()
                vc = a.get_androidversion_code()
                version_code = str(vc) if vc is not None else None
            except Exception as e:
                evidence.append(f"Androguard: app info not readable ({e})")
            try:
                permissions = sorted(set(a.get_permissions() or []))
            except Exception as e:
                evidence.append(f"Androguard: permissions not readable ({e})")
            debug_build = _apk_debuggable(a)
            certificates = extract_certificates(a)
    caps: Dict[str, Any] = apk_checks.manifest_capabilities(a, pkg) if (ANDRO_OK and andro_parsed) else {}

    # Leggi i contenuti di TUTTI gli APK dell'app (base + split) e calcola gli hash
    dex_blobs: List[bytes] = []
    so_blobs: List[bytes] = []
    asset_texts: List[bytes] = []
    entry_names: List[str] = []           # tutti i file contenuti (per riconoscere i packer)
    payloads: List[Dict[str, Any]] = []   # file "travestiti" negli assets
    apk_list = [(device_path, local_apk, base_hashes)]
    for dev_p, loc_p in extra_apks:
        try:
            apk_list.append((dev_p, loc_p, file_hashes(loc_p)))
        except Exception as e:
            evidence.append(f"Cannot read {os.path.basename(loc_p)}: {e}")
    for dev_p, loc_p, hashes in apk_list:
        apk_name = os.path.basename(dev_p or loc_p)
        files.append({"kind": "apk", "name": apk_name, "device_path": dev_p, **hashes})
        try:
            with zipfile.ZipFile(loc_p, 'r') as z:
                for zi in z.infolist():
                    if zi.is_dir():
                        continue
                    entry_names.append(zi.filename)
                    ln = zi.filename.lower()
                    if ln.startswith('assets/') or ln.startswith('res/raw/'):
                        found = apk_checks.asset_payload(z, zi)
                        if found:
                            payloads.append({**found, "file": f"{apk_name}!{found['file']}"})
                    if ln.endswith('.dex') or ln.endswith('.so'):
                        is_dex = ln.endswith('.dex')
                        # codice e librerie native: sempre hashati; analizzati entro i limiti
                        if is_dex or zi.file_size <= 8 * 1024 * 1024:
                            data = z.read(zi)
                            digest = hashlib.sha256(data).hexdigest()
                            (dex_blobs if is_dex else so_blobs).append(data)
                        else:
                            digest = _zip_entry_sha256(z, zi)
                        files.append({"kind": "dex" if is_dex else "so",
                                      "name": f"{apk_name}!{zi.filename}",
                                      "size": zi.file_size, "sha256": digest})
                    elif ln.startswith('assets/') or ln.startswith('res/raw/') or ln.endswith('.txt'):
                        if zi.file_size <= 2 * 1024 * 1024:
                            asset_texts.append(z.read(zi))
        except Exception as e:
            evidence.append(f"Zip read error ({apk_name}): {e}")

    # Estrai stringhe, URL, IP
    all_strings: List[str] = []
    for b in dex_blobs + so_blobs + asset_texts:
        all_strings.extend(extract_ascii_strings(b))

    for s in all_strings:
        urls.extend(URL_REGEX.findall(s))
        ips.extend(IP_REGEX.findall(s))
    urls = sorted(set(urls))
    ips = sorted(set(ips))

    # Stringhe sospette
    for needle in SUSPICIOUS_STRINGS:
        if any(needle in s for s in all_strings):
            suspicious_hits.append(needle)
    suspicious_hits = sorted(set(suspicious_hits))

    # YARA (se fornito)
    if yrules is not None:
        try:
            for blob in dex_blobs:
                for m in yrules.match(data=blob):
                    yara_hits.append(m.rule)
            for blob in so_blobs:
                for m in yrules.match(data=blob):
                    yara_hits.append(m.rule)
        except Exception as e:
            evidence.append(f"YARA match error: {e}")
    yara_hits = sorted(set(yara_hits))

    # --- SISTEMA DI SCORING BILANCIATO ---
    score = 0
    perm_set = set(permissions)

    # 1) Permessi pericolosi (pesi bilanciati)
    # L'accessibilita' non e' qui: un'app la ottiene dichiarando un SERVIZIO
    # (non chiedendo un permesso), quindi si controlla nel manifest piu' sotto.
    critical_perms = {
        "android.permission.REQUEST_INSTALL_PACKAGES": 8,
        "android.permission.SYSTEM_ALERT_WINDOW": 3,
    }
    dangerous_perms = {
        "android.permission.PACKAGE_USAGE_STATS": 4,
        "android.permission.READ_SMS": 5,
        "android.permission.SEND_SMS": 5,
        "android.permission.RECEIVE_SMS": 5,
        "android.permission.CALL_PHONE": 3,
        "android.permission.READ_CALL_LOG": 3,
        "android.permission.WRITE_CALL_LOG": 3,
        "android.permission.RECEIVE_BOOT_COMPLETED": 2,
        "android.permission.MANAGE_EXTERNAL_STORAGE": 2,
    }
    common_perms = {
        "android.permission.RECORD_AUDIO": 0,
        "android.permission.ACCESS_FINE_LOCATION": 0,
        "android.permission.ACCESS_COARSE_LOCATION": 0,
        "android.permission.READ_CONTACTS": 0,
        "android.permission.READ_PHONE_STATE": 0,
        "android.permission.CAMERA": 0,
    }

    for perm, weight in critical_perms.items():
        if perm in perm_set:
            score += weight
            evidence.append(f"Critical permission: {perm} (+{weight})")
    for perm, weight in dangerous_perms.items():
        if perm in perm_set:
            score += weight
            evidence.append(f"Dangerous permission: {perm} (+{weight})")
    for perm, weight in common_perms.items():
        if perm in perm_set and weight > 0:
            score += weight
            evidence.append(f"Sensitive permission: {perm} (+{weight})")

    # 1b) Capacita' dichiarate nel manifest (servizi e ricevitori)
    has_accessibility = bool(caps.get("accessibility_services")) or \
        "android.permission.BIND_ACCESSIBILITY_SERVICE" in perm_set
    if has_accessibility:
        score += 10
        evidence.append("Declares an accessibility service: can read the screen and act for the user (+10)")
    for key, weight, text in (
            ("device_admin_receivers", 6, "Can become device administrator (lock/wipe, resist uninstall)"),
            ("notification_listeners", 6, "Can read all notifications (messages, one-time codes)"),
            ("input_methods", 4, "Is a keyboard: sees everything typed while active"),
            ("vpn_services", 2, "Can route the phone's traffic through a VPN"),
    ):
        if caps.get(key):
            score += weight
            evidence.append(f"{text} (+{weight})")
    sms_hi = [r for r in caps.get("sms_receivers", [])
              if r["action"] == "SMS_RECEIVED" and r["priority"] >= 999]
    if sms_hi:
        score += 5
        evidence.append(f"Intercepts incoming SMS with top priority ({sms_hi[0]['priority']}) (+5)")

    # 2) Pattern veramente sospetti (selettivi)
    # PathClassLoader non conta: e' il caricatore standard usato da quasi tutte le app.
    truly_suspicious = [
        "DexClassLoader", "/su/bin/su", "/system/bin/su",
        "Superuser", "magisk", "xposed", "frida", "Runtime.getRuntime().exec",
        "ProcessBuilder", "chmod ", "mount ", "ptrace", "LD_PRELOAD"
    ]
    truly_susp_found = [s for s in truly_suspicious if s in suspicious_hits]
    # +4 ciascuno ma al massimo +8: molte app legittime contengono questi nomi
    # proprio per *rilevare* root e strumenti di analisi (controlli anti-manomissione).
    if truly_susp_found:
        pattern_points = min(4 * len(truly_susp_found), 8)
        score += pattern_points
        evidence.append(f"Suspicious code patterns: {', '.join(s.strip() for s in truly_susp_found)} "
                        f"(+{pattern_points}; +4 each, max +8)")

    # 3) YARA detections
    critical_yara = ["EICAR", "Malware", "Trojan", "Backdoor", "Flubot"]
    for yr in yara_hits:
        if any(k in yr for k in critical_yara):
            score += 10
            evidence.append(f"Critical YARA detection: {yr} (+10)")
        else:
            score += 3
            evidence.append(f"YARA detection: {yr} (+3)")

    # 4) Heuristics su URL/IP
    if len(urls) >= 1000:
        url_score = min(len(urls) // 500, 5)
        score += url_score
        evidence.append(f"Excessive embedded URLs: {len(urls)} (+{url_score})")

    external_ips: List[str] = []
    common_dns = {"8.8.8.8", "1.1.1.1", "8.8.4.4", "1.0.0.1"}
    for ip in ips:
        if (not ip.startswith(("127.", "192.168.", "10.", "0.0.0.0"))
                and ip not in common_dns
                and not ip.startswith("2.5.29.")):  # esclude OID
            external_ips.append(ip)
    if len(external_ips) >= 10:
        score += 3
        evidence.append(f"Many external IPs: {len(external_ips)} (+3)")

    if debug_build:
        score += 1
        evidence.append("Debug/development build (+1)")

    # 4b) Altri controlli statici
    target_sdk = caps.get("target_sdk")
    if target_sdk is not None and target_sdk < 23:
        score += 4
        evidence.append(f"targetSdk {target_sdk} < 23: gets every permission at install, "
                        f"without asking the user (+4)")
    exfil = apk_checks.exfil_channels(all_strings)
    if exfil:
        pts = min(sum(e["weight"] for e in exfil), 12)
        score += pts
        evidence.append("Data exfiltration channels: " + "; ".join(e["desc"] for e in exfil)
                        + f" (+{pts}, max +12)")
    packers = apk_checks.detect_packers(entry_names)
    if packers:
        score += 3
        evidence.append("Packed/protected with " + ", ".join(p["packer"] for p in packers)
                        + ": the real code is hidden from analysis (+3)")
    scored_payloads = [p for p in payloads if p["weight"] > 0]
    if scored_payloads:
        pts = min(sum(p["weight"] for p in scored_payloads), 10)
        score += pts
        evidence.append("Hidden files in assets: " + "; ".join(
            f"{p['desc']} ({p['file'].split('!', 1)[-1]})" for p in scored_payloads[:3]) + f" (+{pts})")
    # senza icona: i punti si assegnano dopo la verifica della firma (molte app di
    # servizio legittime non hanno icona; conta per quelle non verificate)
    no_icon = (not is_system and caps.get("has_launcher") is False and not caps.get("input_methods"))
    launchers = {c["name"] for c in caps.get("launcher_components", [])}
    hidden_runtime = bool(launchers) and launchers <= set(runtime.get("disabled_components") or [])
    if hidden_runtime and not is_system:
        score += 8
        evidence.append("Its icon has been HIDDEN at runtime (launcher component disabled) (+8)")

    # 5) Firma e provenienza
    subjects = " | ".join(c.get("subject", "") for c in certificates)
    if andro_parsed and not certificates:
        score += 5
        evidence.append("No signing certificate found (+5)")
    if not is_system and "Android Debug" in subjects:
        score += 3
        evidence.append("Signed with a debug certificate: development build, not published on a store (+3)")
    if not is_system and "android@android.com" in subjects:
        score += 5
        evidence.append("Signed with the public AOSP test key, which anyone can use (+5)")
    store = TRUSTED_STORES.get(installer or "")
    if installer_known and not is_system and not store:
        score += 2
        how = f"installer: {installer}" if installer else "sideloaded / unknown installer"
        evidence.append(f"Not installed from an official store ({how}) (+2)")

    # 5b) Privilegi ATTIVI sul telefono (contano piu' di quelli solo dichiarati)
    active: List[str] = []
    if not is_system and device_active:
        for key, weight, text in (
                ("accessibility", 12, "Accessibility service is ENABLED (reads the screen, acts for the user)"),
                ("device_admins", 8, "Is an ACTIVE device administrator"),
                ("notification_listeners", 8, "Has notification access ENABLED (reads all notifications)"),
        ):
            holders = device_active.get(key) or {}
            if pkg in holders:
                score += weight
                active.append(text)
                evidence.append(f"{text} (+{weight})")
        for key, weight, text in (
                ("ime", 6, "Is the DEFAULT keyboard (sees everything typed)"),
                ("autofill", 5, "Is the AUTOFILL service (sees and fills forms, passwords included)"),
                ("assistant", 5, "Is the DEFAULT assistant (can read the screen when called)"),
                ("sms", 3, "Is the default SMS app"),
                ("vpn_app", 3, "Is the always-on VPN"),
        ):
            if pkg and device_active.get(key) == pkg:
                if key == "autofill" and pkg in device_checks.PASSWORD_MANAGERS:
                    weight = 2          # gestore di password noto: e' il suo lavoro
                score += weight
                active.append(text)
                evidence.append(f"{text} (+{weight})")
        prof = runtime.get("profile") or {}
        if prof:
            evidence.append(f"Installed only in another user/profile: {prof.get('kind')} "
                            f"(id {prof.get('user')}), it does not appear in the main app list")
        if pkg in (device_active.get("doze_user") or set()):
            score += 2
            active.append("Exempt from battery optimisation (keeps running in background)")
            evidence.append("Exempt from battery optimisation (+2)")
    ops = (runtime.get("ops_allowed") or {}) if not is_system else {}
    if ops:
        op_weights = {"SYSTEM_ALERT_WINDOW": 2, "REQUEST_INSTALL_PACKAGES": 3, "GET_USAGE_STATS": 2,
                      "PROJECT_MEDIA": 3, "WRITE_SETTINGS": 1, "MANAGE_EXTERNAL_STORAGE": 1}
        pts = min(sum(op_weights.get(o, 0) for o in ops), 6)
        if pts:
            score += pts
            active.append("Special access granted: " + ", ".join(ops.values()))
            evidence.append("Special access granted by the user: " + ", ".join(ops.values()) + f" (+{pts})")

    # 5c) Uso RECENTE di microfono, fotocamera, posizione, SMS... (appops)
    last_used = runtime.get("last_used") or {}
    recent_spy = [(op, v) for op, v in last_used.items()
                  if op in ("RECORD_AUDIO", "CAMERA", "FINE_LOCATION", "COARSE_LOCATION",
                            "MONITOR_HIGH_POWER_LOCATION", "READ_SMS", "READ_CALL_LOG", "PROJECT_MEDIA")
                  and v.get("ago_s") is not None and v["ago_s"] <= 7 * 86400]
    if recent_spy and not is_system:
        pts = 2 if trust_verified_hint(meta) else 4
        score += pts
        evidence.append("Recently used: " + ", ".join(
            f"{v['what']} ({device_checks.human_ago(v['ago_s'])})" for _o, v in recent_spy[:5]) + f" (+{pts})")

    # 5d) Attivita' in background: sveglie frequenti + traffico in background = beaconing
    if activity and not is_system:
        wake = int(activity.get("wakeups") or 0)
        tx_bg = int(activity.get("tx_bg") or 0)
        if wake >= 100 and tx_bg >= 1_000_000:
            score += 4
            evidence.append(f"Background beaconing: {wake} wakeups, {tx_bg // 1024} KB sent in background (+4)")
        elif wake >= 300:
            score += 2
            evidence.append(f"Very frequent wakeups: {wake} (+2)")

    # 5e) Threat intelligence: feed abuse.ch (offline) e ricerche online opzionali
    ti_res: Dict[str, Any] = {}
    if ti is not None:
        try:
            ti_res = ti.enrich(urls, ips, apk_sha)
        except Exception as e:
            evidence.append(f"Threat intelligence: error ({e})")
            ti_res = {}
        hits = ti_res.get("hits") or []
        hash_hits = [h for h in hits if h["kind"] == "malware hash"]
        net_hits = [h for h in hits if h["kind"] != "malware hash"]
        if hash_hits:
            score += 40
            evidence.append(f"Known malware sample ({hash_hits[0]['source']}: "
                            f"{hash_hits[0]['malware'] or hash_hits[0]['threat']}) (+40)")
        if net_hits:
            top = max(net_hits, key=lambda h: h.get("confidence", 0))
            pts = 25 if top.get("confidence", 0) >= 75 else 12
            score += pts
            evidence.append(f"Contacts known malicious infrastructure ({top['source']}: "
                            f"{top['value']} - {top['malware'] or top['threat']}, confidence "
                            f"{top.get('confidence', 0)}) (+{pts})")
        mb = ti_res.get("malwarebazaar") or {}
        if mb.get("status") == "found":
            score += 40
            evidence.append(f"MalwareBazaar knows this APK as malware ({mb.get('signature') or 'unclassified'}) (+40)")
        fresh = [a for a in ti_res.get("ages") or [] if a.get("days") is not None and a["days"] < 30]
        if fresh and not is_system:
            pts = 5 if any(a["days"] < 7 for a in fresh) else 3
            score += pts
            evidence.append("Contacts recently registered domain(s): " + ", ".join(
                f"{a['domain']} ({a['days']} days)" for a in fresh[:3]) + f" (+{pts})")

    # 6) VirusTotal: solo lo SHA-256 del base.apk viene inviato
    vt: Optional[Dict[str, Any]] = None
    if vt_lookup:
        try:
            vt = vt_lookup(apk_sha)
        except Exception as e:
            vt = {"status": "error", "error": str(e)}
        status = vt.get("status")
        if status == "found":
            mal, tot = vt.get("malicious", 0), vt.get("total", 0)
            label = f" - {vt['label']}" if vt.get("label") else ""
            if mal >= 3:
                score += 20
                evidence.append(f"VirusTotal: {mal}/{tot} engines detect it as malicious{label} (+20)")
            elif mal >= 1:
                score += 8
                evidence.append(f"VirusTotal: {mal}/{tot} engine(s) detect it as malicious{label} "
                                f"(+8; one or two detections can be false positives)")
            elif vt.get("suspicious"):
                score += 2
                evidence.append(f"VirusTotal: {vt['suspicious']}/{tot} engines flag it as suspicious (+2)")
            else:
                evidence.append(f"VirusTotal: no detections (0/{tot})")
        elif status == "not_found":
            evidence.append("VirusTotal: this exact file is not known to VirusTotal")
        else:
            evidence.append(f"VirusTotal: lookup not available ({vt.get('error', status)})")

    # 7) Fiducia VERIFICATA (sistema, certificato, store), non il solo nome del pacchetto
    trust = evaluate_trust(pkg_name_hint or "", certificates, is_system, installer, installer_known,
                           firmware_certs=meta.get("firmware_certs"),
                           preloaded=bool(meta.get("preloaded")))
    trust_adjustment, trust_level = trust["adjust"], trust["level"]
    original_score = score
    if trust_adjustment:
        score = max(0, score + trust_adjustment)
        evidence.append(f"Trust: {trust['reason']} ({trust_adjustment:+d} points)")
    else:
        evidence.append(f"Trust: {trust['reason']}")
    if trust_adjustment < 0:
        # Override aggiuntivo per app verificate con score alto
        if trust_level == "HIGH" and original_score >= 30:
            score = min(score, 15)  # Cap a MEDIUM risk max
            evidence.append("Verified app: score capped at 15 despite high permissions")
        elif trust_level == "SYSTEM" and original_score >= 20:
            score = min(score, 8)  # App di sistema quasi sempre LOW risk
            evidence.append("System app: score capped at 8")

    if no_icon and not trust["verified"]:
        score += 4
        evidence.append("Has no icon in the app drawer (+4)")

    # 7b) Nome mostrato all'utente che imita un'app di sistema o un marchio noto
    label_imp: Optional[str] = None
    if not is_system and not trust["verified"]:
        label_imp = apk_checks.label_impersonation(app_name, pkg)
        if label_imp:
            score += 10
            evidence.append(f"Name imitation: {label_imp} (+10)")

    # 7c) Indicatori di stalkerware (pacchetto, certificato, server C2 nel codice)
    ioc_hits: List[Dict[str, str]] = []
    if ioc is not None:
        try:
            ioc_hits = ioc.match_app(pkg, certificates) + ioc.match_network(urls, ips)
        except Exception as e:
            evidence.append(f"Stalkerware indicators: match error ({e})")
    strong_hits = [h for h in ioc_hits if h["kind"] in ("package", "certificate", "certificate organization")]
    c2_hits = [h for h in ioc_hits if h["kind"] in ("c2 domain", "c2 ip")]
    web_hits = [h for h in ioc_hits if h["kind"] == "vendor website"]
    for h in strong_hits:
        pts = 15 if h["type"] == "watchware" else 40
        score += pts
        evidence.append(f"Known {h['type']} '{h['name']}': {h['kind']} {h['value']} (+{pts})")
    if c2_hits:
        score += 20
        evidence.append(f"Contacts command servers of known {c2_hits[0]['type']} '{c2_hits[0]['name']}': "
                        + ", ".join(h["value"] for h in c2_hits[:5]) + " (+20)")
    elif web_hits:
        score += 5
        evidence.append(f"References the website of '{web_hits[0]['name']}' ({web_hits[0]['value']}) (+5)")

    # 6) CLASSIFICAZIONE CON SOGLIE DINAMICHE
    if trust_level == "SYSTEM":
        risk = "LOW"  # App di sistema sono quasi sempre LOW
    elif trust_level == "HIGH":
        # App ad alta fiducia: soglie più permissive
        if score >= 25:  # era 35
            risk = "HIGH"
        elif score >= 12:  # era 15
            risk = "MEDIUM"
        else:
            risk = "LOW"
    else:
        # Soglie originali per app sconosciute
        if score >= 35:
            risk = "HIGH"
        elif score >= 15:
            risk = "MEDIUM"
        else:
            risk = "LOW"

    # 7) Override speciali
    if any("EICAR" in m for m in yara_hits):
        risk = "HIGH"
        evidence.append("EICAR test signature - confirmed test malware")

    # Combinazione euristica: vale solo per le app NON verificate (un'app di sistema o
    # con firma verificata usa spesso questi permessi in modo legittimo).
    critical_perm_count = sum(1 for p in critical_perms if p in perm_set) + int(has_accessibility)
    if critical_perm_count >= 2 and len(truly_susp_found) >= 2 and not trust["verified"]:
        risk = "HIGH"
        evidence.append("Multiple critical permissions + suspicious patterns (unverified app)")

    # Valgono anche per le app di sistema: esiste malware preinstallato nel firmware
    if vt and vt.get("status") == "found" and vt.get("malicious", 0) >= 3:
        risk = "HIGH"
        evidence.append("Detected as malicious by several VirusTotal engines")

    if trust["impersonation"]:
        if any(p in perm_set for p in CRITICAL_PERMS):
            risk = "HIGH"
            evidence.append("Possible impersonation + critical permissions")
        elif risk == "LOW":
            risk = "MEDIUM"

    # Segnali forti: impostano il livello minimo e finiscono in evidenza nel report
    flags: List[str] = []

    def at_least(level: str) -> None:
        nonlocal risk
        order = {"LOW": 0, "MEDIUM": 1, "HIGH": 2}
        if order[level] > order[risk]:
            risk = level

    stalker = [h for h in strong_hits if h["type"] != "watchware"]
    if stalker:
        at_least("HIGH")
        flags.append(f"Known stalkerware: {stalker[0]['name']}")
    elif strong_hits:
        at_least("MEDIUM")
        flags.append(f"Known watchware (smartwatch monitoring): {strong_hits[0]['name']}")
    if c2_hits:
        at_least("HIGH" if (len({h["value"] for h in c2_hits}) >= 2 or strong_hits) else "MEDIUM")
        flags.append(f"Contacts stalkerware servers ({c2_hits[0]['name']})")
    if label_imp:
        at_least("HIGH" if (has_accessibility or active) else "MEDIUM")
        flags.append(f"Name imitation: {label_imp}")
    monitoring_active = any(t.startswith(("Accessibility service is ENABLED", "Is an ACTIVE device",
                                          "Has notification access")) for t in active)
    if not trust["verified"] and (no_icon or hidden_runtime) and monitoring_active:
        at_least("HIGH")
        flags.append("Stalkerware-like profile: hidden icon + active monitoring privileges")
        evidence.append("Hidden icon together with active monitoring privileges")
    elif not trust["verified"] and monitoring_active:
        at_least("MEDIUM")
    if hidden_runtime and not is_system:
        flags.append("App icon hidden at runtime")
    strong_exfil = [e for e in exfil if e["weight"] >= 6]
    if strong_exfil and not trust["verified"]:
        flags.append("Exfiltration channel: " + ", ".join(e["desc"].split(" (")[0] for e in strong_exfil))
    ti_hits = ti_res.get("hits") or []
    if any(h["kind"] == "malware hash" for h in ti_hits) or (ti_res.get("malwarebazaar") or {}).get("status") == "found":
        at_least("HIGH")
        flags.append("Known malware sample (abuse.ch)")
    net_hits = [h for h in ti_hits if h["kind"] != "malware hash"]
    if net_hits:
        top = max(net_hits, key=lambda h: h.get("confidence", 0))
        at_least("HIGH" if top.get("confidence", 0) >= 75 and not trust["verified"] else "MEDIUM")
        flags.append(f"Contacts malicious infrastructure ({top['source']}: {top['malware'] or top['value']})")
    if recent_spy and not trust["verified"] and (no_icon or hidden_runtime):
        at_least("HIGH")
        flags.append("Hidden app recently used " + ", ".join(v["what"] for _o, v in recent_spy[:3]))

    # Return AppFinding
    return AppFinding(
        package=pkg_name_hint or "(unknown)",
        app_name=app_name,
        version_name=version_name,
        version_code=version_code,
        apk_path_device=device_path,
        apk_sha256=apk_sha,
        permissions=sorted(perm_set),
        urls=urls,
        ips=ips,
        suspicious_strings=suspicious_hits,
        yara_matches=yara_hits,
        debug_build=debug_build,
        score=score,
        risk=risk,
        evidence=evidence,
        files=files,
        certificates=certificates,
        installer=installer,
        is_system=is_system,
        trust=trust,
        vt=vt,
        capabilities=caps,
        runtime=runtime,
        active=active,
        exfil=exfil,
        packers=packers,
        payloads=payloads,
        label_impersonation=label_imp,
        ioc_hits=ioc_hits,
        flags=flags,
        source=meta.get("source") or "installed",
        activity={k: v for k, v in activity.items() if not k.startswith("_")},
        threat_intel=ti_res,
    )





# ---------------------------
# Config functions
# ---------------------------
def config_path() -> str:
    return os.path.join(script_dir(), "config.json")


def load_config() -> Dict[str, Any]:
    p = config_path()
    if os.path.isfile(p):
        try:
            with open(p, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            return {}
    return {}


def save_config(cfg: Dict[str, Any]) -> None:
    with open(config_path(), "w", encoding="utf-8") as f:
        json.dump(cfg, f, indent=2, ensure_ascii=False)


# ---------------------------
# PDF Report functions
# ---------------------------
def ensure_reports_dir() -> str:
    rdir = os.path.join(script_dir(), "reports")
    os.makedirs(rdir, exist_ok=True)
    return rdir


# ---------------------------
# Report PDF: grafica e criteri in report_pdf.py
# ---------------------------
from report_pdf import CRITICAL_PERMS, _short_perm  # noqa: E402


def render_summary(findings: List[AppFinding], device_str: str, pdf_path: str, **kw: Any) -> None:
    """PDF di riepilogo della scansione, con i link ai PDF di dettaglio (vedi report_pdf.py)."""
    if not REPORTLAB_OK:
        raise RuntimeError("reportlab is not installed")
    report_pdf.render_summary(findings, device_str, pdf_path, app_name=APP_NAME, app_version=APP_VERSION,
                              credits=CREDITS, assets_dir=os.path.join(script_dir(), "assets"),
                              dangerous_perms=DANGEROUS_PERMS, **kw)


def scan_components(adb_path: Optional[str], opts: Dict[str, Any], cfg: Dict[str, Any], yrules: Any,
                    ioc: Any, ti: Any, vt_on: bool, deep_on: bool) -> List[Dict[str, str]]:
    """Motori e banche dati usati in QUESTA scansione, con versione/data e stato.

    Finisce nel report (riepilogo e dettaglio di ogni app) e in scan.json, cosi'
    un risultato si puo' sempre ricondurre alle regole e agli indicatori in uso.
    stato: "used" (usato), "skipped" (non scaricato: saltato), "off" (disattivato).
    """
    out: List[Dict[str, str]] = []

    def add(name: str, version: str, status: str, note: str = "") -> None:
        out.append({"name": name, "version": version or "-", "status": status, "note": note})

    add(APP_NAME, APP_VERSION, "used", platform.platform(terse=True))
    # ADB
    adb_ver = ""
    if adb_path:
        code, out_txt, _err = run([adb_path, "version"], timeout=10)
        if code == 0:
            lines = [l.strip() for l in out_txt.splitlines() if l.strip()]
            adb_ver = "; ".join(l for l in lines[:2])
    add("Android Debug Bridge (ADB)", adb_ver, "used" if adb_ver else "skipped", adb_path or "")
    # androguard
    try:
        import androguard  # type: ignore
        ag = getattr(androguard, "__version__", "") or "installed"
    except Exception:
        ag = ""
    add("androguard (APK parser)", ag, "used" if ANDRO_OK else "skipped",
        "" if ANDRO_OK else (ANDRO_ERR or "not installed")[:160])
    # YARA
    yv = ""
    if YARA_OK:
        yv = str(getattr(yara, "__version__", "") or "")
        engine = str(getattr(yara, "YARA_VERSION", "") or "")
        if engine:
            yv = f"yara-python {yv}, libyara {engine}" if yv else f"libyara {engine}"
    add("YARA engine", yv, "used" if (YARA_OK and yrules) else "skipped",
        "" if YARA_OK else "yara-python not installed: YARA checks skipped")
    text = opts.get("yara_text") or ""
    n_rules = len(re.findall(r"(?m)^\s*(?:private\s+|global\s+)*rule\s+\w+", text))
    sha = hashlib.sha256(text.strip().encode("utf-8")).hexdigest()[:16] if text.strip() else ""
    mtime = ""
    try:
        mtime = time.strftime("%Y-%m-%d %H:%M", time.localtime(os.path.getmtime(yara_conf_path())))
    except OSError:
        pass
    add("Custom YARA rules (yara.conf)", f"{n_rules} rules · sha256 {sha} · {mtime}".strip(" ·"),
        "used" if (yrules and n_rules) else "skipped")
    fi = get_forge_rules_info()
    if not opts.get("use_forge"):
        add("YARA-Forge rules", fi.get("date", "")[:16] if fi.get("downloaded") else "", "off",
            "disabled in the YARA page")
    elif not fi.get("downloaded"):
        add("YARA-Forge rules", "", "skipped", "not downloaded")
    else:
        add("YARA-Forge rules", f"{fi.get('count', 0)} Android rule files · downloaded {str(fi.get('date', ''))[:16]}",
            "used", fi.get("release") or YF_URL)
    # stalkerware
    if ioc is None:
        add("Stalkerware indicators (Echap)", "", "skipped", "not downloaded")
    else:
        meta = indicators.info(script_dir())
        st = ioc.stats()
        ver = (f"{st.get('families', '?')} families, {st.get('packages', '?')} packages, "
               f"{st.get('certificates', '?')} certificates, {st.get('domains', '?')} C2 domains · "
               f"downloaded {str(meta.get('date', '?'))[:16]}")
        note = indicators.SOURCE_URL
        if getattr(ioc, "custom_families", 0):
            note += f" · +{ioc.custom_families} custom families ({indicators.CUSTOM_FILE})"
        add("Stalkerware indicators (Echap)", ver, "used", note)
    # threat intel
    finfo = threat_intel.feed_info(script_dir())
    loaded = dict(getattr(ti, "loaded", {}) or {}) if ti else {}
    for key, label in (("threatfox", "ThreatFox feed (abuse.ch)"), ("urlhaus", "URLhaus feed (abuse.ch)")):
        meta = finfo.get(key) or {}
        n = loaded.get(key) or loaded.get(key.capitalize()) or next(
            (v for k, v in loaded.items() if k.lower().startswith(key[:6])), None)
        if ti is not None and n:
            add(label, f"{n} IOCs · downloaded {str(meta.get('date', '?'))[:16]}", "used")
        else:
            add(label, "", "skipped", "not downloaded")
    online = bool(ti and getattr(ti, "online", False))
    add("abuse.ch online lookups (ThreatFox, URLhaus, MalwareBazaar)", "", "used" if online else "off",
        "" if online else "disabled in the Threat Intel page")
    rdap = bool(ti and getattr(ti, "rdap", False))
    add("Domain age (RDAP)", "", "used" if rdap else "off")
    add("VirusTotal (hash lookups)", "API v3", "used" if vt_on else "off")
    add("Deep code analysis", "androguard call graph", "used" if deep_on else "off")
    return out


def write_app_detail(f: AppFinding, scan_dir: str, sub: str, index: int, device_str: str,
                     ioc_info: Optional[Dict[str, Any]], ti_info: Optional[Dict[str, Any]],
                     scan_time: str, components: Optional[List[Dict[str, str]]] = None) -> str:
    """Scrive il PDF di dettaglio di un'app in <scan_dir>/<sub>/ e ne registra il percorso relativo."""
    if not REPORTLAB_OK:
        raise RuntimeError("reportlab is not installed")
    os.makedirs(os.path.join(scan_dir, sub), exist_ok=True)
    safe = re.sub(r"[^A-Za-z0-9_.-]+", "_", f.package or "app")[:80]
    rel = f"{sub}/{index:03d}_{f.risk}_{safe}.pdf"
    report_pdf.render_app(f, device_str, os.path.join(scan_dir, *rel.split("/")),
                          ioc_info=ioc_info, ti_info=ti_info, summary_link="../00_summary.pdf",
                          scan_time=scan_time, components=components, app_name=APP_NAME, app_version=APP_VERSION, credits=CREDITS,
                          assets_dir=os.path.join(script_dir(), "assets"), dangerous_perms=DANGEROUS_PERMS)
    f.detail_file = rel
    return rel


def report_label_of(json_path: str) -> str:
    """Nome leggibile di un report precedente: la cartella (nuovo formato) o il file."""
    if os.path.basename(json_path) == "scan.json":
        return os.path.basename(os.path.dirname(json_path))
    return os.path.basename(json_path)


def previous_report(rdir: str, serial: str) -> Optional[Tuple[str, Dict[str, Any]]]:
    """Ultimo report JSON dello stesso telefono (per il confronto).

    Cerca sia le cartelle per scansione (<cartella>/scan.json) sia i vecchi file
    scan_report_*.json.
    """
    best: Optional[Tuple[float, str]] = None
    try:
        names = os.listdir(rdir)
    except OSError:
        return None
    candidates: List[str] = []
    for name in names:
        p = os.path.join(rdir, name)
        if os.path.isdir(p) and os.path.isfile(os.path.join(p, "scan.json")):
            candidates.append(os.path.join(p, "scan.json"))
        elif name.startswith("scan_report_") and name.endswith(".json"):
            candidates.append(p)
    for p in candidates:
        try:
            with open(p, "r", encoding="utf-8") as f:
                data = json.load(f)
        except Exception:
            continue
        if serial and (data.get("device") or {}).get("serial") not in ("", None, serial):
            continue
        ts = os.path.getmtime(p)
        if best is None or ts > best[0]:
            best = (ts, p)
    if best is None:
        return None
    with open(best[1], "r", encoding="utf-8") as f:
        return best[1], json.load(f)


# controlli del telefono di cui interessa il cambiamento tra una scansione e l'altra
DEVICE_DIFF_KEYS = ("call_forwarding", "private_dns", "autofill", "assistant", "ime", "sms_app", "proxy",
                    "vpn", "play_protect", "root", "bootloader", "selinux", "acc_active", "notif_active",
                    "admin_active", "uninstalled_kept")


def device_diff(prev_dev: Dict[str, Any], cur: Dict[str, Any]) -> List[Dict[str, str]]:
    """Cambiamenti del telefono: nuovi dispositivi Bluetooth, nuovi profili, impostazioni cambiate.
    [{"label", "old", "new", "status"}]; si confronta solo cio' che c'era anche nel report precedente."""
    out: List[Dict[str, str]] = []
    if not prev_dev or not cur:
        return out
    if "bluetooth" in prev_dev:
        old_bt = {b.get("address") for b in prev_dev.get("bluetooth") or []}
        for b in cur.get("bluetooth") or []:
            if b.get("address") not in old_bt:
                out.append({"label": "Paired Bluetooth devices", "old": "", "new": b.get("name") or "",
                            "status": "warn"})
    if "users" in prev_dev:
        old_u = {u.get("id") for u in prev_dev.get("users") or []}
        for u in cur.get("users") or []:
            if u.get("id") not in old_u:
                out.append({"label": "Other user / profile", "old": "",
                            "new": f"{u.get('kind')} (id {u.get('id')})", "status": "warn"})
    old_checks = {c.get("key"): c for c in prev_dev.get("checks") or [] if c.get("key") in DEVICE_DIFF_KEYS}
    for c in cur.get("checks") or []:
        o = old_checks.get(c.get("key"))
        if o and o.get("value") != c.get("value"):
            out.append({"label": c.get("label") or c.get("key"), "old": str(o.get("value")),
                        "new": str(c.get("value")), "status": c.get("status") or "info"})
    return out


def scan_diff(prev: Dict[str, Any], findings: List[AppFinding],
              installed_now: Optional[Set[str]] = None,
              device: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Differenze tra la scansione precedente (JSON) e quella attuale.

    `installed_now` (tutti i pacchetti presenti ora sul telefono) evita che, in una
    scansione parziale, le app solo NON selezionate risultino "rimosse": "rimossa"
    vuol dire non piu' installata. Se il report precedente ha l'elenco dei pacchetti
    installati, segnala anche le app installate dopo e non analizzate ora.
    """
    old = {a["package"]: a for a in prev.get("apps") or []}
    cur = {f.package: f for f in findings}
    prev_installed = set((prev.get("device") or {}).get("installed_packages") or [])
    known_before = prev_installed or set(old)
    out: Dict[str, Any] = {"previous_date": str(prev.get("generated") or "")[:16],
                           "new": [], "removed": [], "changed": [],
                           "device": device_diff(prev.get("device") or {}, device or {})}
    for pkg, f in cur.items():
        if pkg not in known_before:
            out["new"].append({"package": pkg, "name": f.app_name or pkg, "risk": f.risk, "score": f.score,
                               "installed": (f.runtime or {}).get("first_install") or "",
                               "via": (f.trust or {}).get("store") or f.installer or "unknown",
                               "scanned": True})
    if installed_now and prev_installed:
        for pkg in sorted(installed_now - prev_installed - set(cur)):
            out["new"].append({"package": pkg, "name": pkg, "risk": "", "score": "", "installed": "",
                               "via": "", "scanned": False})
    gone = ((prev_installed | set(old)) - installed_now) if installed_now else (set(old) - set(cur))
    for pkg in sorted(gone):
        a = old.get(pkg) or {}
        out["removed"].append({"package": pkg, "name": a.get("app_name") or pkg, "risk": a.get("risk") or ""})
    for pkg, f in cur.items():
        a = old.get(pkg)
        if not a:
            continue
        what: List[str] = []
        if a.get("risk") != f.risk:
            what.append(f"risk {a.get('risk')} -> {f.risk}")
        old_certs = {c.get("sha256") for c in a.get("certificates") or []}
        new_certs = {c.get("sha256") for c in f.certificates}
        if old_certs and new_certs and old_certs != new_certs:
            what.append("SIGNING CERTIFICATE CHANGED")
        if a.get("version_code") != f.version_code:
            what.append(f"version {a.get('version_name')} -> {f.version_name}")
        added = sorted(set(f.permissions) - set(a.get("permissions") or []))
        added = [p for p in added if p in DANGEROUS_PERMS]
        if added:
            what.append("new dangerous permissions: " + ", ".join(_short_perm(p) for p in added[:4]))
        new_active = sorted(set(f.active) - set(a.get("active") or []))
        if new_active:
            what.append("new active privilege: " + "; ".join(x.split(" (")[0] for x in new_active[:3]))
        if what:
            out["changed"].append({"package": pkg, "name": f.app_name or pkg, "risk": f.risk, "what": what})
    out["changed"].sort(key=lambda x: ("CERT" not in " ".join(x["what"]), x["risk"] != "HIGH"))
    return out


def export_iocs(base_path: str, findings: List[AppFinding], storage: List[AppFinding],
                device_str: str) -> int:
    """Indicatori trovati in CSV e STIX 2.1 (per condividerli o importarli altrove)."""
    import uuid
    rows: List[Dict[str, str]] = []

    def add(kind: str, value: str, f: AppFinding, context: str) -> None:
        if value and not any(r["value"] == value and r["type"] == kind for r in rows):
            rows.append({"type": kind, "value": value, "app": f.app_name or f.package,
                         "package": f.package, "risk": f.risk, "context": context})

    for f in findings + storage:
        for fl in f.files:
            if fl.get("kind") == "apk":
                add("sha256", fl.get("sha256", ""), f, f"APK file {fl.get('name', '')}")
        for c in f.certificates:
            add("signing-cert-sha256", c.get("sha256", ""), f, "signing certificate")
        for h in f.ioc_hits:
            kind = {"c2 domain": "domain", "c2 ip": "ipv4", "vendor website": "domain",
                    "package": "android-package", "certificate": "signing-cert-sha1"}.get(h["kind"], h["kind"])
            add(kind, h["value"], f, f"stalkerware indicator: {h['name']}")
        for h in (f.threat_intel or {}).get("hits") or []:
            kind = {"c2 domain": "domain", "c2 ip": "ipv4", "malware distribution host": "domain",
                    "c2 url": "url", "malware download url": "url",
                    "malware hash": "sha256"}.get(h["kind"], h["kind"])
            add(kind, h["value"], f, f"{h['source']}: {h.get('malware') or h.get('threat')}")
        for e in f.exfil:
            for ex in e.get("examples", [])[:3]:
                add("url-fragment", ex, f, e["desc"])
    with open(base_path + "_iocs.csv", "w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=["type", "value", "app", "package", "risk", "context"])
        w.writeheader()
        w.writerows(rows)
    stix_types = {"sha256": "[file:hashes.'SHA-256' = '{v}']", "domain": "[domain-name:value = '{v}']",
                  "ipv4": "[ipv4-addr:value = '{v}']", "url": "[url:value = '{v}']",
                  "url-fragment": "[url:value LIKE '%{v}%']"}
    now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    objects = []
    for r in rows:
        pat = stix_types.get(r["type"])
        if not pat:
            continue
        objects.append({
            "type": "indicator", "spec_version": "2.1", "id": f"indicator--{uuid.uuid4()}",
            "created": now, "modified": now, "name": f"{r['app']} ({r['package']}): {r['type']}",
            "description": f"{r['context']} - risk {r['risk']} - device: {device_str}",
            "pattern": pat.format(v=r["value"].replace("'", "")), "pattern_type": "stix",
            "valid_from": now, "labels": ["apkscanner", r["risk"].lower()],
        })
    bundle = {"type": "bundle", "id": f"bundle--{uuid.uuid4()}", "objects": objects}
    with open(base_path + "_iocs.stix.json", "w", encoding="utf-8") as fh:
        json.dump(bundle, fh, indent=1)
    return len(rows)


def export_json(path: str, findings: List[AppFinding], device: Optional[Dict[str, Any]],
                storage: Optional[List[AppFinding]], device_str: str) -> None:
    """Tutti i dati della scansione (liste complete di URL, IP, hash, evidenze) in JSON."""
    from dataclasses import asdict

    def clean(obj: Any) -> Any:
        if isinstance(obj, dict):
            return {str(k): clean(v) for k, v in obj.items()}
        if isinstance(obj, (list, tuple, set)):
            return [clean(v) for v in obj]
        if isinstance(obj, (str, int, float, bool)) or obj is None:
            return obj
        return str(obj)

    dev = dict(device or {})
    dev.pop("props", None)  # centinaia di proprieta': inutili nel report
    data = {
        "tool": {"name": APP_NAME, "version": APP_VERSION, "author": CREDITS},
        "generated": time.strftime("%Y-%m-%d %H:%M:%S"),
        "device": {"description": device_str, **clean(dev)},
        "apps": [clean(asdict(f)) for f in findings],
        "storage_files": [clean(asdict(f)) for f in (storage or [])],
    }
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=1, ensure_ascii=False)


# ============================================================================
# DOWNLOAD YARA-FORGE CON FILTRO ANDROID AUTOMATICO
# ============================================================================

def is_android_relevant_rule(filename: str, content: bytes = None) -> bool:
    """
    Determina se una regola YARA è rilevante per Android
    """
    filename_lower = filename.lower()

    # 1. Filtro per nome file - parole chiave Android
    android_keywords = [
        'android', 'mobile', 'apk', 'dex', 'dalvik', 'java',
        'samsung', 'huawei', 'xiaomi', 'oppo', 'vivo',
        'malware_mobile', 'trojan_android', 'banker_android'
    ]

    if any(keyword in filename_lower for keyword in android_keywords):
        return True

    # 2. Esclusioni esplicite - sistemi non Android
    exclusion_keywords = [
        'windows', 'linux', 'macos', 'win32', 'win64',
        'exe', 'dll', 'msi', 'pdf_', 'office', 'word',
        'excel', 'powershell', 'batch', 'vbs', 'js_',
        'browser', 'chrome', 'firefox', 'edge'
    ]

    if any(keyword in filename_lower for keyword in exclusion_keywords):
        return False

    # 3. Famiglie malware mobile note
    mobile_malware = [
        'flubot', 'anubis', 'banker', 'sms', 'trojan',
        'ghostteam', 'teabot', 'cerberus', 'alien'
    ]

    if any(malware in filename_lower for malware in mobile_malware):
        return True

    # 4. Se c'è il contenuto, analizzalo
    if content:
        try:
            content_str = content.decode('utf-8', errors='ignore').lower()

            # Cerca indicatori Android nel contenuto
            android_indicators = [
                'android', 'dalvik', 'dex', 'apk', 'mobile',
                'com.android', 'android.app', 'android.content',
                'telephonymanager', 'smsmanager', 'devicepolicymanager'
            ]

            content_score = sum(1 for indicator in android_indicators if indicator in content_str)

            # Se trova molti indicatori Android, è probabilmente rilevante
            if content_score >= 2:
                return True

            # Esclusioni forti nel contenuto
            strong_exclusions = [
                'kernel32', 'ntdll', 'user32', 'advapi32',
                'shell32', 'wininet', 'urlmon', 'ole32',
                'registry', 'hkey_', 'software\\microsoft'
            ]

            if any(exclusion in content_str for exclusion in strong_exclusions):
                return False

        except Exception:
            pass

    # 5. Default: include regole generiche che potrebbero essere utili
    generic_useful = [
        'generic', 'suspicious', 'packer', 'crypto',
        'base64', 'xor', 'shellcode', 'exploit'
    ]

    if any(keyword in filename_lower for keyword in generic_useful):
        return True

    # Default: escludi se non matchato
    return False

# ---------------------------
# GUI Application
# ---------------------------
class App(ctk.CTk):
    def __init__(self):
        # Coda per gli aggiornamenti dell'interfaccia chiesti dai thread di lavoro: Tk non e'
        # thread-safe, quindi i thread non toccano mai i widget e passano da qui (vedi after()).
        self._uiq: "queue.Queue" = queue.Queue()
        self._scanning = False
        self._adb_busy = False
        self._opts: Dict[str, Any] = {}
        self._last_findings: List[AppFinding] = []
        boot_cfg = load_config()
        i18n.set_language(boot_cfg.get("language") or i18n.system_language())
        ui.apply()  # tema: va impostato prima di creare qualsiasi widget
        super().__init__()
        self.title(f"{APP_NAME} - Android APK Risk Scanner")
        self.geometry("1180x740")
        self.minsize(1000, 640)
        ui.set_icon(self)
        # finestra senza barra del titolo di sistema: l'intestazione fa da barra
        self.frameless = ui.make_frameless(self, border_color=ui.BORDER)
        self.fonts = ui.Fonts()
        ui.style_tables(self)

        # State
        self.adb_path: Optional[str] = None
        self.device_status = ui.TrVar(value="ADB not initialized")
        self.vt_key_var = ctk.StringVar(value="")
        self.vt_enable = ctk.BooleanVar(value=False)
        self.use_forge = ctk.BooleanVar(value=False)
        self.include_system = ctk.BooleanVar(value=False)
        self.scan_storage = ctk.BooleanVar(value=False)
        self.limit_var = ctk.StringVar(value="0")
        # prescansione: elenco delle app del telefono, da cui scegliere quelle da analizzare
        self._prescan: Optional[Dict[str, Any]] = None
        self._prescanning = False
        self.sel_search = ctk.StringVar(value="")
        self.forge_status = ui.TrVar(value="YARA-Forge: Not downloaded")
        self.adb_status = ui.TrVar(value="Checking…")
        self.ioc_status = ui.TrVar(value="Not downloaded")

        # Seed yara.conf if missing
        ensure_yara_conf_seeded()

        # Load config
        cfg = load_config()
        if cfg.get("virustotal_api_key"):
            self.vt_key_var.set(cfg["virustotal_api_key"])
        if "virustotal_enabled" in cfg:
            self.vt_enable.set(bool(cfg["virustotal_enabled"]))
        if "use_yara_forge" in cfg:
            self.use_forge.set(bool(cfg["use_yara_forge"]))
        # Threat intel / analisi profonda / cache
        self.abusech_key_var = ctk.StringVar(value=str(cfg.get("abusech_auth_key") or ""))
        self.ti_online_var = ctk.BooleanVar(value=bool(cfg.get("ti_online")))
        self.ti_rdap_var = ctk.BooleanVar(value=bool(cfg.get("ti_rdap")))
        self.deep_var = ctk.BooleanVar(value=bool(cfg.get("deep_analysis")))
        self.deep_mb_var = ctk.StringVar(value=str(cfg.get("deep_max_dex_mb", 12)))
        self.vt_days_var = ctk.StringVar(value=str(cfg.get("virustotal_cache_days", 7)))
        self.vt_days_nf_var = ctk.StringVar(value=str(cfg.get("virustotal_cache_days_not_found", 1)))
        self.ti_days_var = ctk.StringVar(value=str(cfg.get("ti_cache_days", 7)))
        self.ti_status = ui.TrVar(value="No feeds downloaded")
        self.cache_status = ui.TrVar(value="")

        # Navigazione / pagine
        self.pages: Dict[str, Any] = {}
        self._page_key = ""
        self._layout_job = None

        self.protocol("WM_DELETE_WINDOW", self._on_close)
        # Primo avvio (o termini cambiati): scelta della lingua e accettazione dei termini d'uso,
        # con la finestra principale nascosta; l'interfaccia si costruisce solo dopo "Accetto".
        need_lang, need_terms = welcome.needed(boot_cfg)
        if need_terms:
            self.withdraw()
            welcome.run(self, need_lang, self._welcome_accepted, self._welcome_rejected, version=APP_VERSION)
        else:
            self._init_rest()

    def _welcome_accepted(self, result: Dict[str, Any]) -> None:
        cfg = load_config()
        cfg.update(result)
        try:
            save_config(cfg)
        except OSError as e:
            print(f"[!] Cannot save config.json: {e}")
        i18n.set_language(result.get("language") or i18n.language())
        self.deiconify()
        self._init_rest()

    def _welcome_rejected(self) -> None:
        self.destroy()

    def _open_licenses(self) -> None:
        """Cartella licenses/ (nell'eseguibile c'e' gia'; dai sorgenti la si genera al primo uso)."""
        d = os.path.join(script_dir(), "licenses")
        if not os.path.isdir(d):
            try:
                sys.path.insert(0, os.path.join(script_dir(), "scripts"))
                import collect_licenses  # type: ignore
                from pathlib import Path
                collect_licenses.main(Path(d))
            except Exception as e:  # noqa: BLE001
                self.log(f"Cannot collect the license files: {e}")
        if os.path.isdir(d):
            self._open_path(d)
        else:
            self.show_doc("THIRD_PARTY_LICENSES.md", "Third-party licenses")

    def show_terms(self) -> None:
        welcome.show_terms(self, version=APP_VERSION)

    def show_doc(self, name: str, title: str = "") -> None:
        """Un file markdown o di testo del programma, nel visualizzatore dei manuali."""
        path = os.path.join(script_dir(), name)
        if not os.path.isfile(path):
            ui.dialog(self, tr(title) if title else name, tr("Manual not found: {p1}", p1=path), self.fonts)
            return
        manual.open_doc(self, path, title=tr(title) if title else name, version=APP_VERSION)

    def _init_rest(self) -> None:
        # Layout
        self._build_ui()
        self.device_status.trace_add("write", lambda *_: self._reflect_status())
        self._reflect_status()
        self._update_forge_status_filtered()  # count + data file + testo bottone
        self._refresh_adb_status()
        self._refresh_ioc_status()
        self._refresh_ti_status()
        self.show_page("scan")
        if not indicators.info(script_dir()).get("families"):
            self.log("Stalkerware indicators not downloaded: open Tools > \"Download / Update "
                     "indicators\" to enable matching against known stalkerware (CC BY 4.0, Echap).")

        self.bind("<Configure>", self._on_configure, add="+")
        if not self.frameless:
            ui.win11_frame(self, ui.BORDER)   # almeno barra scura e angoli arrotondati
        self._drain_ui()
        self.after(200, self.init_adb)
        self.after(1500, self._cleanup_old_temp)

    # ------------------------------------------------------- thread e interfaccia
    def after(self, ms, func=None, *args):
        """Come Tk.after, ma sicura anche se chiamata da un thread di lavoro.

        Dal thread principale e' la normale after(). Da un altro thread la richiesta
        va in coda e la esegue il thread principale (_drain_ui): Tk non e' thread-safe
        e chiamarlo da piu' thread provoca blocchi e crash casuali su Windows.
        """
        if threading.current_thread() is threading.main_thread():
            return super().after(ms, func, *args)
        if func is not None:
            self._uiq.put((int(ms or 0), func, args))
        return None

    def _drain_ui(self):
        try:
            for _ in range(500):            # a blocchi: l'interfaccia resta reattiva
                ms, func, args = self._uiq.get_nowait()
                try:
                    if ms > 0:
                        super().after(ms, func, *args)
                    else:
                        func(*args)
                except Exception as e:      # noqa: BLE001 - un errore non deve fermare la coda
                    print(f"[ui] {e}")
        except queue.Empty:
            pass
        try:
            super().after(40, self._drain_ui)
        except Exception:  # noqa: BLE001 - finestra chiusa
            pass

    def _cleanup_old_temp(self):
        """Cancella in background gli APK scaricati dalle scansioni precedenti (temp/apk_scan_*).

        Si disattiva con "keep_temp_files": true in config.json.
        """
        if load_config().get("keep_temp_files") or self._scanning:
            return

        def work():
            base = os.path.join(script_dir(), "temp")
            freed, removed = 0, 0
            try:
                names = os.listdir(base)
            except OSError:
                return
            for name in names:
                path = os.path.join(base, name)
                if not (name.startswith("apk_scan_") and os.path.isdir(path)):
                    continue
                for root_, _dirs, files in os.walk(path):
                    for fn in files:
                        try:
                            freed += os.path.getsize(os.path.join(root_, fn))
                        except OSError:
                            pass
                shutil.rmtree(path, ignore_errors=True)
                removed += 1
            if removed:
                self.after(0, lambda n=removed, mb=freed / 1048576: self.log(
                    f"Temporary files of {n} previous scan(s) removed ({mb:.0f} MB freed)"))

        threading.Thread(target=work, daemon=True).start()

    # ------------------------------------------------------------ costruzione
    @staticmethod
    def _rule(parent, horizontal: bool):
        """Filetto di separazione da un pixel."""
        size = {"height": 1} if horizontal else {"width": 1}
        return ctk.CTkFrame(parent, fg_color=ui.BORDER, corner_radius=0, **size)

    def _build_ui(self):
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(2, weight=1)

        self._build_header()
        self._rule(self, horizontal=True).grid(row=1, column=0, sticky="ew")

        body = ctk.CTkFrame(self, fg_color=ui.BG, corner_radius=0)
        body.grid(row=2, column=0, sticky="nsew")
        body.grid_columnconfigure(2, weight=1)
        body.grid_rowconfigure(0, weight=1)

        items = [
            ("scan", "Scan", ""),
            ("yara", "YARA Rules", ""),
            ("stalkerware", "Stalkerware", ""),
            ("intel", "Threat Intel", ""),
            ("tools", "Tools", ""),
            ("manual", "Manual", ""),
            ("about", "About", ""),
        ]
        self.rail = ui.NavRail(body, self.fonts, items, on_select=self.show_page)
        self.rail.grid(row=0, column=0, sticky="ns")
        self._rule(body, horizontal=False).grid(row=0, column=1, sticky="ns")

        main = ctk.CTkFrame(body, fg_color=ui.BG, corner_radius=0)
        main.grid(row=0, column=2, sticky="nsew")
        main.grid_columnconfigure(0, weight=1)
        main.grid_rowconfigure(1, weight=1)

        self.page_head = ctk.CTkFrame(main, fg_color="transparent", corner_radius=0)
        self.page_head.grid(row=0, column=0, sticky="ew", padx=22, pady=(14, 0))
        self.crumb_label = ctk.CTkLabel(self.page_head, text="", anchor="w",
                                        font=self.fonts.caption, text_color=ui.TEXT_FAINT, height=14)
        self.crumb_label.pack(anchor="w")
        self.title_label = ctk.CTkLabel(self.page_head, text="", anchor="w",
                                        font=self.fonts.page, text_color=ui.TEXT)
        self.title_label.pack(anchor="w")

        self.content = ctk.CTkFrame(main, fg_color="transparent", corner_radius=0)
        self.content.grid(row=1, column=0, sticky="nsew", padx=14, pady=(10, 12))
        self.content.grid_columnconfigure(0, weight=1)
        self.content.grid_rowconfigure(0, weight=1)

        self.pages["scan"] = self._build_scan_page(self.content)
        self.pages["yara"] = self._build_yara_page(self.content)
        self.pages["stalkerware"] = self._build_stalkerware_page(self.content)
        self.pages["intel"] = self._build_intel_page(self.content)
        self.pages["tools"] = self._build_tools_page(self.content)
        self.pages["manual"] = manual.ManualView(self.content, self, manual.manual_path(script_dir(), i18n.language()))
        self.pages["about"] = self._build_about_page(self.content)
        for frame in self.pages.values():
            frame.grid(row=0, column=0, sticky="nsew")
            frame.grid_remove()

        self._rule(self, horizontal=True).grid(row=3, column=0, sticky="ew")
        self._build_footer()

    def _build_header(self):
        """Intestazione: logo, versione, stato dispositivo. Fa anche da barra del titolo."""
        header = ctk.CTkFrame(self, fg_color=ui.BG, corner_radius=0, height=50)
        header.grid(row=0, column=0, sticky="ew")
        header.grid_propagate(False)
        header.grid_columnconfigure(1, weight=1)
        header.grid_rowconfigure(0, weight=1)

        brand = ctk.CTkFrame(header, fg_color="transparent")
        brand.grid(row=0, column=0, sticky="w", padx=(18, 0))
        mark = ui.logo(17, self)
        if mark is not None:
            name = ctk.CTkLabel(brand, text="", image=mark)
        else:
            name = ctk.CTkLabel(brand, text=APP_NAME.upper(), font=(ui.mono_font(), 15, "bold"))
        name.pack(side="left")
        version = ctk.CTkLabel(brand, text=f"   v{APP_VERSION}", font=(ui.mono_font(), 10),
                               text_color=ui.TEXT_DIM)
        version.pack(side="left", pady=(3, 0))
        self._subtitle = ctk.CTkLabel(brand, text="   ·   apk risk scanner",
                                      font=(ui.mono_font(), 10), text_color=ui.TEXT_FAINT)
        self._subtitle.pack(side="left", pady=(3, 0))

        spacer = ctk.CTkFrame(header, fg_color="transparent", height=1)
        spacer.grid(row=0, column=1, sticky="ew")

        right = ctk.CTkFrame(header, fg_color="transparent")
        right.grid(row=0, column=2, sticky="e", padx=(0, 6))
        self.state_dot = ctk.CTkLabel(right, text="●", font=(ui.mono_font(), 12),
                                      text_color=ui.TEXT_FAINT)
        self.state_dot.pack(side="left", padx=(0, 6))
        self.state_label = ctk.CTkLabel(right, text="ADB not initialized", font=self.fonts.bold,
                                        text_color=ui.TEXT_SOFT)
        self.state_label.pack(side="left")
        has_icons = bool(ui.icon_font())
        ctk.CTkButton(
            right, text=ui.GLYPH_REFRESH if has_icons else "↻", width=30, height=28,
            corner_radius=4, fg_color="transparent", hover_color=ui.HOVER,
            text_color=ui.TEXT_DIM, font=self.fonts.icon(13), command=self.on_refresh,
        ).pack(side="left", padx=(12, 0))

        self._window_buttons = None
        if self.frameless:
            self._window_buttons = ui.window_buttons(self, header, self._on_close)
            self._window_buttons.grid(row=0, column=3, sticky="ne", padx=(4, 0))
            for widget in (header, brand, name, version, self._subtitle, spacer, right):
                ui.enable_drag(self, widget)

    def _build_footer(self):
        """Piede: messaggio di stato a sinistra; attribuzione a destra (vedi NOTICE)."""
        footer = ctk.CTkFrame(self, fg_color=ui.BG, corner_radius=0, height=26)
        footer.grid(row=4, column=0, sticky="ew")
        footer.grid_propagate(False)
        footer.grid_columnconfigure(0, weight=1)
        footer.grid_rowconfigure(0, weight=1)
        self.status_label = ctk.CTkLabel(footer, text="Ready.", font=self.fonts.small,
                                         text_color=ui.TEXT_SOFT, anchor="w")
        self.status_label.grid(row=0, column=0, sticky="ew", padx=(16, 8))
        ctk.CTkLabel(footer, text=CREDITS, font=self.fonts.tiny, text_color=ui.TEXT_DIM).grid(
            row=0, column=1, sticky="e", padx=(0, 16))

    # ------------------------------------------------------------- pagine

    def _build_scan_page(self, parent):
        page = ctk.CTkFrame(parent, fg_color="transparent")
        page.grid_columnconfigure(0, weight=1)
        page.grid_columnconfigure(1, weight=1)
        page.grid_rowconfigure(2, weight=1)

        # opzioni
        opts = ui.Card(page, "Scan options", self.fonts)
        opts.grid(row=0, column=0, sticky="nsew", padx=(0, ui.GAP), pady=(0, ui.GAP))
        ob = opts.body
        ob.grid_columnconfigure(1, weight=1)
        ctk.CTkCheckBox(ob, text="Include system apps", variable=self.include_system,
                        command=self._fill_selection,
                        font=self.fonts.body).grid(row=0, column=0, columnspan=2, sticky="w", pady=4)
        ctk.CTkCheckBox(ob, text="Scan /sdcard for APKs", variable=self.scan_storage,
                        font=self.fonts.body).grid(row=1, column=0, columnspan=2, sticky="w", pady=4)
        ctk.CTkLabel(ob, text="App limit (0 = no limit)", font=self.fonts.body,
                     text_color=ui.TEXT_SOFT).grid(row=2, column=0, sticky="w", pady=(8, 0))
        ctk.CTkEntry(ob, textvariable=self.limit_var, width=90).grid(
            row=2, column=1, sticky="w", padx=(8, 0), pady=(8, 0))

        # VirusTotal
        vt = ui.Card(page, "VirusTotal", self.fonts)
        vt.grid(row=0, column=1, sticky="nsew", padx=(ui.GAP, 0), pady=(0, ui.GAP))
        vb = vt.body
        vb.grid_columnconfigure(0, weight=1)
        ctk.CTkLabel(vb, text="API key", font=self.fonts.body,
                     text_color=ui.TEXT_SOFT).grid(row=0, column=0, sticky="w")
        keyrow = ctk.CTkFrame(vb, fg_color="transparent")
        keyrow.grid(row=1, column=0, sticky="ew", pady=(4, 6))
        keyrow.grid_columnconfigure(0, weight=1)
        self.vt_entry = ctk.CTkEntry(keyrow, textvariable=self.vt_key_var, show="*")
        self.vt_entry.grid(row=0, column=0, sticky="ew")
        self.show_key = ctk.CTkSwitch(keyrow, text="Show", command=self.toggle_key, width=0,
                                      font=self.fonts.small)
        self.show_key.grid(row=0, column=1, padx=(8, 0))
        self.vt_enable_chk = ctk.CTkCheckBox(vb, text="Enable VirusTotal lookup",
                                             variable=self.vt_enable, command=self.save_prefs,
                                             font=self.fonts.body)
        self.vt_enable_chk.grid(row=2, column=0, sticky="w", pady=(2, 8))
        ui.button(vb, "Save key", self.save_prefs, width=110).grid(row=3, column=0, sticky="w")
        ui.note(vb, "Only the SHA-256 of each APK is sent, never the file. Free keys allow "
                    "4 lookups/min: results are cached for 7 days.",
                self.fonts, wraplength=420).grid(row=4, column=0, sticky="w", pady=(8, 0))

        # esecuzione
        runcard = ui.Card(page, "Run scan", self.fonts)
        runcard.grid(row=1, column=0, columnspan=2, sticky="ew", pady=(0, ui.GAP))
        rb = runcard.body
        rb.grid_columnconfigure(1, weight=1)
        self.pbar = ctk.CTkProgressBar(rb)
        self.pbar.set(0.0)
        self.pbar.grid(row=0, column=0, columnspan=2, sticky="ew", pady=(0, 10))
        btns = ctk.CTkFrame(rb, fg_color="transparent")
        btns.grid(row=1, column=0, sticky="w")
        self.prescan_btn = ui.button(btns, "Pre-scan", self.on_prescan, width=120)
        self.prescan_btn.pack(side="left", padx=(0, 8))
        self.start_btn = ui.button(btns, "Start Scan", self.on_start, primary=True, width=160)
        self.start_btn.pack(side="left")
        self.report_label = ctk.CTkLabel(rb, text="Report: --", anchor="w",
                                         font=self.fonts.small, text_color=ui.TEXT_DIM)
        self.report_label.grid(row=1, column=1, sticky="w", padx=(14, 0))
        self.open_report_btn = ui.button(rb, "Open report", self.open_last_report, width=130,
                                         state="disabled")
        self.open_report_btn.grid(row=1, column=2, sticky="e")

        # risultati e log, a schede come DroidSnex
        out = ui.Card(page, "Results", self.fonts)
        out.grid(row=2, column=0, columnspan=2, sticky="nsew")
        ob2 = out.body
        ob2.grid_columnconfigure(0, weight=1)
        ob2.grid_rowconfigure(1, weight=1)
        self._result_tab = "log"
        self.result_tabs = ui.TabBar(ob2, self.fonts, [
            ("select", "App selection"), ("all", "All apps"), ("HIGH", "High"), ("MEDIUM", "Medium"), ("LOW", "Low"), ("log", "Log"),
        ], on_select=self._select_result_tab)
        self.result_tabs.grid(row=0, column=0, sticky="w", pady=(0, 8))
        self.result_hint = ctk.CTkLabel(ob2, text="", font=self.fonts.small, text_color=ui.TEXT_DIM)
        self.result_hint.grid(row=0, column=1, sticky="e")

        self.results_table = ui.Table(ob2, [
            ("risk", "Risk", 80, False),
            ("score", "Score", 60, False),
            ("app", "App", 200, True),
            ("package", "Package", 240, True),
            ("signals", "Main signals", 320, True),
        ], tags={"HIGH": ui.RISK_HIGH, "MEDIUM": ui.RISK_MEDIUM, "LOW": ui.TEXT_SOFT})
        self.results_table.grid(row=1, column=0, columnspan=2, sticky="nsew")
        self.results_table.tree.bind("<Double-1>", self._open_result_detail)
        self.results_table.tree.bind("<Return>", self._open_result_detail)

        self.log_text = ctk.CTkTextbox(ob2, font=self.fonts.mono)
        self.log_text.grid(row=1, column=0, columnspan=2, sticky="nsew")

        # scelta delle app (dopo la prescansione): elenco alfabetico con caselle di spunta
        self.sel_box = ctk.CTkFrame(ob2, fg_color="transparent")
        self.sel_box.grid(row=1, column=0, columnspan=2, sticky="nsew")
        self.sel_box.grid_columnconfigure(0, weight=1)
        self.sel_box.grid_rowconfigure(1, weight=1)
        bar = ctk.CTkFrame(self.sel_box, fg_color="transparent")
        bar.grid(row=0, column=0, sticky="ew", pady=(0, 8))
        bar.grid_columnconfigure(5, weight=1)
        ctk.CTkLabel(bar, text="Filter", font=self.fonts.body,
                     text_color=ui.TEXT_SOFT).grid(row=0, column=0, sticky="w")
        ctk.CTkEntry(bar, textvariable=self.sel_search, width=260).grid(row=0, column=1, sticky="w",
                                                                         padx=(8, 16))
        ui.button(bar, "All", lambda: self._sel_quick("all"), width=70).grid(row=0, column=2, padx=(0, 6))
        ui.button(bar, "None", lambda: self._sel_quick("none"), width=70).grid(row=0, column=3, padx=(0, 6))
        ui.button(bar, "Not from a store", lambda: self._sel_quick("nostore"),
                  width=140).grid(row=0, column=4)
        self.sel_table = ui.CheckTable(self.sel_box, [
            ("package", "Package", 330, True),
            ("installer", "Installed by", 200, False),
            ("type", "Type", 80, False),
            ("note", "Note", 240, True),
        ], tags={"known": ui.RISK_HIGH, "system": ui.TEXT_DIM}, on_change=self._selection_changed)
        self.sel_table.grid(row=1, column=0, sticky="nsew")
        self.sel_search.trace_add("write", lambda *_a: self._fill_selection())
        self._select_result_tab("log")
        return page

    def _build_yara_page(self, parent):
        page = ctk.CTkFrame(parent, fg_color="transparent")
        page.grid_columnconfigure(0, weight=1)
        page.grid_rowconfigure(0, weight=1)

        editor = ui.Card(page, "Custom YARA rules (yara.conf)", self.fonts)
        editor.grid(row=0, column=0, sticky="nsew", pady=(0, ui.GAP))
        eb = editor.body
        eb.grid_columnconfigure(0, weight=1)
        eb.grid_rowconfigure(1, weight=1)
        bar = ctk.CTkFrame(eb, fg_color="transparent")
        bar.grid(row=0, column=0, sticky="ew", pady=(0, 8))
        ui.button(bar, "Load", self.yara_load, width=90).pack(side="left", padx=(0, 6))
        ui.button(bar, "Validate", self.yara_validate, width=90).pack(side="left", padx=(0, 6))
        ui.button(bar, "Save", self.yara_save, primary=True, width=90).pack(side="left")
        self.yara_conf_info = ctk.CTkLabel(bar, text="", font=self.fonts.small, text_color=ui.TEXT_DIM)
        self.yara_conf_info.pack(side="left", padx=(14, 0))
        self._refresh_yara_conf_info()
        self.yara_text = ctk.CTkTextbox(eb, font=self.fonts.mono)
        self.yara_text.grid(row=1, column=0, sticky="nsew")
        self.yara_text.insert("1.0", read_yara_conf_text())

        forge = ui.Card(page, "YARA-Forge rules", self.fonts)
        forge.grid(row=1, column=0, sticky="ew")
        fb = forge.body
        fb.grid_columnconfigure(0, weight=1)
        top = ctk.CTkFrame(fb, fg_color="transparent")
        top.grid(row=0, column=0, sticky="ew")
        top.grid_columnconfigure(0, weight=1)
        fbox = ctk.CTkFrame(top, fg_color="transparent")
        fbox.grid(row=0, column=0, sticky="w")
        self.forge_status_label = ctk.CTkLabel(fbox, textvariable=self.forge_status, anchor="w",
                                               font=self.fonts.body, text_color=ui.TEXT_SOFT)
        self.forge_status_label.pack(anchor="w")
        self.forge_date_label = ctk.CTkLabel(fbox, text="", anchor="w", font=self.fonts.bold)
        self.forge_date_label.pack(anchor="w")
        self.download_forge_btn = ui.button(top, "Download Android YARA Rules",
                                            self.on_download_forge_filtered, width=240)
        self.download_forge_btn.grid(row=0, column=1, sticky="e")
        self.use_forge_chk = ctk.CTkCheckBox(
            fb, text="Use YARA-Forge rules during scan (in addition to custom rules)",
            variable=self.use_forge, command=self.save_prefs, font=self.fonts.body)
        self.use_forge_chk.grid(row=1, column=0, sticky="w", pady=(10, 0))
        ui.note(fb, "Downloaded from the official YARA-Forge releases (YARAHQ) and filtered to "
                    "Android-relevant signatures. Each ruleset keeps its own license.",
                self.fonts, wraplength=700).grid(row=2, column=0, sticky="w", pady=(6, 0))
        return page

    def _build_stalkerware_page(self, parent):
        """Stessa struttura della pagina YARA: database ufficiale + indicatori propri."""
        page = ctk.CTkFrame(parent, fg_color="transparent")
        page.grid_columnconfigure(0, weight=1)
        page.grid_rowconfigure(1, weight=1)

        # --- database ufficiale: stato, download, attribuzione
        db = ui.Card(page, "Stalkerware indicators database", self.fonts)
        db.grid(row=0, column=0, sticky="ew", pady=(0, ui.GAP))
        dbb = db.body
        dbb.grid_columnconfigure(0, weight=1)
        ibox = ctk.CTkFrame(dbb, fg_color="transparent")
        ibox.grid(row=0, column=0, sticky="w")
        ctk.CTkLabel(ibox, textvariable=self.ioc_status, anchor="w", justify="left",
                     font=self.fonts.body, text_color=ui.TEXT_SOFT).pack(anchor="w")
        self.ioc_date_label = ctk.CTkLabel(ibox, text="", anchor="w", font=self.fonts.bold)
        self.ioc_date_label.pack(anchor="w")
        self.ioc_download_btn = ui.button(dbb, "Download / Update indicators", self.on_download_ioc,
                                          width=220)
        self.ioc_download_btn.grid(row=0, column=1, sticky="e")
        ui.note(dbb, "Package names, signing certificates and command servers of known stalkerware "
                     "and watchware apps, by Echap and contributors (Coalition Against Stalkerware), "
                     "CC BY 4.0. Downloaded on request, not included with the program. Every scan "
                     "compares each app with them (package, certificate, servers in its code).",
                self.fonts, wraplength=900).grid(row=1, column=0, columnspan=2, sticky="w", pady=(8, 0))
        ui.link(dbb, "github.com/AssoEchap/stalkerware-indicators",
                lambda: _open_url(indicators.SOURCE_URL)).grid(row=2, column=0, sticky="w", pady=(2, 0))

        # --- famiglie note: tabella ricercabile
        fam = ui.Card(page, "Known families", self.fonts)
        fam.grid(row=1, column=0, sticky="nsew", pady=(0, ui.GAP))
        fb = fam.body
        fb.grid_columnconfigure(0, weight=1)
        fb.grid_rowconfigure(1, weight=1)
        bar = ctk.CTkFrame(fb, fg_color="transparent")
        bar.grid(row=0, column=0, sticky="ew", pady=(0, 8))
        bar.grid_columnconfigure(1, weight=1)
        ctk.CTkLabel(bar, text="Search", font=self.fonts.body,
                     text_color=ui.TEXT_SOFT).grid(row=0, column=0, padx=(0, 8))
        self.ioc_search = ctk.StringVar()
        self.ioc_search.trace_add("write", lambda *_: self._fill_ioc_table())
        ctk.CTkEntry(bar, textvariable=self.ioc_search, width=320,
                     placeholder_text="name, package, domain…").grid(row=0, column=1, sticky="w")
        self.ioc_check_btn = ui.button(bar, "Check connected phone", self.on_check_phone_ioc,
                                       primary=True, width=190)
        # il controllo del telefono avviene durante la scansione (pagina Scan): questa pagina
        # serve solo a scaricare/aggiornare gli indicatori e a gestire quelli personalizzati
        self.ioc_table = ui.Table(fb, [
            ("name", "Family", 170, True),
            ("type", "Type", 90, False),
            ("packages", "Packages", 260, True),
            ("domains", "C2 domains", 220, True),
            ("source", "Source", 70, False),
        ], tags={"custom": ui.ACCENT, "watchware": ui.TEXT_SOFT}, rows=4)
        self.ioc_table.grid(row=1, column=0, sticky="nsew")
        self.ioc_table_note = ctk.CTkLabel(fb, text="", font=self.fonts.small,
                                           text_color=ui.TEXT_DIM, anchor="w")
        self.ioc_table_note.grid(row=2, column=0, sticky="w", pady=(6, 0))

        # --- indicatori personalizzati: editor come quello delle regole YARA
        custom = ui.Card(page, f"Custom indicators ({indicators.CUSTOM_FILE})", self.fonts)
        custom.grid(row=2, column=0, sticky="ew")
        cb = custom.body
        cb.grid_columnconfigure(0, weight=1)
        cbar = ctk.CTkFrame(cb, fg_color="transparent")
        cbar.grid(row=0, column=0, sticky="ew", pady=(0, 8))
        ui.button(cbar, "Load", self.ioc_custom_load, width=90).pack(side="left", padx=(0, 6))
        ui.button(cbar, "Validate", self.ioc_custom_validate, width=90).pack(side="left", padx=(0, 6))
        ui.button(cbar, "Save", self.ioc_custom_save, primary=True, width=90).pack(side="left")
        self.ioc_custom_text = ctk.CTkTextbox(cb, font=self.fonts.mono, height=96)
        self.ioc_custom_text.grid(row=1, column=0, sticky="nsew")
        self.ioc_custom_text.insert("1.0", indicators.read_custom(script_dir()))
        ui.note(cb, "Same format as the official file: add families seen in your own cases "
                    "(package names, certificate fingerprints, C2 domains). They are merged with "
                    "the database at every scan and marked 'custom' in the table and in reports.",
                self.fonts, wraplength=760).grid(row=2, column=0, sticky="w", pady=(6, 0))
        self._fill_ioc_table()
        return page

    def _build_intel_page(self, parent):
        """Threat intelligence: feed abuse.ch, ricerche online, eta' dei domini, analisi profonda, cache."""
        page = ctk.CTkFrame(parent, fg_color="transparent")
        page.grid_columnconfigure(0, weight=1)

        # --- abuse.ch
        ab = ui.Card(page, "abuse.ch  ·  ThreatFox, URLhaus, MalwareBazaar", self.fonts)
        ab.grid(row=0, column=0, sticky="ew", pady=(0, ui.GAP))
        b = ab.body
        b.grid_columnconfigure(0, weight=1)
        keyrow = ctk.CTkFrame(b, fg_color="transparent")
        keyrow.grid(row=0, column=0, columnspan=2, sticky="ew")
        keyrow.grid_columnconfigure(1, weight=1)
        ctk.CTkLabel(keyrow, text="Auth-Key", font=self.fonts.body,
                     text_color=ui.TEXT_SOFT).grid(row=0, column=0, padx=(0, 8))
        self.abusech_entry = ctk.CTkEntry(keyrow, textvariable=self.abusech_key_var, show="*")
        self.abusech_entry.grid(row=0, column=1, sticky="ew")
        self.abusech_show = ctk.CTkSwitch(keyrow, text="Show", width=0, font=self.fonts.small,
                                          command=lambda: self.abusech_entry.configure(
                                              show="" if self.abusech_show.get() else "*"))
        self.abusech_show.grid(row=0, column=2, padx=(8, 0))
        ui.button(keyrow, "Save", self.save_ti_prefs, width=80).grid(row=0, column=3, padx=(8, 0))
        ui.link(keyrow, "get a free key: auth.abuse.ch",
                lambda: _open_url(threat_intel.AUTH_PORTAL)).grid(row=0, column=4, padx=(6, 0))
        tbox = ctk.CTkFrame(b, fg_color="transparent")
        tbox.grid(row=1, column=0, sticky="w", pady=(10, 0))
        ctk.CTkLabel(tbox, textvariable=self.ti_status, anchor="w", justify="left", font=self.fonts.body,
                     text_color=ui.TEXT_SOFT).pack(anchor="w")
        self.ti_date_label = ctk.CTkLabel(tbox, text="", anchor="w", font=self.fonts.bold)
        self.ti_date_label.pack(anchor="w")
        self.ti_download_btn = ui.button(b, "Download / Update feeds", self.on_download_ti_feeds, width=200)
        self.ti_download_btn.grid(row=1, column=1, sticky="e", pady=(10, 0))
        # avanzamento del download (visibile solo mentre scarica)
        self.ti_prog_row = ctk.CTkFrame(b, fg_color="transparent")
        self.ti_prog_row.grid(row=2, column=0, columnspan=2, sticky="ew", pady=(10, 0))
        self.ti_prog_row.grid_columnconfigure(0, weight=1)
        self.ti_pbar = ctk.CTkProgressBar(self.ti_prog_row)
        self.ti_pbar.set(0.0)
        self.ti_pbar.grid(row=0, column=0, sticky="ew")
        self.ti_prog_label = ctk.CTkLabel(self.ti_prog_row, text="", anchor="e", width=260,
                                          font=self.fonts.small, text_color=ui.TEXT_DIM)
        self.ti_prog_label.grid(row=0, column=1, sticky="e", padx=(12, 0))
        self.ti_prog_row.grid_remove()
        self._ti_prog_indet = False
        self._ti_prog_speed = (0.0, 0, "")
        ctk.CTkCheckBox(b, text="Online lookups: APK hashes on MalwareBazaar and unusual domains on "
                                "ThreatFox/URLhaus (needs the key; sends those values to abuse.ch)",
                        variable=self.ti_online_var, command=self.save_ti_prefs,
                        font=self.fonts.body).grid(row=3, column=0, columnspan=2, sticky="w", pady=(10, 0))
        ui.note(b, "The feeds (malware command servers, malware-distribution hosts, malware hashes) are "
                   "downloaded to tools/threat-intel/ and matched locally: the domains your apps contact "
                   "never leave this PC unless online lookups are enabled. On file-sharing sites "
                   "(Google Drive, GitHub, Dropbox, Discord…) only the exact malicious link counts, never "
                   "the whole site. Free for non-commercial use "
                   "under abuse.ch fair-use terms.", self.fonts, wraplength=900).grid(
            row=4, column=0, columnspan=2, sticky="w", pady=(8, 0))

        # --- RDAP
        rd = ui.Card(page, "Domain age (RDAP)", self.fonts)
        rd.grid(row=1, column=0, sticky="ew", pady=(0, ui.GAP))
        rb = rd.body
        rb.grid_columnconfigure(0, weight=1)
        ctk.CTkCheckBox(rb, text="Look up the registration date of unusual domains contacted by each app "
                                 "(online, no key; a domain registered days ago is a warning sign)",
                        variable=self.ti_rdap_var, command=self.save_ti_prefs,
                        font=self.fonts.body).grid(row=0, column=0, sticky="w")
        ui.note(rb, "Up to 15 non-mainstream domains per app are queried on rdap.org; results are "
                    "cached for 30 days.", self.fonts, wraplength=900).grid(row=1, column=0, sticky="w", pady=(6, 0))

        # --- analisi profonda
        dp = ui.Card(page, "Deep code analysis", self.fonts)
        dp.grid(row=2, column=0, sticky="ew", pady=(0, ui.GAP))
        db = dp.body
        db.grid_columnconfigure(0, weight=1)
        ctk.CTkCheckBox(db, text="Reconstruct who calls the sensitive APIs (SMS, recording, location, "
                                 "admin, code loading) for MEDIUM/HIGH apps - slow (1-5 min per app)",
                        variable=self.deep_var, command=self.save_ti_prefs,
                        font=self.fonts.body).grid(row=0, column=0, sticky="w")
        mbrow = ctk.CTkFrame(db, fg_color="transparent")
        mbrow.grid(row=1, column=0, sticky="w", pady=(8, 0))
        ctk.CTkLabel(mbrow, text="Skip apps whose code (DEX) exceeds", font=self.fonts.body,
                     text_color=ui.TEXT_SOFT).pack(side="left")
        ctk.CTkEntry(mbrow, textvariable=self.deep_mb_var, width=60).pack(side="left", padx=8)
        ctk.CTkLabel(mbrow, text="MB", font=self.fonts.body, text_color=ui.TEXT_SOFT).pack(side="left")
        ui.button(mbrow, "Save", self.save_ti_prefs, width=80).pack(side="left", padx=(12, 0))

        # --- cache
        ca = ui.Card(page, "Caches (results reused without new queries)", self.fonts)
        ca.grid(row=3, column=0, sticky="ew")
        cb = ca.body
        cb.grid_columnconfigure(0, weight=1)
        ctk.CTkLabel(cb, textvariable=self.cache_status, anchor="w", justify="left", font=self.fonts.body,
                     text_color=ui.TEXT_SOFT).grid(row=0, column=0, columnspan=2, sticky="w")
        ttl = ctk.CTkFrame(cb, fg_color="transparent")
        ttl.grid(row=1, column=0, columnspan=2, sticky="w", pady=(8, 0))
        for label, var in (("VirusTotal results kept for", self.vt_days_var),
                           ("unknown-to-VirusTotal kept for", self.vt_days_nf_var),
                           ("abuse.ch lookups kept for", self.ti_days_var)):
            ctk.CTkLabel(ttl, text=label, font=self.fonts.body, text_color=ui.TEXT_SOFT).pack(side="left")
            ctk.CTkEntry(ttl, textvariable=var, width=44).pack(side="left", padx=(6, 2))
            ctk.CTkLabel(ttl, text="days", font=self.fonts.body, text_color=ui.TEXT_SOFT).pack(side="left", padx=(0, 16))
        ui.button(ttl, "Save", self.save_ti_prefs, width=80).pack(side="left")
        btns = ctk.CTkFrame(cb, fg_color="transparent")
        btns.grid(row=2, column=0, columnspan=2, sticky="w", pady=(10, 0))
        ui.button(btns, "Refresh", self._refresh_ti_status, width=90).pack(side="left", padx=(0, 6))
        ui.button(btns, "Clear VirusTotal cache", self.on_clear_vt_cache, width=170, danger=True).pack(side="left", padx=(0, 6))
        ui.button(btns, "Clear abuse.ch/RDAP cache", self.on_clear_ti_cache, width=190, danger=True).pack(side="left")
        return page

    def _build_tools_page(self, parent):
        page = ctk.CTkFrame(parent, fg_color="transparent")
        page.grid_columnconfigure(0, weight=1)

        adb = ui.Card(page, "Android Platform-Tools (ADB)", self.fonts)
        adb.grid(row=0, column=0, sticky="ew", pady=(0, ui.GAP))
        self.adb_card = adb
        ab = adb.body
        ab.grid_columnconfigure(0, weight=1)
        self.adb_status_label = ctk.CTkLabel(ab, textvariable=self.adb_status, anchor="w", justify="left",
                                             font=self.fonts.body, text_color=ui.TEXT_SOFT)
        self.adb_status_label.grid(row=0, column=0, sticky="w")
        self.adb_download_btn = ui.button(ab, "Download / Update ADB", self.on_download_adb, width=200)
        self.adb_download_btn.grid(row=0, column=1, sticky="e")
        ui.note(ab, "Downloaded from Google's official platform-tools package (dl.google.com). "
                    "It stays in the tools/ folder: no system install, no PATH change.",
                self.fonts, wraplength=700).grid(row=1, column=0, columnspan=2, sticky="w", pady=(8, 0))

        rep = ui.Card(page, "Reports", self.fonts)
        rep.grid(row=1, column=0, sticky="ew", pady=(0, ui.GAP))
        rpb = rep.body
        rpb.grid_columnconfigure(0, weight=1)
        ui.note(rpb, "Each scan gets its own folder in reports/: 00_summary.pdf with the links to one PDF "
                     "per app (apps/), plus scan.json and the IOC exports.",
                self.fonts, wraplength=700).grid(row=0, column=0, sticky="w")
        ui.button(rpb, "Open reports folder", self.open_reports, width=180).grid(row=0, column=1, sticky="e")

        dev = ui.Card(page, "Device", self.fonts)
        dev.grid(row=2, column=0, sticky="ew")
        db = dev.body
        db.grid_columnconfigure(0, weight=1)
        ctk.CTkLabel(db, textvariable=self.device_status, anchor="w", justify="left",
                     font=self.fonts.body, text_color=ui.TEXT_SOFT).grid(row=0, column=0, sticky="w")
        ui.button(db, "Refresh device", self.on_refresh, width=150).grid(row=0, column=1, sticky="e")

        # "Lingua · Language": anche chi non legge la lingua attuale trova dove cambiarla
        lg = ui.Card(page, tr("Language") + ("" if i18n.language() == "en" else " · Language"), self.fonts,
                     translate=False)
        lg.grid(row=3, column=0, sticky="ew", pady=(ui.GAP, 0))
        lb = lg.body
        lb.grid_columnconfigure(1, weight=1)
        self.lang_menu = ctk.CTkOptionMenu(lb, values=list(i18n.LANGUAGES.values()), width=200,
                                           font=self.fonts.body, dropdown_font=self.fonts.body,
                                           command=self._set_language)
        self.lang_menu.set(i18n.LANGUAGES[i18n.language()])
        self.lang_menu.grid(row=0, column=0, sticky="w")
        ui.note(lb, "Language of the interface and of the PDF reports of the next scans.",
                self.fonts, wraplength=560).grid(row=0, column=1, sticky="w", padx=(12, 0))
        return page

    # ---------------------------------------------------------------- lingua
    def _set_language(self, name: str):
        code = next((c for c, n in i18n.LANGUAGES.items() if n == name), "en")
        if code == i18n.language():
            return
        if self._scanning or self._prescanning:
            self.lang_menu.set(i18n.LANGUAGES[i18n.language()])
            self.log("Finish the scan before changing the language")
            return
        i18n.set_language(code)
        cfg = load_config()
        cfg["language"] = code
        save_config(cfg)
        self._rebuild_ui()
        self.log(tr("Language: {p1}", p1=name))

    def _rebuild_ui(self):
        """Ricostruisce l'interfaccia nella nuova lingua senza perdere registro, risultati e scelte."""
        page = self._page_key or "scan"
        tab = getattr(self, "_result_tab", "log")
        log_text = self.log_text.get("1.0", "end-1c")
        checked = set(self.sel_table.checked)
        search = self.sel_search.get()
        findings = list(self._last_findings)
        pdf = getattr(self, "_last_pdf", "")
        ui.release_entry_traces(self)
        for w in self.winfo_children():
            w.destroy()
        self.pages = {}
        self._page_key = ""
        self._build_ui()
        for var in (self.device_status, self.forge_status, self.adb_status, self.ioc_status,
                    self.ti_status, self.cache_status):
            var.retranslate()
        self._reflect_status()
        self._update_forge_status_filtered()
        self._refresh_adb_status()
        self._refresh_ioc_status()
        self._refresh_ti_status()
        if log_text.strip():
            self.log_text.insert("end", log_text.rstrip("\n") + "\n")
        self.sel_table.checked = checked
        self.sel_search.set(search)
        if findings:
            self._show_results(findings, pdf)
        self.show_page(page)
        self._select_result_tab(tab)
        self._update_start_label()

    def _build_about_page(self, parent):
        page = ctk.CTkFrame(parent, fg_color="transparent")
        page.grid_columnconfigure(0, weight=1)
        card = ui.Card(page, "About ApkScanner", self.fonts)
        card.grid(row=0, column=0, sticky="ew")
        b = card.body
        b.grid_columnconfigure(0, weight=1)
        mark = ui.logo(26, self)
        if mark is not None:
            ctk.CTkLabel(b, text="", image=mark).grid(row=0, column=0, sticky="w", pady=(0, 2))
        else:
            ctk.CTkLabel(b, text=APP_NAME, font=(ui.mono_font(), 18, "bold")).grid(
                row=0, column=0, sticky="w")
        ctk.CTkLabel(b, text=f"Android APK Risk Scanner   ·   v{APP_VERSION}",
                     font=self.fonts.small, text_color=ui.TEXT_DIM).grid(
            row=1, column=0, sticky="w", pady=(0, 10))
        desc = ("Scans the apps installed on a connected Android phone (via ADB) and flags "
                "potentially harmful ones: dangerous permissions, suspicious code patterns, "
                "YARA signatures and embedded network indicators, with a PDF report. "
                "Pre-scan lists every app on the phone in alphabetical order, so you can pick "
                "the ones to analyse.")
        ui.note(b, desc, self.fonts, wraplength=740).grid(row=2, column=0, sticky="w")
        ctk.CTkLabel(b, text="AUTHOR", font=self.fonts.caption, text_color=ui.TEXT_FAINT).grid(
            row=3, column=0, sticky="w", pady=(14, 2))
        ctk.CTkLabel(b, text=CREDITS, font=self.fonts.body, text_color=ui.TEXT_SOFT).grid(
            row=4, column=0, sticky="w")
        ctk.CTkLabel(b, text="LICENSE", font=self.fonts.caption, text_color=ui.TEXT_FAINT).grid(
            row=5, column=0, sticky="w", pady=(14, 2))
        ui.note(b, "GNU GPL v3 with additional attribution terms (section 7). See the LICENSE and "
                   "NOTICE files. The bundled libraries keep their own licenses (THIRD_PARTY_LICENSES.md "
                   "and the licenses folder). ADB (Google platform-tools), the YARA-Forge rules, the "
                   "stalkerware indicators and the abuse.ch feeds are not distributed with the program: "
                   "they are downloaded from their official sources and keep their own licenses.",
                self.fonts, wraplength=740).grid(row=6, column=0, sticky="w")
        links = ctk.CTkFrame(b, fg_color="transparent")
        links.grid(row=7, column=0, sticky="w", pady=(10, 0))
        ui.link(links, "Terms of use", self.show_terms).pack(side="left", padx=(0, 16))
        ui.link(links, "Third-party licenses",
                lambda: self.show_doc("THIRD_PARTY_LICENSES.md", "Third-party licenses")).pack(
            side="left", padx=(0, 16))
        ui.link(links, "NOTICE", lambda: self.show_doc("NOTICE")).pack(side="left", padx=(0, 16))
        ui.link(links, "Licenses folder", self._open_licenses).pack(side="left", padx=(0, 16))
        ui.link(links, "www.osintinfo.net", lambda: _open_url("https://www.osintinfo.net")).pack(side="left")
        cfg = load_config()
        if cfg.get("terms_accepted"):
            ctk.CTkLabel(b, text=tr("Terms of use v{p1} accepted on {p2}",
                p1=cfg.get("terms_accepted"), p2=cfg.get("terms_accepted_at") or "-"),
                font=self.fonts.small, text_color=ui.TEXT_DIM).grid(row=8, column=0, sticky="w", pady=(8, 0))
        return page

    # ------------------------------------------------------------- navigazione

    def show_page(self, key: str):
        if key == self._page_key:
            return
        page = self.pages.get(key)
        if page is None:
            return
        previous = self.pages.get(self._page_key)
        if previous is not None:
            previous.grid_remove()
        page.grid()
        self.rail.select(key)
        titles = {"scan": "Scan", "yara": "YARA Rules", "stalkerware": "Stalkerware",
                  "intel": "Threat Intel", "tools": "Tools", "manual": "Manual", "about": "About"}
        order = {"scan": 1, "yara": 2, "stalkerware": 3, "intel": 4, "tools": 5, "manual": 6, "about": 7}
        self.crumb_label.configure(
            text=f"{APP_NAME.upper()}  /  MODULE {order.get(key, 0):02d}")
        self.title_label.configure(text=titles.get(key, key))
        self._page_key = key

    def _on_configure(self, event):
        if event.widget is not self:
            return
        if self._layout_job is not None:
            self.after_cancel(self._layout_job)
        self._layout_job = self.after(120, self._apply_layout)

    def _apply_layout(self):
        self._layout_job = None
        try:
            width = self.winfo_width() / ui.window_scaling(self)
        except Exception:
            return
        if self.rail.user_choice is None:
            self.rail.set_collapsed(width < 1060)

    def _reflect_status(self):
        """Riporta lo stato del dispositivo nell'intestazione: spia colorata e testo."""
        text = getattr(self.device_status, "_src", None) or self.device_status.get()
        low = text.lower()
        if text.startswith("Connected"):
            color, tcolor = ui.OK, ui.TEXT
        elif "error" in low or "no device" in low or "not installed" in low:
            color, tcolor = ui.ERR, ui.TEXT_SOFT
        else:
            color, tcolor = ui.TEXT_FAINT, ui.TEXT_SOFT
        short = text if len(text) <= 60 else text[:57] + "…"
        try:
            self.state_dot.configure(text_color=color)
            self.state_label.configure(text=short, text_color=tcolor)
        except Exception:
            pass

    # --------------------------------------------------------- strumenti

    def _refresh_adb_status(self):
        name = "adb.exe" if os_key() == "Windows" else "adb"
        local = os.path.join(tools_dir(), "platform-tools", name)
        sys_adb = shutil.which("adb")
        if os.path.isfile(local):
            self.adb_status.set(f"Installed  ·  {local}")
        elif sys_adb:
            self.adb_status.set(f"Found on system  ·  {sys_adb}")
        else:
            self.adb_status.set("Not installed — click Download / Update ADB")
        missing = not (os.path.isfile(local) or sys_adb)
        # senza ADB non si scansiona: voce "Tools" e riquadro di download in rosso
        try:
            if hasattr(self, "rail"):
                self.rail.set_status("tools", ui.ERR if missing else None,
                                     "ADB not downloaded" if missing else "")
            if getattr(self, "adb_card", None) is not None and self.adb_card.winfo_exists():
                self.adb_card.set_alert(ui.ERR if missing else None)
                self.adb_status_label.configure(text_color=ui.ERR if missing else ui.TEXT_SOFT,
                                                font=self.fonts.bold if missing else self.fonts.body)
                if missing:
                    self.adb_download_btn.configure(fg_color=ui.DANGER, hover_color=ui.DANGER_HOVER,
                                                    text_color=ui.BTN_TEXT)
                else:
                    self.adb_download_btn.configure(fg_color=ui.NEUTRAL, hover_color=ui.NEUTRAL_HOVER,
                                                    text_color=ui.TEXT)
        except Exception as e:  # noqa: BLE001 - solo aspetto
            print(f"[!] adb status: {e}")

    # ---------------------------------------------- stato nella barra laterale
    STALE_DAYS = 30

    @staticmethod
    def _age_days(date_text: str) -> Optional[float]:
        """Giorni trascorsi da una data "YYYY-MM-DD HH:MM:SS" (o solo la data); None se illeggibile."""
        text = str(date_text or "").strip()
        for fmt, n in (("%Y-%m-%d %H:%M:%S", 19), ("%Y-%m-%d %H:%M", 16), ("%Y-%m-%d", 10)):
            try:
                return max(0.0, (time.time() - time.mktime(time.strptime(text[:n], fmt))) / 86400)
            except ValueError:
                continue
        return None

    def _rail_state(self, dates: List[str]) -> Tuple[str, str]:
        """Colore e testo per un modulo: rosso mai scaricato, giallo piu' vecchio di 30 giorni, verde."""
        if not dates:
            return ui.ERR, "not downloaded"
        ages = [a for a in (self._age_days(d) for d in dates) if a is not None]
        if not ages:
            return ui.WARN, "download date unknown"
        oldest = max(ages)
        if oldest > self.STALE_DAYS:
            return ui.WARN, f"updated {oldest:.0f} days ago: update it"
        return ui.OK, ("updated today" if oldest < 1 else f"updated {oldest:.0f} days ago")

    def _date_line(self, label, parts: List[Tuple[str, str]]) -> None:
        """Riga "Last update: <data>" nella scheda, verde entro 30 giorni, gialla oltre, rossa se manca."""
        if label is None:
            return
        try:
            if not label.winfo_exists():
                return
        except Exception:
            return
        dated = [(name, d) for name, d in parts if d]
        color, _txt = self._rail_state([d for _n, d in dated])
        if not dated:
            label.configure(text="Never downloaded", text_color=color)
            return
        items = []
        for name, d in parts:
            if not d:
                items.append(f"{name}: not downloaded" if name else "not downloaded")
                continue
            age = self._age_days(d)
            ago = "" if age is None else (" (today)" if age < 1 else f" ({age:.0f} days ago)")
            items.append((f"{name}: " if name else "") + str(d)[:16] + ago)
        label.configure(text="Last update: " + "  ·  ".join(items), text_color=color)

    def _refresh_rail_status(self):
        """Voci YARA / Stalkerware / Threat Intel colorate secondo lo stato dei download,
        e data dell'ultimo aggiornamento colorata allo stesso modo nelle rispettive schede."""
        if not hasattr(self, "rail"):
            return
        try:
            fi = get_forge_rules_info()
            y_date = (fi.get("date") or fi.get("newest_file_time") or "") if fi.get("downloaded") else ""
            self.rail.set_status("yara", *self._rail_state([y_date] if fi.get("downloaded") else []))
            self._date_line(getattr(self, "forge_date_label", None), [("", y_date)])
            meta = indicators.info(script_dir())
            s_date = meta.get("date", "") if meta.get("families") else ""
            self.rail.set_status("stalkerware", *self._rail_state([s_date] if s_date else []))
            self._date_line(getattr(self, "ioc_date_label", None), [("", s_date)])
            feeds = threat_intel.feed_info(script_dir())
            parts = [(label, (feeds.get(k) or {}).get("date", "") if isinstance(feeds.get(k), dict) else "")
                     for k, label in (("threatfox", "ThreatFox"), ("urlhaus", "URLhaus"))]
            self.rail.set_status("intel", *self._rail_state([d for _n, d in parts if d]))
            self._date_line(getattr(self, "ti_date_label", None), parts)
        except Exception as e:  # noqa: BLE001 - lo stato e' solo un'indicazione
            print(f"[!] rail status: {e}")

    def _rail_status_tick(self):
        self._refresh_rail_status()
        self.after(3600 * 1000, self._rail_status_tick)   # un modulo puo' "invecchiare" a programma aperto

    def _refresh_ioc_status(self):
        self._refresh_rail_status()
        meta = indicators.info(script_dir())
        if meta.get("families"):
            self.ioc_status.set(f"{meta['families']} families  ·  {meta.get('packages', 0)} packages, "
                                f"{meta.get('certificates', 0)} certificates, {meta.get('domains', 0)} "
                                f"C2 domains")
            try:
                self.ioc_download_btn.configure(text="Update indicators")
            except Exception:
                pass
        else:
            self.ioc_status.set("Not downloaded — stalkerware matching is skipped during scans")

    # ---------------------------------------------------------- stalkerware

    def _load_ioc(self):
        """Indicatori ufficiali + personalizzati (testo dell'editor, anche non salvato)."""
        try:
            text = self.ioc_custom_text.get("1.0", "end") if hasattr(self, "ioc_custom_text") else None
            return indicators.Indicators.load(script_dir(), custom_text=text)
        except Exception as e:
            self.log(f"Stalkerware indicators not loaded: {e}")
            return None

    def _fill_ioc_table(self):
        if not hasattr(self, "ioc_table"):
            return
        ioc = self._load_ioc()
        self.ioc_table.clear()
        if ioc is None:
            self.ioc_table_note.configure(text="No indicators: download the database above.")
            return
        q = self.ioc_search.get().strip().lower() if hasattr(self, "ioc_search") else ""
        shown = 0
        for e in sorted(ioc.entries, key=lambda x: (x["source"] != "custom", x["name"].lower())):
            hay = " ".join([e["name"], *e["aliases"], *e["packages"], *e["domains"], *e["websites"]]).lower()
            if q and q not in hay:
                continue
            tag = e["source"] if e["source"] == "custom" else e["type"]
            name = e["name"] + (f"  ({', '.join(e['aliases'][:3])})" if e["aliases"] else "")
            self.ioc_table.tree.insert("", "end", values=(
                name, e["type"], ", ".join(e["packages"][:4]) + (" …" if len(e["packages"]) > 4 else ""),
                ", ".join(e["domains"][:3]) + (" …" if len(e["domains"]) > 3 else ""), e["source"],
            ), tags=(tag,))
            shown += 1
        total = ioc.stats()
        self.ioc_table_note.configure(
            text=f"{shown} of {ioc.families} families shown  ·  {total['packages']} packages, "
                 f"{total['certificates']} certificates, {total['domains']} C2 domains"
                 + (f"  ·  {ioc.custom_families} custom" if ioc.custom_families else ""))

    def on_check_phone_ioc(self):
        """Confronto immediato dei pacchetti installati con gli indicatori (senza scansione)."""
        if not self.adb_path:
            self.log("ADB not installed - download it from Tools")
            self.show_page("tools")
            return
        ioc = self._load_ioc()
        if ioc is None:
            self.log("No stalkerware indicators: download them first")
            return
        self.ioc_check_btn.configure(state="disabled", text="Checking…")

        def work():
            try:
                code, out, err = run([self.adb_path, "shell", "pm", "list", "packages"], timeout=60)
                if code != 0:
                    raise RuntimeError(err.strip() or "adb error")
                pkgs = [l.strip()[8:] for l in out.splitlines() if l.strip().startswith("package:")]
                hits = ioc.installed(pkgs)
                if hits:
                    for h in hits:
                        self.after(0, lambda hh=h: self.log(
                            f"⚠️ KNOWN {hh['type'].upper()} installed: {hh['value']} ({hh['name']})"))
                    self.after(0, lambda n=len(hits): self.ioc_table_note.configure(
                        text=f"⚠ {n} known stalkerware package(s) installed on the phone - see the Scan log",
                        text_color=ui.ERR))
                else:
                    self.after(0, lambda n=len(pkgs): self.log(
                        f"Stalkerware check: none of the {n} installed packages is in the indicators "
                        f"(run a full scan for certificate and C2 matching)"))
                    self.after(0, lambda n=len(pkgs): self.ioc_table_note.configure(
                        text=f"No known stalkerware package among the {n} installed packages "
                             f"(full scan also checks certificates and servers)", text_color=ui.OK))
            except Exception as e:
                self.after(0, lambda err=e: self.log(f"Stalkerware check failed: {err}"))
            finally:
                self.after(0, lambda: self.ioc_check_btn.configure(state="normal",
                                                                   text="Check connected phone"))

        threading.Thread(target=work, daemon=True).start()

    def ioc_custom_load(self):
        self.ioc_custom_text.delete("1.0", "end")
        self.ioc_custom_text.insert("1.0", indicators.read_custom(script_dir()))
        self.log(f"Loaded {indicators.CUSTOM_FILE}")
        self._fill_ioc_table()

    def ioc_custom_validate(self) -> bool:
        try:
            entries = indicators.validate_custom(self.ioc_custom_text.get("1.0", "end"))
        except ValueError as e:
            self.log(f"Custom indicators: {e}")
            return False
        self.log(f"Custom indicators: OK ({len(entries)} families)")
        self._fill_ioc_table()
        return True

    def ioc_custom_save(self):
        if not self.ioc_custom_validate():
            self.log("Not saved: fix the errors above")
            return
        indicators.write_custom(script_dir(), self.ioc_custom_text.get("1.0", "end"))
        self.log(f"Saved {indicators.CUSTOM_FILE}")

    # ---------------------------------------------------------- threat intel

    def save_ti_prefs(self):
        cfg = load_config()
        cfg["abusech_auth_key"] = self.abusech_key_var.get().strip()
        cfg["ti_online"] = bool(self.ti_online_var.get())
        cfg["ti_rdap"] = bool(self.ti_rdap_var.get())
        cfg["deep_analysis"] = bool(self.deep_var.get())
        for key, var, default in (("deep_max_dex_mb", self.deep_mb_var, 12),
                                  ("virustotal_cache_days", self.vt_days_var, 7),
                                  ("virustotal_cache_days_not_found", self.vt_days_nf_var, 1),
                                  ("ti_cache_days", self.ti_days_var, 7)):
            try:
                cfg[key] = max(1, int(float(var.get().strip())))
            except Exception:
                cfg[key] = default
                var.set(str(default))
        save_config(cfg)
        self.log("Threat-intel preferences saved")
        self._refresh_ti_status()

    def _refresh_ti_status(self):
        self._refresh_rail_status()
        info = threat_intel.feed_info(script_dir())
        parts = []
        for name, label in (("threatfox", "ThreatFox"), ("urlhaus", "URLhaus")):
            f = info.get(name)
            if f:
                n = f.get("iocs") or f.get("urls") or 0
                parts.append(f"{label}: {n} IOCs")
        self.ti_status.set("  ·  ".join(parts) if parts else
                           "No feeds downloaded: enter the Auth-Key and press Download")
        vt = VirusTotalClient.cache_stats()
        tis = threat_intel.ThreatIntel(script_dir()).stats() if os.path.isfile(
            os.path.join(script_dir(), threat_intel.ThreatIntel.CACHE_FILE)) else {}
        self.cache_status.set(
            f"VirusTotal: {vt['entries']} hashes cached ({vt['clean']} clean, {vt['flagged']} flagged, "
            f"{vt['not_found']} unknown; oldest {vt['oldest_days']} days)   ·   "
            f"abuse.ch/RDAP: {tis.get('cache_hashes', 0)} hashes, {tis.get('cache_domains', 0)} domains, "
            f"{tis.get('cache_rdap', 0)} RDAP lookups cached")

    def on_download_ti_feeds(self):
        key = self.abusech_key_var.get().strip()
        if not key:
            self.log(f"abuse.ch Auth-Key missing: get a free one at {threat_intel.AUTH_PORTAL}")
            return
        self.save_ti_prefs()
        self.ti_download_btn.configure(state="disabled", text="Downloading…")
        self._ti_progress_show()

        def work():
            try:
                threat_intel.download_feeds(
                    script_dir(), key,
                    log=lambda m: self.after(0, lambda mm=m: self.log(mm)),
                    progress=lambda *a: self.after(0, lambda aa=a: self._ti_progress_update(*aa)))
            except Exception as e:
                self.after(0, lambda err=e: self.log(f"Threat-intel feeds: {err}"))
            finally:
                self.after(0, self._ti_progress_hide)
                self.after(0, self._refresh_ti_status)
                self.after(0, lambda: self.ti_download_btn.configure(state="normal",
                                                                     text="Download / Update feeds"))

        threading.Thread(target=work, daemon=True).start()

    def _ti_progress_show(self):
        self._ti_prog_speed = (time.monotonic(), 0, "")
        self.ti_pbar.configure(mode="indeterminate")
        self.ti_pbar.start()
        self._ti_prog_indet = True
        self.ti_prog_label.configure(text="…")
        self.ti_prog_row.grid()

    def _ti_progress_hide(self):
        try:
            self.ti_pbar.stop()
        except Exception:
            pass
        self._ti_prog_indet = False
        self.ti_prog_row.grid_remove()

    def _ti_progress_update(self, feed, done, total, idx, count):
        """Barra + "ThreatFox (1/2)  3.2 / 7.0 MB · 450 KB/s"; indeterminata se manca la dimensione."""
        now = time.monotonic()
        t0, d0, f0 = self._ti_prog_speed
        if f0 != feed or done < d0:
            self._ti_prog_speed = (now, done, feed)
            speed = ""
        else:
            el = now - t0
            speed = f"  ·  {(done - d0) / el / 1024:.0f} KB/s" if el > 0.5 else ""
        mb = done / 1048576
        if total > 0:
            if self._ti_prog_indet:
                self.ti_pbar.stop()
                self.ti_pbar.configure(mode="determinate")
                self._ti_prog_indet = False
            self.ti_pbar.set(max(0.0, min(1.0, done / total)))
            size = f"{mb:.1f} / {total / 1048576:.1f} MB  ({done * 100 // total}%)"
        else:
            if not self._ti_prog_indet:
                self.ti_pbar.configure(mode="indeterminate")
                self.ti_pbar.start()
                self._ti_prog_indet = True
            size = f"{mb:.1f} MB"
        step = f" ({idx}/{count})" if count > 1 else ""
        self.ti_prog_label.configure(text=f"{feed}{step}  {size}{speed}")

    def on_clear_vt_cache(self):
        try:
            os.remove(os.path.join(script_dir(), "vt_cache.json"))
            self.log("VirusTotal cache cleared")
        except FileNotFoundError:
            self.log("VirusTotal cache already empty")
        self._refresh_ti_status()

    def on_clear_ti_cache(self):
        threat_intel.clear_cache(script_dir())
        self.log("abuse.ch/RDAP cache cleared")
        self._refresh_ti_status()

    def on_download_ioc(self):
        try:
            self.ioc_download_btn.configure(state="disabled", text="Downloading…")
        except Exception:
            pass

        def work():
            try:
                indicators.download(script_dir(), lambda m: self.after(0, lambda mm=m: self.log(mm)))
            except Exception as e:
                self.after(0, lambda err=e: self.log(f"Stalkerware indicators download failed: {err}"))
            finally:
                self.after(0, self._refresh_ioc_status)
                self.after(0, self._fill_ioc_table)
                self.after(0, lambda: self.ioc_download_btn.configure(state="normal"))

        threading.Thread(target=work, daemon=True).start()

    def on_download_adb(self):
        try:
            self.adb_download_btn.configure(state="disabled", text="Downloading…")
        except Exception:
            pass

        def work():
            try:
                path = download_platform_tools(lambda m: self.after(0, lambda msg=m: self.log(msg)))
                if path:
                    self.adb_path = path
                    self.after(0, lambda p=path: self.log(f"Platform-tools ready: {p}"))
                    self.after(0, self.init_adb)
                else:
                    self.after(0, lambda: self.log("Platform-tools download failed: adb not found"))
            except Exception as e:
                self.after(0, lambda err=e: self.log(f"Download failed: {err}"))
            finally:
                self.after(0, self._refresh_adb_status)
                self.after(0, lambda: self.adb_download_btn.configure(
                    state="normal", text="Download / Update ADB"))

        threading.Thread(target=work, daemon=True).start()

    def open_reports(self):
        rdir = ensure_reports_dir()
        try:
            if os_key() == "Windows":
                os.startfile(rdir)  # type: ignore[attr-defined]  # noqa
            elif os_key() == "Darwin":
                subprocess.Popen(["open", rdir])
            else:
                subprocess.Popen(["xdg-open", rdir])
        except Exception as e:
            self.log(f"Cannot open reports folder: {e}")

    def _on_close(self):
        if self._scanning and not getattr(self, "_close_confirmed", False):
            def really():
                self._close_confirmed = True
                self._on_close()
            ui.dialog(self, "Scan in progress",
                      "A scan is still running. Closing now stops it and no report is saved.",
                      self.fonts, ok_text="Close anyway", on_ok=really, cancel_text="Keep scanning",
                      danger=True)
            return
        try:
            cfg = load_config()
            cfg["virustotal_api_key"] = self.vt_key_var.get().strip()
            cfg["virustotal_enabled"] = bool(self.vt_enable.get())
            cfg["use_yara_forge"] = bool(self.use_forge.get())
            save_config(cfg)
        except Exception:
            pass
        self.destroy()

    def log(self, msg: str):
        if threading.current_thread() is not threading.main_thread():
            self.after(0, lambda m=msg: self.log(m))
            return
        msg = tr_auto(msg)
        ts = time.strftime("%H:%M:%S")
        line = f"[{ts}] {msg}\n"
        self.log_text.insert("end", line)
        # il registro non cresce all'infinito: con migliaia di righe Tk rallenta molto
        try:
            lines = int(self.log_text.index("end-1c").split(".")[0])
            if lines > 5000:
                self.log_text.delete("1.0", f"{lines - 4000}.0")
        except Exception:
            pass
        self.log_text.see("end")

    # ---------------------------------------------------------- risultati
    def _select_result_tab(self, key: str):
        self._result_tab = key
        self.result_tabs.select(key)
        for w in (self.results_table, self.log_text, self.sel_box):
            w.grid_remove()
        if key == "log":
            self.log_text.grid()
            self.result_hint.configure(text="")
        elif key == "select":
            self.sel_box.grid()
            self._fill_selection()
        else:
            self.results_table.grid()
            self._fill_results()

    # ------------------------------------------------------------ prescansione e scelta delle app

    def on_prescan(self):
        if not self.adb_path:
            self.log("ADB not installed - download it from Tools")
            self.show_page("tools")
            return
        if self._scanning or self._prescanning:
            return
        self._prescanning = True
        self.prescan_btn.configure(state="disabled", text="Listing…")
        custom = self.ioc_custom_text.get("1.0", "end") if hasattr(self, "ioc_custom_text") else None
        self.log("Pre-scan: listing the apps on the phone…")
        threading.Thread(target=self._prescan_thread, args=(custom,), daemon=True).start()

    def _prescan_thread(self, custom_ioc_text: Optional[str]):
        """Solo l'elenco dei pacchetti (nessun APK copiato): pochi secondi."""
        try:
            ok, dmsg = ensure_device(self.adb_path)
            if not ok:
                self.after(0, lambda m=dmsg: self.log(f"Pre-scan: {m}"))
                return
            serial = device_checks.device_serial(self.adb_path)
            pairs = list_installed(self.adb_path, True)
            meta = package_meta(self.adb_path)
            system, installers = meta["system"], meta["installers"]
            known: Dict[str, str] = {}
            try:
                ioc = indicators.Indicators.load(script_dir(), custom_text=custom_ioc_text)
                if ioc:
                    known = {h["value"]: h.get("name", "") for h in ioc.installed(p for p, _d in pairs)}
            except Exception:
                pass
            apps = []
            for pkg, path in sorted(pairs, key=lambda t: t[0].lower()):
                inst = installers.get(pkg)
                is_sys = pkg in system
                prof = OTHER_PROFILE_APPS.get(pkg)
                apps.append({"package": pkg, "path": path, "system": is_sys, "installer_pkg": inst or "",
                             "installer": installer_label(inst, is_sys) + (f" · {prof['kind']}" if prof else ""),
                             "store": inst in TRUSTED_STORES,
                             "known": known.get(pkg, "")})
            self.after(0, lambda: self._prescan_done(serial, dmsg, apps))
        except Exception as e:
            self.after(0, lambda err=e: self.log(f"Pre-scan failed: {err}"))
        finally:
            self.after(0, self._prescan_finished)

    def _prescan_finished(self):
        self._prescanning = False
        self.prescan_btn.configure(state="disabled" if self._scanning else "normal", text="Pre-scan")

    def _prescan_done(self, serial: str, dmsg: str, apps: List[Dict[str, Any]]):
        pkgs = {a["package"] for a in apps}
        old = self._prescan
        if old and old.get("serial") == serial:
            # stesso telefono: si tengono le scelte fatte, le app nuove arrivano spuntate
            old_pkgs = {a["package"] for a in old["apps"]}
            self.sel_table.checked = (self.sel_table.checked & pkgs) | (pkgs - old_pkgs)
        else:
            self.sel_table.checked = set(pkgs)
        self._prescan = {"serial": serial, "device": dmsg, "apps": apps}
        n_sys = sum(1 for a in apps if a["system"])
        self.log(f"Pre-scan: {len(apps)} apps ({len(apps) - n_sys} user, {n_sys} system). "
                 f"Tick the ones to analyse in 'App selection', then Start Scan.")
        for a in apps:
            if a["known"]:
                self.log(f"⚠️ KNOWN STALKERWARE installed: {a['package']} ({a['known']})")
        self._select_result_tab("select")

    def _fill_selection(self):
        if not hasattr(self, "sel_table"):
            return
        t = self.sel_table
        t.clear()
        ps = self._prescan
        if ps:
            q = self.sel_search.get().strip().lower()
            inc = bool(self.include_system.get())
            for a in ps["apps"]:
                if a["system"] and not inc:
                    continue
                if q and q not in a["package"].lower() and q not in a["installer"].lower():
                    continue
                note = f"KNOWN STALKERWARE: {a['known']}" if a["known"] else ""
                tags = ("known",) if a["known"] else (("system",) if a["system"] else ())
                t.insert(a["package"], (a["package"], tr_auto(a["installer"]),
                                        tr("system") if a["system"] else tr("user"), tr_auto(note)),
                         checked=a["package"] in t.checked, tags=tags)
        t.sync_header()
        self._selection_changed()

    def _eligible_apps(self) -> List[Dict[str, Any]]:
        """App della prescansione che la scansione puo' analizzare (sistema solo se richiesto)."""
        if not self._prescan:
            return []
        inc = bool(self.include_system.get())
        return [a for a in self._prescan["apps"] if inc or not a["system"]]

    def _selected_packages(self) -> Optional[Set[str]]:
        """None = tutte le app (nessuna prescansione, o tutte spuntate); altrimenti le app scelte."""
        if not self._prescan:
            return None
        elig = [a["package"] for a in self._eligible_apps()]
        sel = {p for p in elig if p in self.sel_table.checked}
        return None if len(sel) == len(elig) else sel

    def _selection_changed(self):
        if not self._prescan:
            self.result_tabs.set_count("select", "")
            if self._result_tab == "select":
                self.result_hint.configure(text="Click Pre-scan to list the apps on the phone")
            self._update_start_label()
            return
        elig = self._eligible_apps()
        n = sum(1 for a in elig if a["package"] in self.sel_table.checked)
        self.result_tabs.set_count("select", f"{n}/{len(elig)}", ui.ACCENT if n < len(elig) else None)
        if self._result_tab == "select":
            shown = len(self.sel_table.visible())
            self.result_hint.configure(
                text=f"{n} of {len(elig)} selected  ·  {shown} shown  ·  click a row to tick or untick it")
        self._update_start_label()

    def _update_start_label(self):
        if getattr(self, "_scanning", False) or not hasattr(self, "start_btn"):
            return
        sel = self._selected_packages()
        self.start_btn.configure(text="Start Scan" if sel is None else f"Scan {len(sel)} selected")

    def _sel_quick(self, mode: str):
        rows = self.sel_table.visible()
        if mode == "all":
            self.sel_table.set_checked(rows, True)
        elif mode == "none":
            self.sel_table.set_checked(rows, False)
        else:
            # solo le app utente che non arrivano da uno store ufficiale
            by = {a["package"]: a for a in (self._prescan or {}).get("apps", [])}
            want = {r for r in rows if r in by and not by[r]["store"] and not by[r]["system"]}
            self.sel_table.set_checked([r for r in rows if r not in want], False)
            self.sel_table.set_checked(sorted(want), True)

    def _clear_results(self):
        self._last_findings = []
        self.results_table.clear()
        for key in ("all", "HIGH", "MEDIUM", "LOW"):
            self.result_tabs.set_count(key, "")
        self.open_report_btn.configure(state="disabled")
        self._select_result_tab("log")

    def _show_results(self, findings, pdf_path: str):
        self._last_findings = list(findings)
        self._last_pdf = pdf_path
        counts = {r: sum(1 for f in findings if f.risk == r) for r in ("HIGH", "MEDIUM", "LOW")}
        self.result_tabs.set_count("all", len(findings))
        self.result_tabs.set_count("HIGH", counts["HIGH"], ui.RISK_HIGH if counts["HIGH"] else None)
        self.result_tabs.set_count("MEDIUM", counts["MEDIUM"], ui.RISK_MEDIUM if counts["MEDIUM"] else None)
        self.result_tabs.set_count("LOW", counts["LOW"])
        self.open_report_btn.configure(state="normal")
        self._select_result_tab("HIGH" if counts["HIGH"] else "all")

    @staticmethod
    def _signals(f) -> str:
        items = list(f.flags) or list(f.evidence)
        text = "; ".join(tr_auto(str(x)) for x in items[:3])
        return text if len(text) <= 160 else text[:157] + "…"

    def _fill_results(self):
        key = self._result_tab
        self.results_table.clear()
        shown = 0
        for i, f in enumerate(self._last_findings):
            if key not in ("all", f.risk):
                continue
            name = f.app_name or ""
            if f.source and f.source != "installed":
                name = (name + "  (file)").strip()
            self.results_table.tree.insert("", "end", iid=str(i), values=(
                tr(f.risk), f.score, name, f.package, self._signals(f)), tags=(f.risk,))
            shown += 1
        self.result_hint.configure(
            text=f"{shown} app(s)  ·  double-click for details" if shown else
            ("No apps in this group" if self._last_findings else "Run a scan to see the results"))

    def _open_result_detail(self, _event=None):
        sel = self.results_table.tree.selection()
        if not sel:
            return
        try:
            f = self._last_findings[int(sel[0])]
        except (ValueError, IndexError):
            return
        win = ctk.CTkToplevel(self)
        win.title(f"{f.app_name or f.package} - {APP_NAME}")
        w, h = 760, 560
        x = self.winfo_rootx() + max(0, (self.winfo_width() - w) // 2)
        y = self.winfo_rooty() + max(0, (self.winfo_height() - h) // 3)
        win.geometry(f"{w}x{h}+{x}+{y}")
        win.transient(self)
        ui.set_icon(win)
        box = ctk.CTkFrame(win, fg_color=ui.PANEL, border_width=1, border_color=ui.BORDER, corner_radius=4)
        box.pack(fill="both", expand=True, padx=10, pady=10)
        head = ctk.CTkFrame(box, fg_color="transparent")
        head.pack(fill="x", padx=18, pady=(16, 4))
        color = {"HIGH": ui.RISK_HIGH, "MEDIUM": ui.RISK_MEDIUM}.get(f.risk, ui.OK)
        ctk.CTkLabel(head, text=f"● {tr(f.risk)}", font=self.fonts.bold, text_color=color).pack(side="left")
        ctk.CTkLabel(head, text=f"   {tr('score')} {f.score}", font=self.fonts.mono,
                     text_color=ui.TEXT_DIM).pack(side="left")
        ctk.CTkLabel(box, text=f.app_name or f.package, font=self.fonts.page, text_color=ui.TEXT,
                     anchor="w").pack(fill="x", padx=18)
        ctk.CTkLabel(box, text=f"{f.package}   ·   v{f.version_name or '?'}   ·   "
                               f"{tr('system app') if f.is_system else tr('user app')}",
                     font=self.fonts.small, text_color=ui.TEXT_DIM, anchor="w").pack(fill="x", padx=18)
        text = ctk.CTkTextbox(box, font=self.fonts.mono, wrap="word")
        text.pack(fill="both", expand=True, padx=18, pady=(12, 10))
        parts = []
        if f.flags:
            parts.append(tr("STRONG SIGNALS") + "\n" + "\n".join(f"  • {tr_auto(x)}" for x in f.flags))
        if f.evidence:
            parts.append(tr("EVIDENCE") + "\n" + "\n".join(f"  • {tr_auto(x)}" for x in f.evidence))
        if f.yara_matches:
            parts.append("YARA\n" + "\n".join(f"  • {x}" for x in f.yara_matches))
        if f.vt:
            parts.append(f"VIRUSTOTAL\n  {f.vt}")
        if f.apk_sha256:
            parts.append(f"SHA-256\n  {f.apk_sha256}")
        if f.installer:
            parts.append(f"{tr('INSTALLER')}\n  {f.installer}")
        if f.apk_path_device:
            parts.append(f"{tr('PATH')}\n  {f.apk_path_device}")
        text.insert("1.0", "\n\n".join(parts) or tr("No details."))
        text.configure(state="disabled")
        btns = ctk.CTkFrame(box, fg_color="transparent")
        btns.pack(fill="x", padx=18, pady=(0, 16))
        ui.button(btns, "Close", win.destroy, width=100).pack(side="right")
        base_dir = os.path.dirname(getattr(self, "_last_pdf", "") or "")
        detail = os.path.join(base_dir, *f.detail_file.split("/")) if (f.detail_file and base_dir) else ""
        if detail and os.path.isfile(detail):
            ui.button(btns, "Open detail PDF", lambda p=detail: self._open_path(p), primary=True,
                      width=150).pack(side="right", padx=(0, 8))
        win.bind("<Escape>", lambda _e: win.destroy())
        ui.style_titlebar(win)
        win.after(60, lambda: (win.lift(), win.focus_force()) if win.winfo_exists() else None)

    def _open_path(self, path: str):
        try:
            if os_key() == "Windows":
                os.startfile(path)  # type: ignore[attr-defined]  # noqa
            elif os_key() == "Darwin":
                subprocess.Popen(["open", path])
            else:
                subprocess.Popen(["xdg-open", path])
        except Exception as e:
            self.log(f"Cannot open {path}: {e}")

    def open_last_report(self):
        path = getattr(self, "_last_pdf", "")
        if not path or not os.path.isfile(path):
            ui.dialog(self, "Report", "The report file was not found.", self.fonts)
            return
        try:
            if os_key() == "Windows":
                os.startfile(path)  # type: ignore[attr-defined]  # noqa
            elif os_key() == "Darwin":
                subprocess.Popen(["open", path])
            else:
                subprocess.Popen(["xdg-open", path])
        except Exception as e:
            self.log(f"Cannot open report: {e}")

    def _scan_finished(self):
        self._scanning = False
        self.start_btn.configure(state="normal", text="Start Scan")
        self.prescan_btn.configure(state="normal")
        self._update_start_label()

    def set_progress(self, val: float):
        self.pbar.set(max(0.0, min(1.0, val)))

    def toggle_key(self):
        self.vt_entry.configure(show="" if self.show_key.get() else "*")

    def save_prefs(self):
        cfg = load_config()
        cfg["virustotal_api_key"] = self.vt_key_var.get().strip()
        cfg["virustotal_enabled"] = bool(self.vt_enable.get())
        cfg["use_yara_forge"] = bool(self.use_forge.get())
        save_config(cfg)
        self.log("Preferences saved")

    def _update_forge_status_filtered(self):
        """Versione aggiornata che mostra info sul filtro Android"""
        self._refresh_rail_status()
        try:
            forge_info = get_forge_rules_info()

            if forge_info.get("downloaded", False):
                count = forge_info.get("count", 0)
                total_available = forge_info.get("total_available", 0)
                filtered_out = forge_info.get("filtered_out", 0)

                if total_available > 0:
                    self.forge_status.set(
                        f"YARA-Forge: {count} Android rules (filtered {filtered_out}/{total_available})")
                else:
                    self.forge_status.set(f"YARA-Forge: {count} Android rules downloaded")

                if hasattr(self, 'download_forge_btn'):
                    self.download_forge_btn.configure(text="Update Android YARA Rules")
            else:
                self.forge_status.set("YARA-Forge: Not downloaded")
                if hasattr(self, 'download_forge_btn'):
                    self.download_forge_btn.configure(text="Download Android YARA Rules")

        except Exception as e:
            self.forge_status.set(f"YARA-Forge: Error checking status")
            print(f"[!] Error updating forge status: {e}")



    # ==============================================================================
    # CORREZIONE 2: Download YARA-Forge senza duplicati
    # ==============================================================================

    def on_download_forge_filtered(self):
        """
        Scarica YARA-Forge e tiene SOLO le regole Android.
        - Se nello zip c'è un unico 'yara-rules-full.yar', lo spezza in regole singole
          con uno splitter SEMPLICE basato sugli header 'rule ...' (nessuna dipendenza esterna).
        - Altrimenti filtra file-per-file.
        Scrive i risultati in tools/yara-forge + forge_info.json.
        """
        print("[YF] CLICK: === DOWNLOAD BUTTON PRESSED - ANDROID FILTERED VERSION ===")
        if hasattr(self, 'download_forge_btn'):
            try:
                self.download_forge_btn.configure(state="disabled", text="Downloading...")
            except Exception:
                pass

        def do_download_work():
            import os, time, json, re, zipfile, shutil, urllib.request, ssl, traceback

            # ---------- helper locali ----------
            def ui_log(msg: str):
                try:
                    self.after(0, lambda m=msg: self.log(m))
                except Exception:
                    print("[YF][UI]", msg)

            def extract_import_header(yara_text: str) -> str:
                # deduplica gli import globali presenti nel file "full"
                imps = sorted({m.group(1).strip()
                               for m in re.finditer(r'(?m)^\s*import\s+"([^"]+)"\s*', yara_text)})
                return "".join(f'import "{name}"\n' for name in imps) + ("\n" if imps else "")

            def split_yara_rules_simple(yara_text: str):
                """Split robusto con bilanciamento delle graffe.

                Delega a split_yara_rules_balanced(): non tronca mai una regola
                prima della sua `condition` (causa del vecchio errore di compile).
                """
                return split_yara_rules_balanced(yara_text)

            # -----------------------------------

            ok = False
            kept = 0
            total = 0
            skipped = 0
            final_msg = ""

            # cartelle base
            try:
                base = script_dir()
            except Exception:
                base = os.path.dirname(os.path.abspath(__file__))

            tools_dir = os.path.join(base, "tools")
            out_dir = os.path.join(tools_dir, "yara-forge")
            temp_dir_root = os.path.join(base, "temp")

            os.makedirs(tools_dir, exist_ok=True)
            os.makedirs(temp_dir_root, exist_ok=True)

            # pulizia output
            if os.path.exists(out_dir):
                shutil.rmtree(out_dir, ignore_errors=True)
            os.makedirs(out_dir, exist_ok=True)

            try:
                # --- download ---
                tmp = os.path.join(temp_dir_root, f"download_{int(time.time())}")
                os.makedirs(tmp, exist_ok=True)
                zip_path = os.path.join(tmp, "yara-forge.zip")

                url = globals().get("YF_URL",
                                    "https://github.com/YARAHQ/yara-forge/releases/latest/download/yara-forge-rules-full.zip")
                ui_log("Downloading from GitHub.")
                ctx = ssl.create_default_context()
                try:
                    ctx.check_hostname = False
                    ctx.verify_mode = ssl.CERT_NONE
                except Exception:
                    pass
                req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"})
                with urllib.request.urlopen(req, context=ctx, timeout=60) as resp, open(zip_path, "wb") as out:
                    shutil.copyfileobj(resp, out)

                size = os.path.getsize(zip_path)
                ui_log(f"Downloaded {size} bytes - filtering Android rules.")

                # --- estrazione + filtro ---
                with zipfile.ZipFile(zip_path, 'r') as z:
                    members = [n for n in z.namelist() if n.lower().endswith(('.yar', '.yara'))]
                    total = len(members)
                    print(f"[YF] .yar nel pacchetto: {total}")

                    if total == 1:
                        # unico "full"
                        name = members[0]
                        print(f"[YF] File unico: {name}")
                        ui_log("Single consolidated YARA file detected. Splitting into rules...")
                        big = z.read(name).decode('utf-8', errors='ignore')

                        header_imports = extract_import_header(big)
                        rules = split_yara_rules_simple(big)
                        print(f"[YF] Header 'rule' trovati: {len(rules)}")

                        used = set()
                        for i, (rname, rtext) in enumerate(rules, 1):
                            try:
                                # filtro Android: usa sia nome regola che contenuto
                                if is_android_relevant_rule(rname, rtext.encode('utf-8', errors='ignore')):
                                    safe = re.sub(r'[^A-Za-z0-9_.-]', '_', rname)[:120] or f"rule_{i}"
                                    fname = f"forge_android_{safe}.yar"
                                    fpath = os.path.join(out_dir, fname)
                                    c = 1
                                    while fname in used or os.path.exists(fpath):
                                        fname = f"forge_android_{safe}_{c}.yar"
                                        fpath = os.path.join(out_dir, fname)
                                        c += 1
                                    used.add(fname)
                                    with open(fpath, "w", encoding="utf-8") as fo:
                                        if header_imports:
                                            fo.write(header_imports)
                                        fo.write(rtext.strip() + "\n")
                                    kept += 1
                                else:
                                    skipped += 1
                            except Exception:
                                skipped += 1

                        ui_log(f"Filtering complete: {kept} Android rules kept, {skipped} discarded")
                        print(f"[YF] Kept={kept} Skipped={skipped}")

                    else:
                        # multi-file -> filtra file per file
                        ui_log(f"Found {total} YARA files - filtering for Android.")
                        for name in members:
                            basef = os.path.basename(name)
                            if not basef: continue
                            try:
                                content = z.read(name)
                                if is_android_relevant_rule(basef, content):
                                    target = os.path.join(out_dir, basef)
                                    root, ext = os.path.splitext(basef)
                                    c = 1
                                    while os.path.exists(target):
                                        target = os.path.join(out_dir, f"{root}_{c}{ext}")
                                        c += 1
                                    with open(target, "wb") as fo:
                                        fo.write(content)
                                    kept += 1
                                else:
                                    skipped += 1
                            except Exception:
                                skipped += 1
                        ui_log(f"Filtering complete: {kept} Android files kept, {skipped} discarded")

                # cleanup
                try:
                    os.remove(zip_path);
                    os.rmdir(tmp)
                except Exception:
                    pass

                # metadati
                info = {
                    "downloaded": True,
                    "count": kept,
                    "total_available": total,
                    "filtered_out": skipped,
                    "filter_type": "android_only",
                    "date": time.strftime("%Y-%m-%d %H:%M:%S"),
                }
                with open(os.path.join(out_dir, "forge_info.json"), "w", encoding="utf-8") as jf:
                    json.dump(info, jf, indent=2)

                ok = True
                final_msg = f"Android YARA-Forge ready: {kept} rules (filtered {skipped})."

            except Exception as e:
                final_msg = f"Download/Filter failed: {e}"
                print("[YF][ERROR]", final_msg);
                print(traceback.format_exc())

            # update UI
            def finish():
                ui_log(final_msg)
                if ok and hasattr(self, "_update_forge_status_filtered"):
                    self._update_forge_status_filtered()
                if hasattr(self, 'download_forge_btn'):
                    try:
                        self.download_forge_btn.configure(state="normal", text="Update Android YARA Rules")
                    except Exception:
                        pass

            try:
                self.after(0, finish)
            except Exception:
                finish()

        import threading
        threading.Thread(target=do_download_work, daemon=True).start()

    def yara_load(self):
        self.yara_text.delete("1.0", "end")
        self.yara_text.insert("1.0", read_yara_conf_text())
        self.log("Loaded yara.conf")

    def yara_save(self):
        text = self.yara_text.get("1.0", "end")
        write_yara_conf_text(text)
        self.log("Saved yara.conf")
        self._refresh_yara_conf_info()

    def _refresh_yara_conf_info(self):
        """Numero di regole e data dell'ultima modifica di yara.conf, accanto ai pulsanti."""
        try:
            text = read_yara_conf_text()
            n = len(re.findall(r"(?m)^\s*(?:private\s+|global\s+)*rule\s+\w+", text))
            when = time.strftime("%Y-%m-%d %H:%M", time.localtime(os.path.getmtime(yara_conf_path())))
            self.yara_conf_info.configure(text=f"{n} rules  ·  last modified {when}")
        except Exception:
            self.yara_conf_info.configure(text="")

    def yara_validate(self):
        text = self.yara_text.get("1.0", "end")
        if not YARA_OK:
            self.log("yara-python not installed")
            return
        try:
            # Test compilation with current settings
            use_forge = self.use_forge.get()
            rules = compile_yara_from_sources(text, use_forge=use_forge)
            if rules:
                if use_forge:
                    forge_info = get_forge_rules_info()
                    forge_count = forge_info.get("count", 0) if forge_info.get("downloaded") else 0
                    self.log(f"YARA rules: OK (includes {forge_count} YARA-Forge rules)")
                else:
                    self.log("YARA rules: OK")
            else:
                self.log("YARA rules: Compilation failed")
        except Exception as e:
            self.log(f"YARA rules error: {e}")

    def init_adb(self):
        """Prepara ADB e cerca il telefono in background: un download dei platform-tools
        o un adb lento non bloccano piu' la finestra."""
        if self._adb_busy:
            return
        self._adb_busy = True
        self.device_status.set("Checking ADB…")

        def work():
            adb = None
            try:
                adb = find_adb()
                if not adb:
                    text = "ADB not installed - download it from Tools"
                else:
                    ok, msg = ensure_device(adb)
                    text = msg if ok else ("ADB ready - " + msg)
            except Exception as e:
                text = f"ADB error: {e}"
            self.after(0, lambda a=adb, t=text: self._adb_ready(a, t))

        threading.Thread(target=work, daemon=True).start()

    def _adb_ready(self, adb, text):
        if adb:
            self.adb_path = adb
        self._adb_busy = False
        self.device_status.set(text)
        self._refresh_adb_status()

    def on_refresh(self):
        if not self.adb_path:
            self.init_adb()
            return
        if self._adb_busy:
            return
        self._adb_busy = True
        self.device_status.set("Looking for device…")
        adb = self.adb_path

        def work():
            try:
                _ok, msg = ensure_device(adb)
            except Exception as e:
                msg = f"Device check error: {e}"
            self.after(0, lambda m=msg: self._adb_ready(None, m))

        threading.Thread(target=work, daemon=True).start()




    def on_start(self):
        if not REPORTLAB_OK:
            self.log("reportlab not installed. pip install reportlab")
            return
        if not self.adb_path:
            self.log("ADB not installed - download it from Tools")
            self.show_page("tools")
            return
        try:
            limit = int(self.limit_var.get().strip() or "0")
        except Exception:
            limit = 0
        if self._scanning:
            return
        if self._prescanning:
            self.log("Wait for the pre-scan to finish")
            return
        selected = self._selected_packages()
        if selected is not None and not selected:
            self.log("No app selected: tick at least one app in 'App selection' "
                     "(the box in the table header ticks them all).")
            self._select_result_tab("select")
            return
        # le scelte dell'utente si leggono qui, nel thread principale: il thread di
        # scansione non tocca i widget
        self._opts = {
            "yara_text": self.yara_text.get("1.0", "end") if getattr(self, "yara_text", None) else None,
            "use_forge": bool(self.use_forge.get()),
            "ioc_text": self.ioc_custom_text.get("1.0", "end") if hasattr(self, "ioc_custom_text") else None,
            "include_system": bool(self.include_system.get()),
            "scan_storage": bool(self.scan_storage.get()),
            "vt_enable": bool(self.vt_enable.get()),
            "vt_key": self.vt_key_var.get().strip(),
            "selected": sorted(selected) if selected is not None else None,
            "prescan_serial": (self._prescan or {}).get("serial", "") if selected is not None else "",
        }
        self._scanning = True
        self.prescan_btn.configure(state="disabled")
        self.start_btn.configure(state="disabled", text="Scanning…")
        self.set_progress(0.0)
        self._clear_results()
        self.log("Starting scan...")
        t = threading.Thread(target=self._scan_thread, args=(limit,), daemon=True)
        t.start()



    def _scan_thread(self, limit: int):
        try:
            opts = self._opts
            tmpdir = None
            # la scelta delle app vale solo per il telefono della prescansione
            if opts.get("prescan_serial"):
                now_serial = device_checks.device_serial(self.adb_path)
                if now_serial and now_serial != opts["prescan_serial"]:
                    self.after(0, lambda: self.log(
                        "A different phone is connected than in the pre-scan: run the pre-scan again."))
                    return
            extra_yara_text = opts["yara_text"]
            use_forge = opts["use_forge"]
            custom_ioc_text = opts["ioc_text"]

            # Compile YARA rules
            yrules = compile_yara_from_sources(extra_yara_text, use_forge=use_forge)

            if use_forge and yrules:
                forge_info = get_forge_rules_info()
                if forge_info.get("downloaded", False):
                    forge_count = forge_info.get("count", 0)
                    self.after(0,
                               lambda: self.log(f"YARA-Forge rules loaded: {forge_count} additional rule files active"))
                else:
                    self.after(0, lambda: self.log("YARA-Forge rules enabled but not downloaded"))

            tmpdir = local_temp_dir()
            if DEBUG:
                debug_package_parsing(self.adb_path)
            pairs_all = list_installed(self.adb_path, opts["include_system"])
            pairs = pairs_all
            self.after(0, lambda n=len(pairs_all): self.log(f"Found {n} installed packages"))
            # quali app analizzare: tutte, quelle scelte nella prescansione, o le prime N
            scope: Dict[str, Any] = {"mode": "all", "available": len(pairs_all)}
            if opts.get("selected") is not None:
                sel = set(opts["selected"])
                pairs = [pr for pr in pairs_all if pr[0] in sel]
                scope["mode"] = "selection"
                gone = sorted(sel - {p for p, _d in pairs_all})
                if gone:
                    self.after(0, lambda g=gone: self.log(
                        f"{len(g)} selected app(s) no longer on the phone: {', '.join(g[:5])}"
                        + ("…" if len(g) > 5 else "")))
                self.after(0, lambda n=len(pairs), a=len(pairs_all): self.log(
                    f"Scanning the {n} app(s) selected in the pre-scan (of {a})"))
            if 0 < limit < len(pairs):
                pairs = pairs[:limit]
                if scope["mode"] == "all":
                    scope["mode"] = "limit"
                scope["limit"] = limit
            scope["scanned"] = len(pairs)
            total = len(pairs)

            # App di sistema e installatore di ogni app (per la verifica di fiducia)
            pm_meta = package_meta(self.adb_path)
            system_pkgs = pm_meta["system"]
            installers = pm_meta["installers"]
            installer_known = bool(installers)
            self.after(0, lambda s=len(system_pkgs), k=installer_known: self.log(
                f"Package manager: {s} system packages; installer info "
                f"{'available' if k else 'NOT available (store checks skipped)'}"))

            # Stato del telefono e privilegi attivi (sola lettura)
            all_pkgs = set(installers) | system_pkgs | {p for p, _d in pairs_all}
            posture = device_checks.device_posture(self.adb_path, system_pkgs, all_pkgs)
            posture["serial"] = device_checks.device_serial(self.adb_path)
            # nel report: quante app sono state analizzate e l'elenco completo dei pacchetti
            # (il prossimo confronto distingue le app disinstallate da quelle non scelte)
            posture["scope"] = scope
            posture["installed_packages"] = sorted(all_pkgs)
            bad = [c for c in posture["checks"] if c["status"] == "bad"]
            warn = [c for c in posture["checks"] if c["status"] == "warn"]
            self.after(0, lambda b=len(bad), w=len(warn): self.log(
                f"Device posture: {b} problem(s), {w} warning(s)"))
            for c in bad + warn:
                self.after(0, lambda cc=c: self.log(f"   [{cc['status'].upper()}] {cc['label']}: {cc['value']}"))

            # Attivita' in corso (processi, servizi, sveglie, job, traffico): una sola lettura
            uids = device_checks.uid_map(self.adb_path)
            activity = device_checks.device_activity(self.adb_path, uids)
            running_third = sorted(p for p, a in activity.items()
                                   if not p.startswith("_") and a.get("running") and p not in system_pkgs)
            self.after(0, lambda n=len(running_third), w=activity.get("_window_days"): self.log(
                f"Activity: {n} third-party app(s) running now; network stats cover ~{w} days"))

            # Indicatori di stalkerware (se scaricati): controllo immediato di tutti i pacchetti
            ioc = None
            try:
                ioc = indicators.Indicators.load(script_dir(), custom_text=custom_ioc_text)
            except Exception as e:
                self.after(0, lambda err=e: self.log(f"Stalkerware indicators not loaded: {err}"))
            if ioc is None:
                self.after(0, lambda: self.log(
                    "Stalkerware indicators not downloaded (Stalkerware page): package/C2 matching skipped"))
            else:
                known = ioc.installed(all_pkgs)
                self.after(0, lambda n=ioc.stats()["families"], c=ioc.custom_families, k=len(known): self.log(
                    f"Stalkerware indicators: {n} families loaded ({c} custom); "
                    f"{k} known package(s) on this phone"))
                for h in known:
                    self.after(0, lambda hh=h: self.log(
                        f"⚠️ KNOWN {hh['type'].upper()} installed: {hh['value']} ({hh['name']})"))
                # nel report anche se non analizzate (scansione parziale)
                posture["known_stalkerware"] = [{"package": h["value"], "name": h.get("name", "")}
                                                for h in known]
                kept = posture.get("uninstalled_kept") or []
                kept_known = ioc.installed(kept) if kept else []
                if kept_known:
                    posture["known_stalkerware_kept"] = [{"package": h["value"], "name": h.get("name", "")}
                                                         for h in kept_known]
                    for c in posture["checks"]:
                        if c["key"] == "uninstalled_kept":
                            c["status"] = "bad"
                            c["note"] = (c["note"] + "; known stalkerware among them: "
                                         + ", ".join(h["value"] + (f" ({h['name']})" if h.get("name") else "")
                                                     for h in kept_known))
                    for h in kept_known:
                        self.after(0, lambda hh=h: self.log(
                            f"⚠️ KNOWN {hh['type'].upper()} uninstalled but its data is still on the phone: "
                            f"{hh['value']} ({hh['name']})"))
                scanned_pkgs = {p for p, _d in pairs}
                for h in known:
                    if h["value"] not in scanned_pkgs:
                        self.after(0, lambda hh=h: self.log(
                            f"⚠️ {hh['value']} is known stalkerware but is NOT in this scan "
                            f"(not selected or outside the app limit): select it and scan again"))

            cfg = load_config()

            # VirusTotal: solo gli hash vengono inviati
            vt_client = None
            if opts["vt_enable"] and opts["vt_key"]:
                try:
                    per_min = int(cfg.get("virustotal_requests_per_minute", 4) or 4)
                except Exception:
                    per_min = 4
                vt_client = VirusTotalClient(
                    opts["vt_key"], per_minute=per_min,
                    log=lambda m: self.after(0, lambda mm=m: self.log(mm)),
                    cache_days_found=cfg.get("virustotal_cache_days"),
                    cache_days_not_found=cfg.get("virustotal_cache_days_not_found"))
                cs = VirusTotalClient.cache_stats()
                if cs["entries"]:
                    self.after(0, lambda c=cs: self.log(
                        f"VirusTotal cache: {c['entries']} hashes already known ({c['clean']} clean, "
                        f"{c['flagged']} flagged, {c['not_found']} unknown): no new query for them"))
                eta = -(-total // max(1, per_min))
                self.after(0, lambda: self.log(
                    f"VirusTotal: hash-only lookups, {per_min}/min (up to ~{eta} min; "
                    f"cached results are instant)"))
            elif opts["vt_enable"]:
                self.after(0, lambda: self.log("VirusTotal enabled but no API key: lookups skipped"))

            # Threat intelligence (feed locali + ricerche online opzionali)
            ti = None
            try:
                ti = threat_intel.ThreatIntel(
                    script_dir(), auth_key=str(cfg.get("abusech_auth_key") or ""),
                    online=bool(cfg.get("ti_online")), rdap=bool(cfg.get("ti_rdap")),
                    cache_days=int(cfg.get("ti_cache_days", 7) or 7),
                    log=lambda m: self.after(0, lambda mm=m: self.log(mm)))
                feeds = ti.loaded
                self.after(0, lambda f=feeds, o=ti.online, r=ti.rdap: self.log(
                    "Threat intel: " + (", ".join(f"{k} {v} IOCs" for k, v in f.items()) if f else
                                        "no abuse.ch feeds downloaded (Threat Intel page)")
                    + (" · online lookups ON" if o else "") + (" · domain age (RDAP) ON" if r else "")))
            except Exception as e:
                self.after(0, lambda err=e: self.log(f"Threat intel not available: {err}"))
            deep_on = bool(cfg.get("deep_analysis"))
            try:
                deep_mb = float(cfg.get("deep_max_dex_mb", 12) or 12)
            except Exception:
                deep_mb = 12.0
            if deep_on:
                self.after(0, lambda: self.log(
                    f"Deep code analysis ON for suspicious apps (DEX up to {deep_mb:.0f} MB): slow"))

            # Cartella del report di questa scansione: i PDF di dettaglio vengono scritti
            # man mano che ogni app e' analizzata, il riepilogo alla fine.
            ok_dev, dmsg = ensure_device(self.adb_path)
            scan_time = time.strftime("%Y-%m-%d %H:%M")
            model = re.sub(r"[^A-Za-z0-9_.-]+", "_",
                           (posture.get("props") or {}).get("ro.product.model", "") or "device").strip("_")
            scan_dir = os.path.join(ensure_reports_dir(), f"{time.strftime('%Y-%m-%d_%H%M%S')}_{model or 'device'}")
            os.makedirs(os.path.join(scan_dir, "apps"), exist_ok=True)
            ioc_info = ({**indicators.info(script_dir()), **ioc.stats(), "custom": ioc.custom_families}
                        if ioc else None)
            ti_info = ti.stats() if ti else None
            try:
                components = scan_components(self.adb_path, opts, cfg, yrules, ioc, ti,
                                             vt_client is not None, deep_on)
            except Exception as e:  # noqa: BLE001 - l'elenco non deve fermare la scansione
                components = [{"name": "components", "version": "", "status": "skipped", "note": str(e)}]
            posture["components"] = components
            self.after(0, lambda d=scan_dir: self.log(f"Report folder: {d}"))
            for c in components:
                self.after(0, lambda cc=c: self.log(
                    f"   [{ {'used': 'USED', 'skipped': 'SKIPPED', 'off': 'OFF'}.get(cc['status'], cc['status']) }] "
                    f"{cc['name']}" + (f": {cc['version']}" if cc['version'] not in ("", "-") else "")
                    + (f" ({cc['note']})" if cc['status'] != 'used' and cc['note'] else "")))

            findings: List[AppFinding] = []
            fw_cache: Dict[str, Set[str]] = {}
            fw_epoch = device_checks.firmware_epoch(self.adb_path)
            for idx, (pkg, dev_apk) in enumerate(pairs, 1):
                self.after(0, lambda i=idx, p=pkg: self.log(f"({i}/{total}) Pull {p}"))
                pulled = pull_all(self.adb_path, pkg, dev_apk, tmpdir)
                if not pulled:
                    self.after(0, lambda p=pkg: self.log(f"SKIP {p}: pull failed"))
                else:
                    base_dev, base_local = pulled[0]
                    if len(pulled) > 1:
                        self.after(0, lambda n=len(pulled): self.log(
                            f"   {n} APK files (base + {n - 1} split)"))
                    prof = OTHER_PROFILE_APPS.get(pkg)
                    runtime = device_checks.app_runtime(self.adb_path, pkg, prof["user"] if prof else None)
                    if prof:
                        runtime["profile"] = {"user": prof["user"], "kind": prof["kind"], "name": prof["name"]}
                    is_sys = pkg in system_pkgs or base_dev.startswith(SYSTEM_PATH_PREFIXES)
                    # app che "richiama" un produttore ma non e' di sistema: impara la firma
                    # del produttore dalle app del firmware di questo telefono (una volta sola)
                    fw_certs: Set[str] = set()
                    claim = claimed_company(pkg) if not is_sys else None
                    if claim:
                        fw_certs = firmware_signers(self.adb_path, system_pkgs, claim[0], tmpdir,
                                                    fw_cache, like=pkg)
                    meta = {
                        "is_system": is_sys,
                        "installer": installers.get(pkg) or runtime.get("installer"),
                        "installer_known": installer_known,
                        "vt_lookup": vt_client.lookup if vt_client else None,
                        "runtime": runtime,
                        "active": posture["active"],
                        "ioc": ioc,
                        "firmware_certs": fw_certs,
                        "preloaded": device_checks.is_preloaded(runtime.get("first_install"), fw_epoch),
                        "activity": activity.get(pkg) or {},
                        "ti": ti,
                    }
                    res = analyze_apk(base_local, base_dev, pkg, yrules,
                                      extra_apks=pulled[1:], meta=meta)
                    findings.append(res)
                    # analisi profonda del codice: solo app sospette e non di sistema
                    if deep_on and not res.is_system and (res.risk != "LOW" or res.flags):
                        self.after(0, lambda p=pkg: self.log(f"   deep code analysis of {p} (slow)…"))
                        deep = deep_analysis.analyze(
                            base_local, max_dex_mb=deep_mb,
                            log=lambda m: self.after(0, lambda mm=m: self.log("   " + mm)))
                        res.deep = deep
                        if deep.get("skipped"):
                            self.after(0, lambda s=deep["skipped"]: self.log(f"   skipped: {s}"))
                        pts, notes, dflags = deep_analysis.score(deep, bool(res.trust.get("verified")))
                        if pts:
                            res.score += pts
                            res.evidence.extend(notes)
                        for fl in dflags:
                            if fl not in res.flags:
                                res.flags.append(fl)
                        if dflags and res.risk == "LOW":
                            res.risk = "MEDIUM"
                        if len(dflags) >= 2 and not res.trust.get("verified"):
                            res.risk = "HIGH"
                    try:
                        write_app_detail(res, scan_dir, "apps", idx, dmsg, ioc_info, ti_info, scan_time, components)
                    except Exception as e:
                        self.after(0, lambda p=pkg, err=e: self.log(
                            f"   detail PDF for {p} failed: {type(err).__name__}: {str(err)[:160]}"))
                    for fl in res.flags:
                        self.after(0, lambda p=pkg, t=fl: self.log(f"⚠️ {p}: {t}"))
                    if res.vt and res.vt.get("status") == "found" and res.vt.get("malicious"):
                        self.after(0, lambda p=pkg, v=res.vt: self.log(
                            f"⚠️ VirusTotal: {p} detected by {v['malicious']}/{v.get('total', 0)} engines"))
                    if res.trust.get("impersonation"):
                        self.after(0, lambda p=pkg, c=res.trust.get("claimed"): self.log(
                            f"⚠️ Possible impersonation: {p} uses a {c} name but is not verified"))
                    # Log high-risk findings immediately
                    if res.risk == "HIGH":
                        self.after(0, lambda p=pkg, s=res.score: self.log(f"⚠️ HIGH RISK: {p} (score: {s})"))
                self.after(0, lambda v=idx / float(total or 1): self.set_progress(v))

            # File APK nella memoria del telefono (residui di dropper, pacchetti scaricati)
            storage_findings: List[AppFinding] = []
            if opts["scan_storage"]:
                self.after(0, lambda: self.log("Searching /sdcard for APK files…"))
                found = device_checks.storage_apks(self.adb_path)
                self.after(0, lambda n=len(found): self.log(f"   {n} APK file(s) found in storage"))
                sdir = os.path.join(tmpdir, "_storage")
                os.makedirs(sdir, exist_ok=True)
                for i, remote in enumerate(found):
                    local = os.path.join(sdir, f"{i:02d}_" + re.sub(r"[^A-Za-z0-9_.-]", "_",
                                                                    os.path.basename(remote)))
                    code, _o, err = run([self.adb_path, "pull", remote, local], timeout=600)
                    if code != 0 or not os.path.isfile(local):
                        self.after(0, lambda r=remote: self.log(f"   cannot copy {r}"))
                        continue
                    apks = [(remote, local)]
                    if not remote.lower().endswith(".apk"):
                        apks = _unpack_bundle(local, remote)  # .apks/.xapk/.apkm
                        if not apks:
                            self.after(0, lambda r=remote: self.log(f"   {r}: no APK inside"))
                            continue
                    try:
                        pkg_name = _apk_package_name(apks[0][1]) or os.path.basename(remote)
                        res = analyze_apk(apks[0][1], apks[0][0], pkg_name, yrules, extra_apks=apks[1:],
                                          meta={"installer_known": False, "ioc": ioc,
                                                "source": remote, "vt_lookup": vt_client.lookup if vt_client else None})
                        res.evidence.insert(0, f"File found in phone storage (not installed): {remote}")
                        storage_findings.append(res)
                        try:
                            write_app_detail(res, scan_dir, "storage", i + 1, dmsg, ioc_info, ti_info, scan_time, components)
                        except Exception as e:
                            self.after(0, lambda r=remote, err=e: self.log(
                                f"   detail PDF for {os.path.basename(r)} failed: {err}"))
                        self.after(0, lambda r=remote, x=res: self.log(
                            f"   {os.path.basename(r)}: {x.package} -> {x.risk} ({x.score})"))
                    except Exception as e:
                        self.after(0, lambda r=remote, err=e: self.log(f"   {r}: analysis failed ({err})"))

            findings.sort(key=lambda x: x.score, reverse=True)
            storage_findings.sort(key=lambda x: x.score, reverse=True)

            rdir = ensure_reports_dir()
            ok, dmsg = ensure_device(self.adb_path)

            # Confronto con la scansione precedente dello stesso telefono
            changes = None
            prev = previous_report(rdir, posture.get("serial") or "")
            if prev:
                changes = scan_diff(prev[1], findings, installed_now=all_pkgs, device=posture)
                changes["previous"] = report_label_of(prev[0])
                self.after(0, lambda c=changes: self.log(
                    f"Changes since {c['previous_date']}: {len(c['new'])} new app(s), "
                    f"{len(c['removed'])} removed, {len(c['changed'])} changed"))
                for item in changes["new"]:
                    self.after(0, lambda i=item: self.log(
                        f"   NEW: {i['package']} ({i['risk'] if i.get('scanned', True) else 'not analysed'})"))
                for item in changes["changed"]:
                    self.after(0, lambda i=item: self.log(f"   CHANGED: {i['package']}: {'; '.join(i['what'])}"))
                for item in changes["device"]:
                    self.after(0, lambda i=item: self.log(
                        f"   PHONE: {i['label']}: " + (f"{i['old']} -> {i['new']}" if i["old"] else f"new: {i['new']}")))

            pdf_path = os.path.join(scan_dir, "00_summary.pdf")
            # Prima i dati (JSON e IOC), poi il riepilogo PDF: se l'impaginazione fallisse,
            # la scansione e i dettagli gia' scritti non vanno persi.
            json_path = os.path.join(scan_dir, "scan.json")
            try:
                export_json(json_path, findings, posture, storage_findings, dmsg)
                self.after(0, lambda p=json_path: self.log(f"JSON data saved: {p}"))
            except Exception as e:
                self.after(0, lambda err=e: self.log(f"JSON export failed: {err}"))
            try:
                n = export_iocs(os.path.join(scan_dir, "scan"), findings, storage_findings, dmsg)
                self.after(0, lambda k=n: self.log(
                    f"IOC export: {k} indicators -> scan_iocs.csv / scan_iocs.stix.json"))
            except Exception as e:
                self.after(0, lambda err=e: self.log(f"IOC export failed: {err}"))
            n_detail = sum(1 for f in findings + storage_findings if f.detail_file)
            self.after(0, lambda n=len(findings) + len(storage_findings), d=n_detail: self.log(
                f"Building the summary PDF ({n} apps, {d} detail files)…"))
            extra_files = [
                "<b>scan.json</b> - all the data of this scan (complete lists of URLs, IPs, hashes, evidence).",
                "<b>scan_iocs.csv</b>, <b>scan_iocs.stix.json</b> - indicators found, for sharing or importing "
                "into other tools (CSV, STIX 2.1).",
            ]
            if storage_findings:
                extra_files.insert(0, "<b>storage/</b> - one PDF per APK file found in the phone storage.")
            t_pdf = time.time()
            try:
                render_summary(findings, dmsg, pdf_path, device=posture, storage=storage_findings,
                               ioc_info=ioc_info, changes=changes, ti_info=ti_info, extra_files=extra_files)
                self.after(0, lambda: self.report_label.configure(
                    text=f"Report: {os.path.basename(scan_dir)}/00_summary.pdf"))
                self.after(0, lambda p=pdf_path, s=time.time() - t_pdf: self.log(
                    f"Summary PDF saved: {p} ({s:.0f} s)"))
            except Exception as e:
                import traceback
                print(traceback.format_exc())
                self.after(0, lambda err=e, d=scan_dir: self.log(
                    f"Summary PDF FAILED ({type(err).__name__}: {str(err)[:200]}). "
                    f"The detail PDFs and scan.json are in {d}."))
                self.after(0, lambda: self.report_label.configure(text="Report: summary failed (data saved)"))

            # Summary of findings
            high_risk = [f for f in findings if f.risk == "HIGH"]
            medium_risk = [f for f in findings if f.risk == "MEDIUM"]
            self.after(0, lambda h=len(high_risk), m=len(medium_risk):
            self.log(f"Scan complete: {h} HIGH risk, {m} MEDIUM risk apps found"))
            self.after(0, lambda f=list(findings) + list(storage_findings), p=pdf_path:
                       self._show_results(f, p))

        except Exception as e:
            import traceback
            tb = traceback.format_exc()
            msg = f"Error: {e}\n{tb}"
            self.after(0, lambda m=msg: self.log(m))
        finally:
            # gli APK scaricati servono solo durante l'analisi: possono pesare diversi GB
            try:
                if tmpdir and not load_config().get("keep_temp_files"):
                    shutil.rmtree(tmpdir, ignore_errors=True)
            except Exception:
                pass
            self.after(0, self._scan_finished)


# ---------------------------
# Main
# ---------------------------
if __name__ == "__main__":
    if ctk is None:
        print("[!] customtkinter is not installed. Run: pip install customtkinter")
        sys.exit(1)

    print(f"Starting {APP_NAME} {APP_VERSION} - Android APK Risk Scanner")
    print("Features: Extended threat detection, YARA/YARA-Forge, VirusTotal, PDF report")

    try:
        app = App()
        app.mainloop()
    except KeyboardInterrupt:
        print("\n[!] Interrupted by user")
    except Exception as e:
        print(f"[!] Application error: {e}")
        import traceback

        traceback.print_exc()