# ApkScanner — scanner di rischio per app Android.  Copyright (C) 2026 Andrea Cumini <andrea@osintinfo.net>
# SPDX-License-Identifier: GPL-3.0-only
# GNU GPL v3 con termini aggiuntivi (attribuzione dell'autore): vedi LICENSE e NOTICE.
"""Controlli statici aggiuntivi su un'app (nessuna esecuzione):

- componenti dichiarati nel manifest: servizio di accessibilita', amministratore
  del dispositivo, lettura delle notifiche, tastiera, VPN, ricezione SMS con
  priorita' massima, avvio al boot, icona nel launcher;
- canali tipici di esfiltrazione nelle stringhe (bot Telegram, webhook Discord,
  tunnel ngrok, DNS dinamici...);
- packer/protezioni note (riconosciute dai nomi delle librerie);
- file nascosti negli assets (DEX, APK, codice nativo, blob cifrati);
- nome mostrato all'utente che imita un'app di sistema o di un marchio noto.
"""

from __future__ import annotations

import io
import math
import os
import re
import zipfile
from collections import Counter
from typing import Any, Dict, Iterable, List, Optional, Tuple

ANDROID_NS = "{http://schemas.android.com/apk/res/android}"


def _attr(el: Any, name: str) -> str:
    return el.get(ANDROID_NS + name) or ""


def _full_name(pkg: str, name: str) -> str:
    if not name:
        return ""
    if name.startswith("."):
        return pkg + name
    if "." not in name:
        return f"{pkg}.{name}"
    return name


def _to_int(v: Any) -> Optional[int]:
    try:
        s = str(v).strip()
        return int(s, 16) if s.lower().startswith("0x") else int(s)
    except Exception:
        return None


# ===================================================================== manifest

SMS_ACTIONS = ("android.provider.Telephony.SMS_RECEIVED", "android.provider.Telephony.SMS_DELIVER")


def manifest_capabilities(apk_obj: Any, pkg: str) -> Dict[str, Any]:
    """Cosa l'app e' in grado di fare secondo i componenti dichiarati nel manifest."""
    caps: Dict[str, Any] = {
        "accessibility_services": [], "device_admin_receivers": [], "notification_listeners": [],
        "input_methods": [], "vpn_services": [], "sms_receivers": [], "boot_receivers": [],
        "launcher_components": [], "has_launcher": None, "target_sdk": None, "min_sdk": None,
    }
    caps["target_sdk"] = _to_int(_safe(lambda: apk_obj.get_target_sdk_version()))
    caps["min_sdk"] = _to_int(_safe(lambda: apk_obj.get_min_sdk_version()))
    xml = _safe(lambda: apk_obj.get_android_manifest_xml())
    app = xml.find("application") if xml is not None else None
    if app is None:
        return caps

    for svc in app.iter("service"):
        name = _full_name(pkg, _attr(svc, "name"))
        perm = _attr(svc, "permission")
        actions = {_attr(a, "name") for f in svc.iter("intent-filter") for a in f.iter("action")}
        if perm == "android.permission.BIND_ACCESSIBILITY_SERVICE" or \
                "android.accessibilityservice.AccessibilityService" in actions:
            caps["accessibility_services"].append(name)
        if perm == "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE" or \
                "android.service.notification.NotificationListenerService" in actions:
            caps["notification_listeners"].append(name)
        if perm == "android.permission.BIND_INPUT_METHOD" or "android.view.InputMethod" in actions:
            caps["input_methods"].append(name)
        if perm == "android.permission.BIND_VPN_SERVICE" or "android.net.VpnService" in actions:
            caps["vpn_services"].append(name)

    for rcv in app.iter("receiver"):
        name = _full_name(pkg, _attr(rcv, "name"))
        perm = _attr(rcv, "permission")
        metas = {_attr(m, "name") for m in rcv.iter("meta-data")}
        all_actions = set()
        for f in rcv.iter("intent-filter"):
            actions = {_attr(a, "name") for a in f.iter("action")}
            all_actions |= actions
            for act in SMS_ACTIONS:
                if act in actions:
                    caps["sms_receivers"].append(
                        {"name": name, "action": act.rsplit(".", 1)[-1],
                         "priority": _to_int(_attr(f, "priority")) or 0})
        if perm == "android.permission.BIND_DEVICE_ADMIN" or "android.app.device_admin" in metas \
                or "android.app.action.DEVICE_ADMIN_ENABLED" in all_actions:
            caps["device_admin_receivers"].append(name)
        if "android.intent.action.BOOT_COMPLETED" in all_actions:
            caps["boot_receivers"].append(name)

    for tag in ("activity", "activity-alias"):
        for act in app.iter(tag):
            for f in act.iter("intent-filter"):
                actions = {_attr(a, "name") for a in f.iter("action")}
                cats = {_attr(c, "name") for c in f.iter("category")}
                if "android.intent.action.MAIN" in actions and (
                        "android.intent.category.LAUNCHER" in cats
                        or "android.intent.category.LEANBACK_LAUNCHER" in cats):
                    caps["launcher_components"].append(
                        {"name": _full_name(pkg, _attr(act, "name")),
                         "enabled": _attr(act, "enabled") != "false"})
                    break
    caps["has_launcher"] = any(c["enabled"] for c in caps["launcher_components"])
    return caps


def _safe(fn):
    try:
        return fn()
    except Exception:
        return None


# ========================================================= canali di esfiltrazione

_PRIVATE_IP = re.compile(r"^(?:127\.|10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|0\.0\.0\.0|169\.254\.)")

EXFIL_PATTERNS: List[Tuple[str, "re.Pattern[str]", str, int]] = [
    ("telegram_bot", re.compile(r"api\.telegram\.org/bot", re.I),
     "Telegram Bot API (a common channel to send stolen data)", 6),
    ("discord_webhook", re.compile(r"discord(?:app)?\.com/api/webhooks/", re.I),
     "Discord webhook (data exfiltration channel)", 6),
    ("ngrok", re.compile(r"(?<![\w-])[\w-]{1,63}\.ngrok(?:-free)?\.(?:io|app|dev)", re.I),
     "ngrok tunnel (temporary server, typical of improvised command servers)", 6),
    ("pastebin_raw", re.compile(r"pastebin\.com/raw", re.I),
     "Pastebin raw text (remote configuration)", 4),
    ("ddns", re.compile(r"(?<![\w-])[\w-]{1,63}\.(?:duckdns\.org|ddns\.net|no-ip\.(?:org|biz|com|info)|hopto\.org|"
                        r"zapto\.org|sytes\.net|serveftp\.com|myftp\.(?:org|biz)|dynu\.net|"
                        r"afraid\.org|portmap\.(?:io|host)|serveo\.net)", re.I),
     "Dynamic DNS host (often used for command servers)", 4),
    ("ip_port_url", re.compile(r"https?://((?:\d{1,3}\.){3}\d{1,3}):\d{2,5}", re.I),
     "Server reached by hard-coded public IP:port", 2),
    ("smtp", re.compile(r"smtp\.(?:gmail|mail\.ru|yandex|yahoo|outlook|office365|zoho)\.\w+", re.I),
     "Sends e-mail through SMTP (used to mail stolen data)", 2),
]


# Parole che devono comparire in una stringa perche' valga la pena cercarci un canale.
# Il filtro (confronto semplice, velocissimo) evita di passare i regex su decine di MB
# di stringhe estratte dai DEX: un regex lungo blocca tutto il programma, interfaccia
# compresa, perche' in Python non rilascia il GIL.
_EXFIL_HINTS = ("telegram", "discord", "ngrok", "pastebin", "duckdns", "ddns", "no-ip", "hopto",
                "zapto", "sytes", "serveftp", "myftp", "dynu", "afraid", "portmap", "serveo",
                "http", "smtp")


def exfil_channels(strings: Iterable[str]) -> List[Dict[str, Any]]:
    text = "\n".join(s for s in strings if any(h in s.lower() for h in _EXFIL_HINTS))
    found: List[Dict[str, Any]] = []
    for key, rx, desc, weight in EXFIL_PATTERNS:
        examples: List[str] = []
        for m in rx.finditer(text):
            if key == "ip_port_url" and _PRIVATE_IP.match(m.group(1)):
                continue
            ex = m.group(0)
            if ex not in examples:
                examples.append(ex)
            if len(examples) >= 3:
                break
        if examples:
            found.append({"key": key, "desc": desc, "weight": weight, "examples": examples})
    return found


# ===================================================================== packer

PACKERS: List[Tuple[str, "re.Pattern[str]"]] = [
    ("Qihoo 360 Jiagu", re.compile(r"(?:^|/)lib(?:jiagu[\w.-]*|protectClass)\.so$", re.I)),
    ("Bangcle / SecNeo", re.compile(r"(?:^|/)lib(?:secexe|secmain|SecShell|DexHelper)[\w.-]*\.so$", re.I)),
    ("Ijiami", re.compile(r"(?:^|/)libexecmain\.so$|(?:^|/)ijiami\.(?:dat|ajm)$", re.I)),
    ("Tencent Legu", re.compile(r"(?:^|/)lib(?:shella|shellx|legudb)[\w.-]*\.so$|(?:^|/)tencent_stub$", re.I)),
    ("Baidu Protect", re.compile(r"(?:^|/)libbaiduprotect[\w.-]*\.so$", re.I)),
    ("Alibaba Mobisec", re.compile(r"(?:^|/)libmobisec[\w.-]*\.so$", re.I)),
    ("Naga", re.compile(r"(?:^|/)lib(?:chaosvmp|ddog)\.so$", re.I)),
    ("Kiwi", re.compile(r"(?:^|/)libkws\w*\.so$", re.I)),
    ("APKProtect", re.compile(r"(?:^|/)libAPKProtect[\w.-]*\.so$", re.I)),
    ("DexProtector", re.compile(r"(?:^|/)libdexprotector[\w.-]*\.so$|(?:^|/)classes\.dex\.dat$", re.I)),
]


def detect_packers(entry_names: Iterable[str]) -> List[Dict[str, str]]:
    hits: Dict[str, str] = {}
    for n in entry_names:
        for name, rx in PACKERS:
            if name not in hits and rx.search(n):
                hits[name] = n
    return [{"packer": k, "evidence": v} for k, v in hits.items()]


# =========================================================== payload negli assets

_COMPRESSED_EXT = {
    "png", "jpg", "jpeg", "webp", "gif", "mp3", "mp4", "m4a", "aac", "ogg", "oga", "opus", "wav",
    "flac", "webm", "mkv", "zip", "gz", "tgz", "xz", "bz2", "7z", "br", "zst", "jar", "apk", "obb",
    "ttf", "otf", "woff", "woff2", "pdf", "pkm", "ktx", "astc", "pvr", "etc", "db", "realm", "tflite",
    "pb", "onnx", "bin", "dat", "unity3d", "bundle", "pak", "lz4", "car", "heif", "heic", "avif",
    "prof", "profm", "dm", "mp3dat", "svga", "lottie", "skel", "atlas", "fnt", "glb", "gltf", "obj",
    "enc", "aes", "encrypted",  # dichiaratamente cifrati: non "travestiti"
}
# profili ART e blob cifrati di SDK noti (AppsFlyer, Adjust, Tencent Bugly...): non payload
_SKIP_DIRS = ("assets/dexopt/", "assets/com/appsflyer/", "assets/com/adjust/", "assets/bugly/",
              "assets/flutter_assets/", "assets/bin/data/")
# SDK diffusi che caricano un DEX da assets dichiaratamente (non e' un'evasione)
KNOWN_SDK_DEX = {"audience_network.dex"}  # Facebook Audience Network (pubblicita')
_KNOWN_MAGIC = (b"\x89PNG", b"\xff\xd8\xff", b"GIF8", b"RIFF", b"OggS", b"ID3", b"\x1f\x8b",
                b"PK\x03\x04", b"7z\xbc\xaf", b"BZh", b"\xfd7zXZ", b"wOFF", b"wOF2", b"OTTO",
                b"\x00\x01\x00\x00", b"fLaC", b"%PDF", b"SQLite format 3", b"\xabKTX")


def _entropy(data: bytes) -> float:
    if not data:
        return 0.0
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in Counter(data).values())


def asset_payload(z: zipfile.ZipFile, info: zipfile.ZipInfo) -> Optional[Dict[str, Any]]:
    """Riconosce file "travestiti" negli assets. Ritorna None se il file e' normale."""
    name = info.filename
    if name.lower().startswith(_SKIP_DIRS):
        return None
    try:
        with z.open(info) as f:
            head = f.read(65536)
    except Exception:
        return None
    ext = name.rsplit(".", 1)[-1].lower() if "." in os.path.basename(name) else ""
    base = os.path.basename(name).lower()
    if head[:4] == b"dex\n":
        if base in KNOWN_SDK_DEX:
            return None  # SDK noto che carica codice da assets alla luce del sole
        if ext in ("dex", "jar"):
            return {"file": name, "kind": "dex", "weight": 1,
                    "desc": "DEX bytecode in assets (code loaded at runtime, declared as such)"}
        return {"file": name, "kind": "dex", "weight": 6,
                "desc": f"DEX bytecode disguised as .{ext or '?'} (hidden code loaded at runtime)"}
    if head[:4] == b"\x7fELF":
        if ext == "so":
            return {"file": name, "kind": "elf", "weight": 1, "desc": "native library in assets"}
        return {"file": name, "kind": "elf", "weight": 3,
                "desc": f"native executable disguised as .{ext or '?'}"}
    if head[:4] == b"PK\x03\x04" and info.file_size <= 60 * 1024 * 1024:
        try:
            inner = zipfile.ZipFile(io.BytesIO(z.read(info)))
            names = set(inner.namelist())
            if "AndroidManifest.xml" in names or "classes.dex" in names:
                declared = ext in ("apk", "jar", "zip", "aab")
                return {"file": name, "kind": "apk", "weight": 3 if declared else 6,
                        "desc": "another Android app embedded in the assets (dropper or plugin)"
                                + ("" if declared else f", disguised as .{ext or '?'}")}
        except Exception:
            pass
        return None
    if info.file_size >= 4096 and ext not in _COMPRESSED_EXT and not head.startswith(_KNOWN_MAGIC) \
            and head[4:8] != b"ftyp" and _entropy(head) >= 7.95:
        return {"file": name, "kind": "encrypted", "weight": 0,
                "desc": "encrypted/compressed blob with a misleading name"}
    return None


# ===================================================== imitazione del nome mostrato

SYSTEM_LIKE_LABELS = {
    "google play services", "play services", "google services", "google service", "services",
    "system update", "software update", "system updates", "update", "updates", "security update",
    "system service", "system services", "android system", "android services", "android service",
    "system", "settings", "system settings", "device health", "device care", "sim toolkit",
    "system ui", "systemui", "sync service", "wifi service", "battery service", "android",
    "google play store", "play store", "google", "framework", "google framework",
}
BRAND_LABELS = {
    "whatsapp": ("com.whatsapp",), "whatsapp business": ("com.whatsapp.w4b",),
    "telegram": ("org.telegram.messenger", "org.telegram.messenger.web"),
    "instagram": ("com.instagram.android",), "facebook": ("com.facebook.katana", "com.facebook.lite"),
    "messenger": ("com.facebook.orca", "com.google.android.apps.messaging"),
    "gmail": ("com.google.android.gm",), "youtube": ("com.google.android.youtube",),
    "chrome": ("com.android.chrome",), "google chrome": ("com.android.chrome",),
    "signal": ("org.thoughtcrime.securesms",), "snapchat": ("com.snapchat.android",),
    "tiktok": ("com.zhiliaoapp.musically", "com.ss.android.ugc.trill"),
    "viber": ("com.viber.voip",),
}


def _norm_label(label: str) -> str:
    return re.sub(r"\s+", " ", re.sub(r"[^\w\s-]", " ", label or "")).strip().lower()


def label_impersonation(label: Optional[str], pkg: str) -> Optional[str]:
    """Il nome mostrato imita un'app di sistema o di un marchio noto?"""
    lab = _norm_label(label or "")
    if not lab:
        return None
    official = BRAND_LABELS.get(lab)
    if official and pkg not in official:
        return f'shown as "{label}" but it is not the official app ({official[0]})'
    if lab in SYSTEM_LIKE_LABELS:
        return f'shown as "{label}", a name used to pass for a system component'
    return None
