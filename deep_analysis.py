# ApkScanner — scanner di rischio per app Android.  Copyright (C) 2026 Andrea Cumini <andrea@osintinfo.net>
# SPDX-License-Identifier: GPL-3.0-only
# GNU GPL v3 con termini aggiuntivi (attribuzione dell'autore): vedi LICENSE e NOTICE.
"""Analisi approfondita del codice (opzionale, lenta): chi chiama le API sensibili.

Con androguard si ricostruiscono le chiamate tra metodi (call graph): non piu'
"il nome compare nelle stringhe" ma "la classe X chiama davvero
SmsManager.sendTextMessage". Si cercano anche le CATENE sospette, per esempio
un ricevitore di SMS che poi manda dati in rete, o un servizio di accessibilita'
che fa richieste HTTP.

Costa minuti e molta memoria sulle app grandi: va usata solo sulle app sospette
e con un limite alla dimensione del codice.
"""

from __future__ import annotations

import time
from typing import Any, Dict, Iterable, List, Optional, Set

# (classe, metodo) -> (etichetta, categoria, peso)
SENSITIVE_APIS: Dict[tuple, tuple] = {
    ("Landroid/telephony/SmsManager;", "sendTextMessage"): ("Sends SMS", "sms", 5),
    ("Landroid/telephony/SmsManager;", "sendMultipartTextMessage"): ("Sends SMS", "sms", 5),
    ("Landroid/telephony/SmsManager;", "sendDataMessage"): ("Sends data SMS", "sms", 5),
    ("Landroid/telephony/TelephonyManager;", "getDeviceId"): ("Reads IMEI", "identity", 2),
    ("Landroid/telephony/TelephonyManager;", "getImei"): ("Reads IMEI", "identity", 2),
    ("Landroid/telephony/TelephonyManager;", "getSubscriberId"): ("Reads IMSI", "identity", 3),
    ("Landroid/telephony/TelephonyManager;", "getLine1Number"): ("Reads phone number", "identity", 2),
    ("Landroid/telephony/TelephonyManager;", "getSimSerialNumber"): ("Reads SIM serial", "identity", 2),
    ("Landroid/location/LocationManager;", "requestLocationUpdates"): ("Tracks location", "location", 3),
    ("Landroid/location/LocationManager;", "getLastKnownLocation"): ("Reads location", "location", 2),
    ("Lcom/google/android/gms/location/FusedLocationProviderClient;", "requestLocationUpdates"):
        ("Tracks location (Fused)", "location", 3),
    ("Landroid/media/MediaRecorder;", "start"): ("Records audio/video", "recording", 4),
    ("Landroid/media/AudioRecord;", "startRecording"): ("Records audio", "recording", 4),
    ("Landroid/hardware/Camera;", "open"): ("Opens the camera", "recording", 3),
    ("Landroid/hardware/camera2/CameraManager;", "openCamera"): ("Opens the camera", "recording", 3),
    ("Landroid/media/projection/MediaProjection;", "createVirtualDisplay"): ("Captures the screen", "recording", 4),
    ("Landroid/content/ClipboardManager;", "getPrimaryClip"): ("Reads the clipboard", "data", 2),
    ("Landroid/app/admin/DevicePolicyManager;", "lockNow"): ("Locks the device (admin)", "admin", 3),
    ("Landroid/app/admin/DevicePolicyManager;", "wipeData"): ("Can wipe the device (admin)", "admin", 5),
    ("Landroid/app/admin/DevicePolicyManager;", "resetPassword"): ("Changes the lock password (admin)", "admin", 5),
    ("Landroid/content/pm/PackageManager;", "setComponentEnabledSetting"): ("Enables/disables components (icon hiding)", "evasion", 3),
    ("Ldalvik/system/DexClassLoader;", "<init>"): ("Loads code at runtime (DexClassLoader)", "evasion", 3),
    ("Ldalvik/system/InMemoryDexClassLoader;", "<init>"): ("Loads code from memory", "evasion", 4),
    ("Ljava/lang/Runtime;", "exec"): ("Runs shell commands", "evasion", 3),
    ("Landroid/webkit/WebView;", "addJavascriptInterface"): ("Exposes Java to web pages", "web", 1),
    ("Landroid/app/ActivityManager;", "getRunningAppProcesses"): ("Lists running apps", "spy", 1),
    ("Landroid/app/usage/UsageStatsManager;", "queryUsageStats"): ("Reads app usage history", "spy", 2),
    ("Landroid/telephony/TelephonyManager;", "listen"): ("Listens to call state", "spy", 2),
    ("Landroid/accounts/AccountManager;", "getAccounts"): ("Lists device accounts", "data", 1),
    ("Landroid/accounts/AccountManager;", "getAccountsByType"): ("Lists device accounts", "data", 1),
}
NETWORK_APIS = {
    ("Ljava/net/HttpURLConnection;", None), ("Ljavax/net/ssl/HttpsURLConnection;", None),
    ("Ljava/net/URL;", "openConnection"), ("Ljava/net/Socket;", None),
    ("Lokhttp3/OkHttpClient;", "newCall"), ("Lokhttp3/Call;", "execute"), ("Lokhttp3/Call;", "enqueue"),
    ("Lcom/android/volley/RequestQueue;", "add"), ("Lretrofit2/Call;", "execute"),
    ("Lretrofit2/Call;", "enqueue"), ("Lorg/apache/http/client/HttpClient;", "execute"),
    ("Ljava/net/DatagramSocket;", "send"), ("Landroid/webkit/WebView;", "loadUrl"),
}
CONTENT_URIS = {
    "content://sms": "Reads SMS", "content://mms": "Reads MMS", "content://call_log": "Reads call log",
    "content://com.android.contacts": "Reads contacts", "content://contacts": "Reads contacts",
    "content://browser/bookmarks": "Reads browser history", "content://calendar": "Reads calendar",
    "content://com.android.calendar": "Reads calendar", "content://media/external": "Reads media files",
}
OVERRIDES = {
    "Landroid/accessibilityservice/AccessibilityService;": "Accessibility service (reads the screen)",
    "Landroid/service/notification/NotificationListenerService;": "Notification listener",
    "Landroid/app/admin/DeviceAdminReceiver;": "Device administrator receiver",
    "Landroid/inputmethodservice/InputMethodService;": "Keyboard (input method)",
    "Landroid/net/VpnService;": "VPN service",
}
SMS_ACTION = "android.provider.Telephony.SMS_RECEIVED"
# codice di librerie note: si elenca ma non conta come comportamento dell'app
LIBRARY_PREFIXES = (
    "androidx.", "android.", "kotlin.", "kotlinx.", "java.", "javax.", "com.google.", "com.facebook.",
    "okhttp3.", "okio.", "retrofit2.", "com.squareup.", "io.reactivex.", "org.apache.", "com.bumptech.",
    "com.airbnb.", "io.flutter.", "com.unity3d.", "com.applovin.", "com.appsflyer.", "com.adjust.",
    "com.onesignal.", "io.sentry.", "com.crashlytics.", "com.amazonaws.", "org.chromium.", "com.android.",
    "com.microsoft.", "com.huawei.", "com.samsung.", "org.json.", "org.xml.", "dagger.", "com.mopub.",
    "com.vungle.", "com.ironsource.", "com.chartboost.", "com.inmobi.", "com.tapjoy.", "com.adcolony.",
    "com.mbridge.", "com.bytedance.", "com.pangle.", "com.yandex.", "com.my.target.", "com.braze.",
    "com.mixpanel.", "com.segment.", "com.amplitude.", "io.branch.", "net.sqlcipher.", "org.greenrobot.",
    "com.fasterxml.", "com.jakewharton.", "coil.", "com.getkeepsafe.", "org.bouncycastle.", "org.jsoup.",
)


def is_library(cls_dotted: str) -> bool:
    return cls_dotted.startswith(LIBRARY_PREFIXES)


def _short(cls: str) -> str:
    return cls.strip("L;").replace("/", ".")


def _pkg_of(cls: str, depth: int = 3) -> str:
    return ".".join(_short(cls).split(".")[:depth])


def analyze(apk_path: str, max_dex_mb: float = 25.0, log=None) -> Dict[str, Any]:
    """Esegue l'analisi; ritorna un dizionario serializzabile.

    Chiavi: apis [{label, category, weight, callers, count}], chains [str],
    overrides [{base, classes}], content_uris [{label, uri, classes}],
    reflection (numero di chiamate a Method.invoke), skipped (motivo), seconds.
    """
    say = log or (lambda m: None)
    t0 = time.time()
    result: Dict[str, Any] = {"apis": [], "chains": [], "overrides": [], "content_uris": [],
                              "reflection": 0, "skipped": "", "seconds": 0.0, "classes": 0}
    try:
        import zipfile
        with zipfile.ZipFile(apk_path) as z:
            dex_bytes = sum(i.file_size for i in z.infolist() if i.filename.lower().endswith(".dex"))
    except Exception as exc:
        result["skipped"] = f"cannot read APK: {exc}"
        return result
    if dex_bytes > max_dex_mb * 1024 * 1024:
        result["skipped"] = (f"code too large for deep analysis ({dex_bytes / 1048576:.0f} MB of DEX, "
                             f"limit {max_dex_mb:.0f} MB)")
        return result
    try:
        from androguard.misc import AnalyzeAPK
        a, d, dx = AnalyzeAPK(apk_path)
    except Exception as exc:
        result["skipped"] = f"androguard failed: {exc}"
        return result
    result["classes"] = len(list(dx.get_classes()))

    def callers(cls: str, method: Optional[str]) -> Set[str]:
        out: Set[str] = set()
        try:
            found = dx.find_methods(classname="^" + _re_escape(cls) + "$",
                                    methodname=("^" + _re_escape(method) + "$") if method else ".*")
            for m in found:
                for _c, caller, _off in m.get_xref_from():
                    out.add(caller.class_name)
        except Exception:
            pass
        return out

    api_callers: Dict[tuple, Set[str]] = {}
    for (cls, meth), (label, cat, weight) in SENSITIVE_APIS.items():
        c = callers(cls, meth)
        if c:
            api_callers[(cls, meth)] = c
            app_callers = [x for x in c if not is_library(_short(x))]
            result["apis"].append({"label": label, "category": cat, "weight": weight,
                                   "method": f"{_short(cls)}.{meth}", "count": len(c),
                                   "app_count": len(app_callers),
                                   "callers": sorted(_short(x) for x in app_callers)[:8]
                                   or sorted(_short(x) + " [library]" for x in c)[:4]})
    net_callers: Set[str] = set()
    for cls, meth in NETWORK_APIS:
        net_callers |= callers(cls, meth)

    # classi che estendono servizi "potenti"
    override_classes: Dict[str, List[str]] = {}
    for ca in dx.get_classes():
        if ca.is_external():
            continue
        try:
            sup = ca.extends
        except Exception:
            continue
        if sup in OVERRIDES:
            override_classes.setdefault(sup, []).append(ca.name)
    for base, classes in override_classes.items():
        result["overrides"].append({"base": OVERRIDES[base], "classes": sorted(_short(c) for c in classes)[:6]})

    # URI di contenuto sensibili e in quali classi compaiono
    uri_classes: Dict[str, Set[str]] = {}
    try:
        for s in dx.get_strings():
            val = s.get_value() if hasattr(s, "get_value") else str(s)
            low = val.lower()
            for uri, label in CONTENT_URIS.items():
                if low.startswith(uri):
                    for _c, m in s.get_xref_from():
                        uri_classes.setdefault(uri, set()).add(m.class_name)
    except Exception:
        pass
    for uri, classes in uri_classes.items():
        result["content_uris"].append({"label": CONTENT_URIS[uri], "uri": uri,
                                       "classes": sorted(_short(c) for c in classes)[:6]})

    # riflessione: tante chiamate a Method.invoke = codice che nasconde cio' che chiama
    result["reflection"] = len(callers("Ljava/lang/reflect/Method;", "invoke"))

    # --- catene: stessa classe (o stesso "pacchetto" a 3 livelli) che fa A e poi parla in rete
    net_pkgs = {_pkg_of(c) for c in net_callers}

    def chain(label: str, classes: Iterable[str], strong: bool) -> None:
        classes = set(classes)
        direct = classes & net_callers
        near = {c for c in classes if _pkg_of(c) in net_pkgs} - direct
        if direct:
            result["chains"].append({"text": f"{label} and sends data over the network in the same class "
                                             f"({_short(sorted(direct)[0])})", "strong": strong})
        elif near:
            result["chains"].append({"text": f"{label} and the same code package talks to the network "
                                             f"({_pkg_of(sorted(near)[0])})", "strong": False})

    sms_cls = set()
    for (cls, meth), c in api_callers.items():
        if cls == "Landroid/telephony/SmsManager;":
            sms_cls |= c
    for uri, classes in uri_classes.items():
        if uri in ("content://sms", "content://call_log", "content://com.android.contacts", "content://contacts"):
            chain(CONTENT_URIS[uri], classes, strong=True)
    for base, classes in override_classes.items():
        if base in ("Landroid/accessibilityservice/AccessibilityService;",
                    "Landroid/service/notification/NotificationListenerService;"):
            chain(OVERRIDES[base], classes, strong=True)
    for (cls, meth), c in api_callers.items():
        label, cat, _w = SENSITIVE_APIS[(cls, meth)]
        if cat in ("recording", "location"):
            chain(label, c, strong=cat == "recording")
    # ricevitori di SMS dal manifest che parlano in rete
    try:
        receivers = [r for r in a.get_receivers() if SMS_ACTION in " ".join(
            str(x) for x in a.get_intent_filters("receiver", r).get("action", []))]
        rx = {"L" + r.replace(".", "/") + ";" for r in receivers}
        if rx:
            chain("Receives incoming SMS", rx, strong=True)
    except Exception:
        pass

    result["seconds"] = round(time.time() - t0, 1)
    say(f"Deep analysis: {len(result['apis'])} sensitive APIs, {len(result['chains'])} chains "
        f"in {result['seconds']}s")
    return result


def _re_escape(s: str) -> str:
    import re
    return re.escape(s)


def score(result: Dict[str, Any], verified: bool) -> tuple:
    """Punti e segnali forti da aggiungere al punteggio dell'app."""
    pts = 0
    notes: List[str] = []
    flags: List[str] = []
    if result.get("skipped"):
        return 0, notes, flags
    strong = [c for c in result.get("chains", []) if c.get("strong")]
    weak = [c for c in result.get("chains", []) if not c.get("strong")]
    for c in strong:
        pts += 8
        notes.append(f"Code chain: {c['text']} (+8)")
        if not verified:
            flags.append(c["text"].split(" and ")[0] + " → network")
    for c in weak:
        pts += 3
        notes.append(f"Code chain: {c['text']} (+3)")
    cats = {}
    for api in result.get("apis", []):
        if not api.get("app_count"):
            continue  # chiamata solo da librerie note: non e' un comportamento dell'app
        cats[api["category"]] = max(cats.get(api["category"], 0), api["weight"])
    for cat, w in cats.items():
        if cat in ("sms", "recording", "admin", "evasion", "spy"):
            pts += w
            labels = sorted({a["label"] for a in result["apis"]
                             if a["category"] == cat and a.get("app_count")})
            notes.append(f"App code calls: {', '.join(labels)} (+{w})")
    if result.get("reflection", 0) >= 150:
        pts += 2
        notes.append(f"Heavy use of reflection ({result['reflection']} call sites) (+2)")
    return min(pts, 30), notes, flags
