# ApkScanner — scanner di rischio per app Android.  Copyright (C) 2026 Andrea Cumini <andrea@osintinfo.net>
# SPDX-License-Identifier: GPL-3.0-only
# GNU GPL v3 con termini aggiuntivi (attribuzione dell'autore): vedi LICENSE e NOTICE.
"""Controlli sul telefono collegato via ADB (sola lettura, senza root).

- stato di sicurezza del dispositivo (patch, root, bootloader, SELinux, proxy...);
- privilegi ATTIVI: servizi di accessibilita' accesi, amministratori del
  dispositivo, app che leggono le notifiche, tastiera e app SMS predefinite,
  VPN, app esenti dal risparmio energetico;
- per ogni app: date di installazione, chi l'ha installata, permessi davvero
  concessi, autorizzazioni speciali (overlay, installazione di app, accesso
  all'utilizzo, cattura dello schermo), icona nascosta a runtime;
- utenti e profili (profilo di lavoro, Cartella sicura, app clonate), app
  disinstallate tenendo i dati, inoltro di chiamate, compilazione automatica,
  assistente, DNS privato, dispositivi Bluetooth associati;
- ricerca di file APK nella memoria del telefono.
"""

from __future__ import annotations

import datetime as dt
import platform
import re
import subprocess
from typing import Any, Dict, Iterable, List, Optional, Set

_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0) if platform.system() == "Windows" else 0


def shell(adb: str, cmd: str, timeout: int = 30) -> str:
    """Esegue un comando nella shell del telefono; stringa vuota se fallisce."""
    try:
        p = subprocess.run([adb, "shell", cmd], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           text=True, encoding="utf-8", errors="replace", timeout=timeout,
                           creationflags=_NO_WINDOW)
        return p.stdout or ""
    except Exception:
        return ""


def _setting(adb: str, ns: str, key: str) -> str:
    v = shell(adb, f"settings get {ns} {key}").strip()
    return "" if v in ("null", "", ":0") else v


def _component_pkgs(value: str) -> Dict[str, List[str]]:
    """"pkg/.Svc:pkg2/cls" -> {pkg: [componenti]}."""
    out: Dict[str, List[str]] = {}
    for comp in re.split(r"[:,]", value or ""):
        comp = comp.strip()
        if "/" in comp:
            pkg = comp.split("/", 1)[0]
            out.setdefault(pkg, []).append(comp)
    return out


def device_serial(adb: str) -> str:
    try:
        p = subprocess.run([adb, "get-serialno"], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           text=True, timeout=10, creationflags=_NO_WINDOW)
        s = (p.stdout or "").strip()
        return "" if s in ("unknown", "") else s
    except Exception:
        return ""


def _props(adb: str) -> Dict[str, str]:
    props: Dict[str, str] = {}
    for line in shell(adb, "getprop", timeout=30).splitlines():
        m = re.match(r"\[([^\]]+)\]: \[(.*)\]", line.strip())
        if m:
            props[m.group(1)] = m.group(2)
    return props


def _check(key: str, label: str, value: str, status: str, note: str = "") -> Dict[str, str]:
    return {"key": key, "label": label, "value": value, "status": status, "note": note}


# ============================================================ utenti e profili

# "UserInfo{0:Owner:13} running" (flag in esadecimale; Android 14+: "c13")
_USER_RX = re.compile(r"UserInfo\{(\d+):([^:}]*):([0-9a-fA-F]+)\}(\s+running)?")


def _user_kind(uid: int, name: str, flags: int) -> str:
    low = name.lower()
    if 150 <= uid <= 160 or "secure folder" in low or "knox" in low:
        return "Secure Folder"
    if "private" in low:
        return "private space"
    if uid in (95, 999) or any(w in low for w in ("dual", "xspace", "clone", "parallel", "twin")):
        return "cloned apps (dual apps)"
    if flags & 0x20 or "work" in low:
        return "work profile"
    if flags & 0x4:
        return "guest"
    if flags & 0x1000:
        return "profile"
    if uid == 0 or flags & 0x1:
        return "main user"
    return "secondary user"


def current_user(adb: str) -> int:
    out = shell(adb, "am get-current-user").strip()
    return int(out) if out.isdigit() else 0


def list_users(adb: str) -> List[Dict[str, Any]]:
    """Utenti e profili del telefono (utente principale, profilo di lavoro, Cartella sicura...)."""
    users = []
    for m in _USER_RX.finditer(shell(adb, "pm list users")):
        uid, name, flags = int(m.group(1)), m.group(2).strip(), int(m.group(3), 16)
        users.append({"id": uid, "name": "" if name == "null" else name, "flags": flags,
                      "running": bool(m.group(4)), "kind": _user_kind(uid, name, flags)})
    return users


def _pkg_paths(out: str) -> Dict[str, str]:
    """Output di 'pm list packages -f' -> {pacchetto: percorso dell'APK}."""
    res: Dict[str, str] = {}
    for line in out.splitlines():
        line = line.strip()
        if line.startswith("package:") and "=" in line:
            path, pkg = line[8:].rsplit("=", 1)
            res[pkg.strip()] = path.strip()
    return res


def other_user_apps(adb: str, users: Optional[List[Dict[str, Any]]] = None,
                    main: Optional[int] = None) -> Dict[str, Dict[str, Any]]:
    """App di terze parti presenti SOLO in un altro utente o profilo (profilo di lavoro,
    Cartella sicura, app clonate, secondo spazio): dall'utente principale non si vedono.

    {pacchetto: {"user": id, "kind": tipo, "name": nome del profilo, "path": APK}}
    """
    users = list_users(adb) if users is None else users
    main = current_user(adb) if main is None else main
    extra = [u for u in users if u["id"] != main]
    if not extra:
        return {}
    mine = set(_pkg_paths(shell(adb, f"pm list packages -f -3 --user {main}", timeout=60)))
    out: Dict[str, Dict[str, Any]] = {}
    for u in extra:
        for pkg, path in _pkg_paths(shell(adb, f"pm list packages -f -3 --user {u['id']}", timeout=60)).items():
            if pkg not in mine and pkg not in out:
                out[pkg] = {"user": u["id"], "kind": u["kind"], "name": u["name"], "path": path}
    return out


def uninstalled_kept(adb: str, elsewhere: Iterable[str] = ()) -> List[str]:
    """App di terze parti disinstallate tenendo i dati ("pm uninstall -k" o "Mantieni i dati"):
    il pacchetto e' ancora registrato ma non e' installato per nessun utente."""
    def names(cmd: str) -> Set[str]:
        return {line.strip()[8:].strip() for line in shell(adb, cmd, timeout=60).splitlines()
                if line.strip().startswith("package:")}
    with_u = names("pm list packages -u -3")
    if not with_u:
        return []
    return sorted(with_u - names("pm list packages -3") - set(elsewhere))


# ================================================================== bluetooth

_MAC_LINE = re.compile(r"^\s*((?:[0-9A-Fa-fX]{2}:){5}[0-9A-Fa-fX]{2})\s*((?:\[[^\]]*\]\s*)*)(.*)$")
_WATCH_RX = re.compile(r"(?i)watch|\bband\b|mi band|fitbit|amazfit|\bgear\s?s|smart\s?tag|air\s?tag|"
                       r"tracker|\bgps\b|\btile\b|chipolo|\bkids?\b")


def bonded_devices(adb: str) -> List[Dict[str, str]]:
    """Dispositivi Bluetooth associati al telefono (nome e indirizzo)."""
    lines = shell(adb, "dumpsys bluetooth_manager", timeout=30).splitlines()
    out: List[Dict[str, str]] = []
    for i, line in enumerate(lines):
        if re.match(r"^\s*Bonded devices:", line):
            for nxt in lines[i + 1:]:
                m = _MAC_LINE.match(nxt)
                if not m:
                    break
                out.append({"address": m.group(1), "name": m.group(3).strip() or m.group(1)})
            break
    return out


# gestori di password noti: come servizio di compilazione automatica sono normali
PASSWORD_MANAGERS = {
    "com.x8bit.bitwarden", "com.onepassword.android", "com.agilebits.onepassword", "com.lastpass.lpandroid",
    "com.dashlane", "com.callpod.android_apps.keeper", "com.kunzisoft.keepass.free",
    "com.kunzisoft.keepass.libre", "keepass2android.keepass2android", "proton.android.pass",
    "com.nordpass.android.app.password.manager", "io.enpass.app", "com.microsoft.emmx",
    "com.azure.authenticator", "org.mozilla.firefox", "com.android.chrome",
}
# DNS privati di servizi pubblici noti
KNOWN_DNS = ("dns.google", "cloudflare-dns.com", "one.one.one.one", "quad9.net", "adguard-dns.com",
             "adguard.com", "nextdns.io", "mullvad.net", "controld.com", "cleanbrowsing.org",
             "opendns.com", "dns0.eu")


# ====================================================================== dispositivo

def device_posture(adb: str, system_pkgs: Set[str], installed: Iterable[str]) -> Dict[str, Any]:
    """Stato di sicurezza del telefono e privilegi attivi.

    Ritorna {"props", "checks": [{key,label,value,status,note}], "active": {...}}.
    status: ok / warn / bad / info.
    """
    installed = set(installed)
    p = _props(adb)
    sdk = int(p.get("ro.build.version.sdk", "0") or 0)
    checks: List[Dict[str, str]] = []

    checks.append(_check("model", "Device",
                         f"{p.get('ro.product.manufacturer', '')} {p.get('ro.product.model', '')}".strip(),
                         "info", p.get("ro.build.fingerprint", "")))
    checks.append(_check("android", "Android version",
                         f"{p.get('ro.build.version.release', '?')} (API {sdk})", "info"))

    patch = p.get("ro.build.version.security_patch", "")
    try:
        age = (dt.date.today() - dt.date.fromisoformat(patch)).days
        status = "ok" if age <= 90 else ("warn" if age <= 365 else "bad")
        note = (f"{age} days old" + ("" if age <= 365 else
                                     ": publicly known vulnerabilities are not fixed"))
    except Exception:
        status, note = "warn", "patch level not readable"
    checks.append(_check("patch", "Security patch", patch or "?", status, note))

    vbs = p.get("ro.boot.verifiedbootstate", "")
    if vbs:
        checks.append(_check("verified_boot", "Verified boot", vbs,
                             {"green": "ok", "yellow": "warn"}.get(vbs, "bad"),
                             "" if vbs == "green" else "firmware integrity is not guaranteed"))
    locked = p.get("ro.boot.flash.locked") or p.get("ro.boot.vbmeta.device_state", "")
    if locked:
        is_locked = locked in ("1", "locked")
        checks.append(_check("bootloader", "Bootloader", "locked" if is_locked else "UNLOCKED",
                             "ok" if is_locked else "bad",
                             "" if is_locked else "the system can be modified (root, custom firmware)"))
    tags = p.get("ro.build.tags", "")
    if tags:
        checks.append(_check("build_tags", "Firmware signature", tags,
                             "ok" if tags == "release-keys" else "bad",
                             "" if tags == "release-keys" else
                             "firmware signed with public test keys: custom or unofficial build"))
    if p.get("ro.debuggable") == "1" or p.get("ro.secure") == "0":
        checks.append(_check("debug_firmware", "Debuggable firmware", "yes", "bad",
                             "engineering/debug build: system protections are weakened"))

    selinux = shell(adb, "getenforce").strip()
    if selinux:
        checks.append(_check("selinux", "SELinux", selinux, "ok" if selinux == "Enforcing" else "bad",
                             "" if selinux == "Enforcing" else "Android sandbox enforcement is off"))

    su = shell(adb, "which su; ls /system/xbin/su /system/bin/su /sbin/su /su/bin/su "
                    "/data/local/xbin/su /data/local/bin/su 2>/dev/null").strip()
    root_apps = sorted(installed & {"com.topjohnwu.magisk", "eu.chainfire.supersu",
                                    "com.koushikdutta.superuser", "me.weishu.kernelsu"})
    rooted = bool(su) or bool(root_apps)
    checks.append(_check("root", "Root", "DETECTED" if rooted else "not detected",
                         "bad" if rooted else "ok",
                         ", ".join(filter(None, [su.splitlines()[0] if su else "", *root_apps]))))

    crypto = p.get("ro.crypto.state", "")
    if crypto:
        checks.append(_check("encryption", "Storage encryption", crypto,
                             "ok" if crypto == "encrypted" else "bad"))

    if sdk and sdk < 26 and _setting(adb, "secure", "install_non_market_apps") == "1":
        checks.append(_check("unknown_sources", "Unknown sources", "allowed", "warn",
                             "any app can be installed from outside the store"))

    proxy = _setting(adb, "global", "http_proxy") or _setting(adb, "global", "global_http_proxy_host")
    checks.append(_check("proxy", "Global HTTP proxy", proxy or "none", "bad" if proxy else "ok",
                         "web traffic is routed through this server" if proxy else ""))

    vpn_app = _setting(adb, "secure", "always_on_vpn_app")
    conn = shell(adb, "dumpsys connectivity", timeout=30)
    vpn_up = bool(re.search(r"NetworkAgentInfo[^\n]{0,60}VPN[^\n]*CONNECTED", conn)) or \
        bool(re.search(r"VPN CONNECTED", conn))
    if vpn_app or vpn_up:
        checks.append(_check("vpn", "VPN", (f"always-on: {vpn_app}" if vpn_app else "") +
                             (" (connected)" if vpn_up else ""), "warn",
                             "traffic goes through a VPN app"))

    # --- privilegi attivi
    acc = _component_pkgs(_setting(adb, "secure", "enabled_accessibility_services"))
    notif = _component_pkgs(_setting(adb, "secure", "enabled_notification_listeners"))
    admins = set(re.findall(r"ComponentInfo\{([\w.]+)/", shell(adb, "dumpsys device_policy", timeout=30)))
    ime_comp = _setting(adb, "secure", "default_input_method")
    ime = ime_comp.split("/", 1)[0] if ime_comp else ""
    sms = _setting(adb, "secure", "sms_default_application")
    if not sms and sdk >= 29:
        sms = shell(adb, "cmd role get-role-holders android.app.role.SMS").strip().split(";")[0]
    doze_user = set()
    for line in shell(adb, "dumpsys deviceidle whitelist").splitlines():
        parts = line.strip().split(",")
        if len(parts) >= 2 and parts[0] == "user":
            doze_user.add(parts[1])

    def third(pkgs: Iterable[str]) -> List[str]:
        return sorted(x for x in pkgs if x and x not in system_pkgs)

    for key, label, pkgs, note in (
            ("acc_active", "Accessibility services ON", list(acc), "can read the screen and tap for you"),
            ("notif_active", "Notification access", list(notif), "can read every notification (messages, codes)"),
            ("admin_active", "Device administrators", list(admins), "can lock/wipe the phone and resist uninstall"),
    ):
        t = third(pkgs)
        checks.append(_check(key, label, ", ".join(t) if t else "none (third-party)",
                             "warn" if t else "ok", note if t else ""))
    if ime:
        checks.append(_check("ime", "Default keyboard", ime, "warn" if ime not in system_pkgs else "ok",
                             "a third-party keyboard sees everything you type" if ime not in system_pkgs else ""))
    if sms:
        checks.append(_check("sms_app", "Default SMS app", sms,
                             "warn" if sms not in system_pkgs else "ok"))
    t = third(doze_user)
    if t:
        checks.append(_check("doze", "Exempt from battery optimisation", ", ".join(t), "info",
                             "these apps can keep running in the background"))

    # --- account presenti: un account Google estraneo permette tracciamento e
    #     installazioni da remoto (Find My Device, Play Store web)
    accounts: List[Dict[str, str]] = []
    for m in re.finditer(r"Account \{name=([^,}]*), type=([^}]*)\}", shell(adb, "dumpsys account", timeout=30)):
        accounts.append({"name": m.group(1).strip(), "type": m.group(2).strip()})
    google = [a["name"] for a in accounts if a["type"] == "com.google"]
    if accounts:
        checks.append(_check("accounts", "Accounts on the device",
                             f"{len(accounts)} ({len(google)} Google)", "warn" if len(google) > 1 else "info",
                             ("more than one Google account: make sure every account is the owner's "
                              "(an extra account can track the phone and install apps remotely)"
                              if len(google) > 1 else
                              ", ".join(sorted({a['type'] for a in accounts}))[:120])))
        for g in google:
            checks.append(_check("google_account", "Google account", g, "info",
                                 "can locate this phone (Find My Device) and install apps from the web"))

    # --- Play Protect e opzioni sviluppatore
    verifier = _setting(adb, "global", "package_verifier_enable")
    consent = _setting(adb, "global", "package_verifier_user_consent")
    if verifier == "0" or consent in ("-1", "0"):
        checks.append(_check("play_protect", "Google Play Protect", "DISABLED", "bad",
                             "apps are not scanned at install: stalkerware installers switch this off"))
    elif verifier or consent:
        checks.append(_check("play_protect", "Google Play Protect", "enabled", "ok"))
    if _setting(adb, "global", "development_settings_enabled") == "1":
        checks.append(_check("dev_options", "Developer options", "enabled", "info",
                             "needed for this analysis; disable them afterwards (USB debugging "
                             "lets anyone with the cable control the phone)"))

    # --- utenti e profili: le app di un altro profilo non si vedono dall'utente principale
    users = list_users(adb)
    main_user = current_user(adb)
    other_apps: Dict[str, Dict[str, Any]] = {}
    extra = [u for u in users if u["id"] != main_user]
    if users and not extra:
        checks.append(_check("users", "Users and profiles", "main user only", "ok"))
    elif extra:
        other_apps = other_user_apps(adb, users, main_user)
        for u in extra:
            only = sorted(pk for pk, i in other_apps.items() if i["user"] == u["id"])
            label = u["kind"] + (f" · {u['name']}" if u["name"] and u["name"].lower() != u["kind"].lower()
                                 else "")
            checks.append(_check(
                "user_profile", "Other user / profile", f"{label} (id {u['id']})",
                "warn" if only else "info",
                (f"{len(only)} app(s) only in this profile: " + ", ".join(only[:6]) + ("…" if len(only) > 6 else "")
                 + " — they do not appear in the main app list and are included in this scan")
                if only else "no third-party app only in this profile"))

    # --- app disinstallate tenendo i dati
    kept = uninstalled_kept(adb, other_apps)
    checks.append(_check("uninstalled_kept", "Uninstalled apps with data kept",
                         (f"{len(kept)}: " + ", ".join(kept[:6]) + ("…" if len(kept) > 6 else "")) if kept else "none",
                         "warn" if kept else "ok",
                         "removed while keeping their data: the files are still on the phone and the app can be "
                         "reinstalled with them (common after removing spyware)" if kept else ""))

    # --- inoltro di chiamate (solo quello incondizionato e' visibile da qui)
    tel = shell(adb, "dumpsys telephony.registry", timeout=30)
    cf_vals = [v.strip() for grp in re.findall(r"mCallForwarding=\[?([\w, ]+)", tel) for v in grp.split(",")]
    sims = [x.strip().upper() for x in (p.get("gsm.sim.state") or "").split(",") if x.strip()]
    if "true" in cf_vals:
        checks.append(_check("call_forwarding", "Call forwarding", "ACTIVE", "bad",
                             "calls are diverted to another number: check it in Phone > Settings > "
                             "Call forwarding (dial ##002# to switch every forwarding off)"))
    elif cf_vals:
        if sims and all(x in ("ABSENT", "NOT_READY", "UNKNOWN") for x in sims):
            checks.append(_check("call_forwarding", "Call forwarding", "no SIM", "info"))
        else:
            checks.append(_check("call_forwarding", "Call forwarding", "not active", "ok",
                                 "only unconditional forwarding is visible here: dial *#61#, *#62# and "
                                 "*#67# to check forwarding on no answer, unreachable and busy"))

    # --- compilazione automatica e assistente
    af = _setting(adb, "secure", "autofill_service")
    autofill = af.split("/", 1)[0] if "/" in af else ""
    if autofill:
        if autofill in system_pkgs:
            checks.append(_check("autofill", "Autofill service", autofill, "ok"))
        elif autofill in PASSWORD_MANAGERS:
            checks.append(_check("autofill", "Autofill service", autofill, "info",
                                 "known password manager: make sure you installed it yourself"))
        else:
            checks.append(_check("autofill", "Autofill service", autofill, "warn",
                                 "sees and fills the fields of every app, passwords included"))
    asst = _setting(adb, "secure", "assistant") or _setting(adb, "secure", "voice_interaction_service")
    if not asst and sdk >= 29:
        asst = shell(adb, "cmd role get-role-holders android.app.role.ASSISTANT").strip().split(";")[0]
    assistant = asst.split("/", 1)[0].strip() if asst and "Can't" not in asst else ""
    if assistant:
        is_sys = assistant in system_pkgs
        checks.append(_check("assistant", "Default assistant", assistant, "ok" if is_sys else "warn",
                             "" if is_sys else "when called it can read what is on the screen and take screenshots"))

    # --- DNS privato (Android 9+): un server scelto da altri vede ogni sito visitato
    if sdk >= 28:
        dns_mode = shell(adb, "settings get global private_dns_mode").strip()
        dns_host = _setting(adb, "global", "private_dns_specifier")
        if dns_mode == "hostname" and dns_host:
            known_dns = any(dns_host == d or dns_host.endswith("." + d) for d in KNOWN_DNS)
            checks.append(_check("private_dns", "Private DNS", dns_host, "info" if known_dns else "warn",
                                 ("public DNS service" if known_dns else
                                  "every website name the phone looks up goes to this server") +
                                 ": make sure you set it yourself"))
        elif dns_mode == "off":
            checks.append(_check("private_dns", "Private DNS", "off", "info"))
        else:
            checks.append(_check("private_dns", "Private DNS", "automatic", "ok"))

    # --- dispositivi Bluetooth associati (smartwatch, tracker)
    bonded = bonded_devices(adb)
    if bonded:
        names = [b["name"] for b in bonded]
        watch = [n for n in names if _WATCH_RX.search(n)]
        checks.append(_check("bluetooth", "Paired Bluetooth devices",
                             f"{len(names)}: " + ", ".join(names[:8]) + ("…" if len(names) > 8 else ""),
                             "warn" if watch else "info",
                             "smartwatch or tracker paired: make sure it is yours (a watch receives "
                             "notifications and messages)" if watch else "make sure you recognise every device"))

    return {
        "accounts": accounts,
        "props": p,
        "sdk": sdk,
        "checks": checks,
        "active": {"accessibility": acc, "notification_listeners": notif, "device_admins": admins,
                   "ime": ime, "sms": sms, "vpn_app": vpn_app, "doze_user": doze_user,
                   "autofill": autofill, "assistant": assistant},
        "users": users,
        "other_user_apps": other_apps,
        "uninstalled_kept": kept,
        "bluetooth": bonded,
    }


# ========================================================================== app

INTERESTING_OPS = {
    "SYSTEM_ALERT_WINDOW": "draw over other apps",
    "REQUEST_INSTALL_PACKAGES": "install other apps",
    "GET_USAGE_STATS": "usage access (sees which apps you use)",
    "PROJECT_MEDIA": "screen capture",
    "WRITE_SETTINGS": "modify system settings",
    "MANAGE_EXTERNAL_STORAGE": "access all files",
}
# operazioni di cui interessa QUANDO sono state usate l'ultima volta
SENSITIVE_OPS = {
    "RECORD_AUDIO": "microphone", "CAMERA": "camera", "FINE_LOCATION": "precise location",
    "COARSE_LOCATION": "approximate location", "MONITOR_LOCATION": "location monitoring",
    "MONITOR_HIGH_POWER_LOCATION": "continuous GPS", "READ_SMS": "SMS", "RECEIVE_SMS": "incoming SMS",
    "READ_CONTACTS": "contacts", "READ_CALL_LOG": "call log", "READ_CLIPBOARD": "clipboard",
    "PROJECT_MEDIA": "screen capture", "READ_PHONE_STATE": "phone state",
    "GET_USAGE_STATS": "usage access", "SYSTEM_ALERT_WINDOW": "overlay",
}
_DUR = re.compile(r"(\d+)(ms|d|h|m|s)")  # "ms" prima di "m" e "s"


def parse_duration(text: str) -> Optional[float]:
    """'+3d11h33m18s961ms' -> secondi (None se non e' una durata)."""
    text = (text or "").strip().lstrip("+-")
    parts = _DUR.findall(text)
    if not parts or _DUR.sub("", text):
        return None
    mult = {"d": 86400, "h": 3600, "m": 60, "s": 1, "ms": 0.001}
    return sum(int(n) * mult[u] for n, u in parts)


def human_ago(seconds: Optional[float]) -> str:
    if seconds is None:
        return "?"
    if seconds < 60:
        return "just now"
    if seconds < 3600:
        return f"{int(seconds // 60)} min ago"
    if seconds < 86400:
        return f"{seconds / 3600:.1f} h ago"
    return f"{seconds / 86400:.1f} days ago"


def _block(text: str, header_rx: str) -> List[str]:
    """Righe del blocco che segue un'intestazione, finche' l'indentazione resta maggiore."""
    lines = text.splitlines()
    for i, line in enumerate(lines):
        if re.match(header_rx, line):
            indent = len(line) - len(line.lstrip())
            out = []
            for nxt in lines[i + 1:]:
                if nxt.strip() and len(nxt) - len(nxt.lstrip()) <= indent:
                    break
                out.append(nxt)
            return out
    return []


def app_runtime(adb: str, pkg: str, user: Optional[int] = None) -> Dict[str, Any]:
    """Stato dell'app sul telefono: date, installatore, permessi concessi, appops."""
    info: Dict[str, Any] = {"first_install": None, "last_update": None, "installer": None,
                            "initiating": None, "originating": None, "granted": [],
                            "disabled_components": [], "ops_allowed": {}, "stopped": None,
                            "last_used": {}, "uid": None}
    out = shell(adb, f"dumpsys package {pkg}", timeout=40)
    blk = _block(out, r"^\s*Package \[" + re.escape(pkg) + r"\]")
    text = "\n".join(blk)
    for key, field in (("first_install", "firstInstallTime"), ("last_update", "lastUpdateTime"),
                       ("installer", "installerPackageName"),
                       ("initiating", "installInitiatingPackageName"),
                       ("originating", "installOriginatingPackageName")):
        m = re.search(field + r"=([^\s,]+(?: \d{2}:\d{2}:\d{2})?)", text)
        if m and m.group(1) not in ("null", ""):
            info[key] = m.group(1)
    section = ""
    for line in blk:
        s = line.strip()
        if not s:
            continue
        if re.fullmatch(r"[\w ]+permissions:", s) or s in ("disabledComponents:", "enabledComponents:"):
            section = s
            continue
        if section == "runtime permissions:":
            m = re.match(r"([\w.]+): granted=(true|false)", s)
            if m:
                if m.group(2) == "true":
                    info["granted"].append(m.group(1))
                continue
            section = ""
        elif section == "disabledComponents:":
            if re.fullmatch(r"[\w.$]+", s):
                info["disabled_components"].append(s)
                continue
            section = ""
    m = re.search(r"stopped=(true|false)", text)
    if m:
        info["stopped"] = m.group(1) == "true"
    m = re.search(r"\buserId=(\d+)", text)
    if m:
        info["uid"] = int(m.group(1))
    # appops: modalita' e ULTIMO USO ("RECORD_AUDIO: allow; time=+4d2h31m53s982ms ago; duration=...")
    user_opt = f"--user {user} " if user is not None else ""
    for line in shell(adb, f"appops get {user_opt}{pkg}").splitlines():
        m = re.match(r"\s*(?:Uid mode:\s*)?([A-Z_]+): (allow|foreground|ignore|deny|default)(.*)$", line)
        if not m:
            continue
        op, mode, rest = m.group(1), m.group(2), m.group(3)
        if op in INTERESTING_OPS and mode in ("allow", "foreground"):
            info["ops_allowed"][op] = INTERESTING_OPS[op]
        t = re.search(r"time=([+\-][\dhdms]+)\s*ago", rest)
        if op in SENSITIVE_OPS and t:
            ago = parse_duration(t.group(1))
            if ago is not None:
                dur = re.search(r"duration=([+\-][\dhdms]+)", rest)
                info["last_used"][op] = {"what": SENSITIVE_OPS[op], "ago_s": ago, "mode": mode,
                                         "duration_s": parse_duration(dur.group(1)) if dur else None}
    return info


# ================================================================ attivita'

def uid_map(adb: str) -> Dict[str, int]:
    out: Dict[str, int] = {}
    for line in shell(adb, "pm list packages -U", timeout=60).splitlines():
        m = re.match(r"\s*package:(\S+)\s+uid:(\d+)", line)
        if m:
            out[m.group(1)] = int(m.group(2))
    return out


def device_activity(adb: str, uids: Dict[str, int]) -> Dict[str, Any]:
    """Cosa sta succedendo ADESSO e di recente, per pacchetto (una lettura per tutti).

    Ritorna {pkg: {running, processes, services, foreground_services, wakeups, alarms,
    jobs, periodic_jobs, rx_bg, tx_bg, rx_fg, tx_fg}} piu' "_window_days".
    """
    act: Dict[str, Dict[str, Any]] = {}

    def entry(pkg: str) -> Dict[str, Any]:
        return act.setdefault(pkg, {"running": False, "processes": [], "services": [],
                                    "foreground_services": 0, "wakeups": 0, "alarms": 0, "jobs": 0,
                                    "periodic_jobs": 0, "rx_bg": 0, "tx_bg": 0, "rx_fg": 0, "tx_fg": 0})

    # processi in esecuzione (ultima colonna = nome del processo, "pkg" o "pkg:proc")
    for line in shell(adb, "ps -A", timeout=30).splitlines()[1:]:
        name = line.split()[-1] if line.split() else ""
        if "." in name and not name.startswith(("[", "/")):
            pkg = name.split(":", 1)[0]
            e = entry(pkg)
            e["running"] = True
            if name not in e["processes"]:
                e["processes"].append(name)

    # servizi attivi (e quali sono in primo piano)
    text = shell(adb, "dumpsys activity services", timeout=60)
    current = None
    for line in text.splitlines():
        m = re.match(r"\s*\* ServiceRecord\{[0-9a-f]+ u\d+ ([\w.]+)/([\w.$]+)\}", line)
        if m:
            current = m.group(1)
            e = entry(current)
            svc = m.group(2)
            e["services"].append(svc if len(e["services"]) < 6 else svc)
            continue
        if current and re.search(r"\bisForeground=true", line):
            entry(current)["foreground_services"] += 1
            current = None

    # allarmi: "u0a221:com.whatsapp +5s running, 12 wakeups:" poi "... N wakes M alarms"
    text = shell(adb, "dumpsys alarm", timeout=60)
    stats = text.split("Alarm Stats:", 1)[1] if "Alarm Stats:" in text else ""
    current = None
    for line in stats.splitlines():
        m = re.match(r"\s*(?:u\d+a\d+|\d+):([\w.]+) \+\S+ running, (\d+) wakeups:", line)
        if m:
            current = m.group(1)
            entry(current)["wakeups"] += int(m.group(2))
            continue
        m = re.match(r"\s*\+\S+ (\d+) wakes (\d+) alarms", line)
        if m and current:
            entry(current)["alarms"] += int(m.group(2))

    # job pianificati (e quanti sono periodici)
    text = shell(adb, "dumpsys jobscheduler", timeout=60)
    current = None
    for line in text.splitlines():
        m = re.match(r"\s*JOB #(?:u\d+a\d+|\d+)/\d+: [0-9a-f]+ ([\w.]+)/", line)
        if m:
            current = m.group(1)
            entry(current)["jobs"] += 1
            continue
        if current and re.search(r"\bPeriodic\b|PERIODIC|interval=", line):
            entry(current)["periodic_jobs"] += 1
            current = None

    # traffico per uid: set=DEFAULT (sfondo) / FOREGROUND, solo tag=0x0 (totale per uid)
    text = shell(adb, "dumpsys netstats detail", timeout=90)
    by_uid: Dict[int, Dict[str, int]] = {}
    cur = None
    oldest = None
    uid_section = text.split("UID stats:", 1)[1] if "UID stats:" in text else text
    for line in uid_section.splitlines():
        m = re.search(r"\buid=(\d+) set=(\w+) tag=0x0\b", line)
        if m:
            cur = (int(m.group(1)), m.group(2))
            continue
        if line.strip().startswith("ident=") or "NetworkStatsHistory" in line:
            if line.strip().startswith("ident="):
                cur = None
            continue
        m = re.match(r"\s*st=(\d+) rb=(\d+) rp=\d+ tb=(\d+)", line)
        if m and cur:
            uid, sset = cur
            st = int(m.group(1))
            oldest = st if oldest is None else min(oldest, st)
            d = by_uid.setdefault(uid, {"rx_bg": 0, "tx_bg": 0, "rx_fg": 0, "tx_fg": 0})
            if sset == "FOREGROUND":
                d["rx_fg"] += int(m.group(2))
                d["tx_fg"] += int(m.group(3))
            else:
                d["rx_bg"] += int(m.group(2))
                d["tx_bg"] += int(m.group(3))
    for pkg, uid in uids.items():
        if uid in by_uid:
            entry(pkg).update(by_uid[uid])
    import time as _t
    act["_window_days"] = round((_t.time() - oldest) / 86400, 1) if oldest else None  # type: ignore
    return act


def firmware_epoch(adb: str) -> str:
    """Data di "installazione" delle app del firmware (= data di build, es. 2008-12-31 16:00:00).

    Le app precaricate in fabbrica, anche quelle in /data, hanno questa stessa data;
    un'app installata dall'utente ha la data reale dell'installazione.
    """
    for pkg in ("android", "com.android.settings"):
        d = app_runtime(adb, pkg).get("first_install")
        if d:
            return d
    return ""


def is_preloaded(first_install: Optional[str], epoch: str) -> bool:
    if not first_install:
        return False
    return first_install == epoch or first_install[:4] < "2012"


def storage_apks(adb: str, limit: int = 40) -> List[str]:
    """Percorsi dei file APK/APKS/XAPK/APKM presenti nella memoria del telefono."""
    out = shell(adb, "find /sdcard/ -type f \\( -iname '*.apk' -o -iname '*.apks' "
                     "-o -iname '*.xapk' -o -iname '*.apkm' \\) 2>/dev/null", timeout=120)
    paths = [l.strip() for l in out.splitlines() if l.strip().startswith("/")]
    return paths[:limit]
