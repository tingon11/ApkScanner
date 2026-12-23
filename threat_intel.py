# ApkScanner — scanner di rischio per app Android.  Copyright (C) 2026 Andrea Cumini <andrea@osintinfo.net>
# SPDX-License-Identifier: GPL-3.0-only
# GNU GPL v3 con termini aggiuntivi (attribuzione dell'autore): vedi LICENSE e NOTICE.
"""Threat intelligence sugli indicatori trovati nelle app.

Fonti (abuse.ch, uso gratuito "fair use"; serve una Auth-Key gratuita da
https://auth.abuse.ch/ per feed e API):

* ThreatFox  - IOC di malware (domini/IP dei server di comando, URL, hash);
* URLhaus    - URL e host che distribuiscono malware;
* MalwareBazaar - campioni di malware noti (ricerca per hash).

I feed di ThreatFox e URLhaus vengono SCARICATI in tools/threat-intel/ e il
confronto avviene in locale: i domini contattati dalle app non escono dal PC.
Le ricerche online (MalwareBazaar per hash, ThreatFox/URLhaus per singoli
domini, RDAP per l'eta' dei domini) sono opzionali e vengono messe in cache.
"""

from __future__ import annotations

import csv
import json
import os
import re
import socket
import threading
import time
import zipfile
from typing import Any, Callable, Dict, Iterable, List, Optional, Set, Tuple
from urllib.parse import urlparse

import requests

AUTH_PORTAL = "https://auth.abuse.ch/"
TF_API = "https://threatfox-api.abuse.ch/api/v1/"
UH_API = "https://urlhaus-api.abuse.ch/v1/host/"
MB_API = "https://mb-api.abuse.ch/api/v1/"
# nomi dei file di export provati in ordine (il primo che risponde 200 vince)
TF_EXPORTS = ("full.csv.zip", "full.csv", "recent.csv.zip", "recent.csv")
UH_EXPORTS = ("recent.csv.zip", "recent.csv", "csv_online.zip", "online.csv")
TF_EXPORT_URL = "https://threatfox-api.abuse.ch/v2/files/exports/{key}/{name}"
UH_EXPORT_URL = "https://urlhaus-api.abuse.ch/v2/files/exports/{key}/{name}"
RDAP_URL = "https://rdap.org/domain/{domain}"
USER_AGENT = "ApkScanner"

ATTRIBUTION = ("Threat intelligence: ThreatFox, URLhaus and MalwareBazaar by abuse.ch "
               "(https://abuse.ch/, free for non-commercial use under fair-use terms); "
               "domain registration dates via RDAP (https://rdap.org/).")

# Domini condivisi/"infrastruttura": un IOC che e' un loro sottodominio vale solo come
# corrispondenza ESATTA, mai per il dominio padre.
SHARED_HOSTS = {
    "appspot.com", "firebaseio.com", "firebaseapp.com", "web.app", "herokuapp.com",
    "amazonaws.com", "cloudfront.net", "azurewebsites.net", "blob.core.windows.net",
    "github.io", "githubusercontent.com", "gitlab.io", "netlify.app", "vercel.app",
    "pages.dev", "workers.dev", "ngrok.io", "ngrok-free.app", "ngrok.app", "duckdns.org",
    "ddns.net", "no-ip.org", "no-ip.com", "hopto.org", "zapto.org", "sytes.net", "dynu.net",
    "000webhostapp.com", "weebly.com", "wixsite.com", "blogspot.com", "wordpress.com",
    "repl.co", "glitch.me", "trycloudflare.com", "ddns.me", "serveo.net", "telegram.org",
    "t.me", "discord.com", "discordapp.com", "googleapis.com", "google.com",
}
# Domini noti/innocui: esclusi dalle ricerche online e dal controllo dell'eta'
COMMON_DOMAINS = {
    "google.com", "googleapis.com", "gstatic.com", "googleusercontent.com", "android.com",
    "googlesyndication.com", "doubleclick.net", "googleadservices.com", "google-analytics.com",
    "googletagmanager.com", "youtube.com", "firebase.com", "crashlytics.com", "facebook.com",
    "fbcdn.net", "facebook.net", "instagram.com", "whatsapp.com", "whatsapp.net", "fb.com",
    "apple.com", "microsoft.com", "windows.net", "live.com", "bing.com", "amazon.com",
    "amazonaws.com", "cloudfront.net", "cloudflare.com", "akamai.net", "akamaihd.net",
    "twitter.com", "x.com", "twimg.com", "linkedin.com", "github.com", "gitlab.com",
    "mozilla.org", "w3.org", "schemas.android.com", "xmlpull.org", "apache.org", "json.org",
    "openssl.org", "sqlite.org", "unicode.org", "ietf.org", "example.com", "example.org",
    "localhost", "adjust.com", "appsflyer.com", "branch.io", "onesignal.com", "sentry.io",
    "bugsnag.com", "mixpanel.com", "segment.io", "amplitude.com", "braze.com", "unity3d.com",
    "applovin.com", "vungle.com", "ironsrc.com", "chartboost.com", "inmobi.com", "mopub.com",
    "adcolony.com", "tapjoy.com", "flurry.com", "yahoo.com", "yandex.ru", "yandex.net",
    "vk.com", "mail.ru", "baidu.com", "qq.com", "tencent.com", "alibaba.com", "aliyun.com",
    "samsung.com", "huawei.com", "xiaomi.com", "oppo.com", "vivo.com", "paypal.com",
    "stripe.com", "digicert.com", "letsencrypt.org", "globalsign.com", "comodoca.com",
    "sectigo.com", "godaddy.com", "verisign.com", "symantec.com", "entrust.net", "jquery.com",
    "bootstrapcdn.com", "jsdelivr.net", "unpkg.com", "gravatar.com", "wikipedia.org",
    "creativecommons.org", "gnu.org", "opensource.org", "icloud.com", "telegram.org", "t.me",
    "viber.com", "snapchat.com", "tiktok.com", "tiktokv.com", "bytedance.com", "imo.im",
    "okcdn.ru", "ok.ru", "userapi.com", "vk-cdn.net", "mycdn.me",
}
# Piattaforme di file/codice condivisi: chiunque puo' caricarci un file, quindi il
# malware e' identificato dall'URL completo (percorso), mai dall'host da solo.
# Esempio: URLhaus elenca file su drive.google.com o github.com, ma un'app che contatta
# drive.google.com non contatta per questo il malware.
FILE_HOSTING = {
    "github.com", "githubusercontent.com", "gitlab.com", "bitbucket.org", "sourceforge.net",
    "dropbox.com", "dropboxusercontent.com", "mediafire.com", "mega.nz", "mega.io", "box.com",
    "sharepoint.com", "1drv.ms", "onedrive.com", "discord.com", "discordapp.com", "discordapp.net",
    "pastebin.com", "paste.ee", "hastebin.com", "transfer.sh", "catbox.moe", "litter.catbox.moe",
    "gofile.io", "pixeldrain.com", "files.fm", "sendspace.com", "4shared.com", "wetransfer.com",
    "we.tl", "filebin.net", "tmpfiles.org", "anonfiles.com", "bayfiles.com", "uploadfiles.io",
    "jsdelivr.net", "statically.io", "archive.org", "notion.so", "notion.site", "telegra.ph",
}


# SLD a due livelli piu' comuni: il dominio registrabile ha tre etichette
_SECOND_LEVEL = {"co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "co.jp",
                 "ne.jp", "or.jp", "com.br", "com.cn", "net.cn", "org.cn", "co.in", "co.za",
                 "com.mx", "com.ar", "com.tr", "com.ru", "co.kr", "com.sg", "com.hk", "co.il",
                 "com.ua", "com.pl", "com.eg", "com.pk", "com.ng", "co.nz", "com.my", "com.ph"}


def registrable(host: str) -> str:
    """Dominio registrabile approssimato (eTLD+1): 'a.b.example.co.uk' -> 'example.co.uk'."""
    host = (host or "").strip().lower().rstrip(".")
    if not host or re.fullmatch(r"[\d.]+", host) or ":" in host:
        return host
    parts = host.split(".")
    if len(parts) >= 3 and ".".join(parts[-2:]) in _SECOND_LEVEL:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:]) if len(parts) >= 2 else host


_HOSTNAME = re.compile(r"^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,23}$")


def host_only_ioc_ok(host: str) -> bool:
    """True se un host elencato in un feed puo' valere da solo come indicatore.

    No per i servizi noti (google.com, amazonaws.com, ...), per le piattaforme di file
    condivisi e per il dominio "radice" di un hosting condiviso (appspot.com): li' il
    malware e' un file preciso (URL completo). Si' per i sottodomini dei clienti di un
    hosting condiviso (xyz.duckdns.org, abc.web.app), che appartengono a chi li ha creati.
    """
    host = (host or "").lower().rstrip(".")
    reg = registrable(host)
    if reg in COMMON_DOMAINS or reg in FILE_HOSTING or host in FILE_HOSTING:
        return False
    return host not in SHARED_HOSTS


def url_key(url: str) -> str:
    """Forma confrontabile di un URL: host minuscolo, senza schema, porta di default,
    frammento e "/" finale; percorso e query invariati (sono case-sensitive)."""
    u = (url or "").strip().strip("\"'")
    if not u:
        return ""
    try:
        p = urlparse(u if "://" in u else "http://" + u)
        host = (p.hostname or "").lower().rstrip(".")
        port = p.port
    except Exception:
        return ""
    if not host:
        return ""
    netloc = host if port in (None, 80, 443) else f"{host}:{port}"
    path = (p.path or "").rstrip("/")
    return netloc + path + (f"?{p.query}" if p.query else "")


def hosts_of(urls: Iterable[str]) -> List[str]:
    """Hostname validi tra gli URL (scarta stringhe di formato, regex e frammenti di codice)."""
    out: Set[str] = set()
    for u in urls or []:
        try:
            h = (urlparse(u).hostname or "").lower().rstrip(".")
        except Exception:
            continue
        if h and _HOSTNAME.match(h) and not re.fullmatch(r"[\d.]+", h):
            out.add(h)
    return sorted(out)


def unusual_domains(urls: Iterable[str], limit: int = 15) -> List[str]:
    """Domini registrabili non "famosi" tra quelli contattati da un'app, i piu' rari prima."""
    seen: Dict[str, int] = {}
    for h in hosts_of(urls):
        r = registrable(h)
        if r in COMMON_DOMAINS or r in SHARED_HOSTS or r.endswith((".local", ".internal", ".test")):
            continue
        seen[r] = seen.get(r, 0) + 1
    return sorted(seen, key=lambda d: (seen[d], d))[:limit]


# ======================================================================= feed


def ti_dir(app_dir: str) -> str:
    return os.path.join(app_dir, "tools", "threat-intel")


def feed_info(app_dir: str) -> Dict[str, Any]:
    try:
        with open(os.path.join(ti_dir(app_dir), "info.json"), "r", encoding="utf-8") as f:
            return json.load(f) or {}
    except Exception:
        return {}


class FeedError(RuntimeError):
    pass


# Limiti del download dei feed. Un timeout del socket da solo non basta: se il server
# manda pochi byte ogni tanto (o la connessione resta "mezza aperta") la lettura non
# scade mai e il pulsante resta su "Download in corso...". Un watchdog chiude la
# connessione quando non arrivano dati per STALL_SECONDS o si supera MAX_SECONDS;
# poi si riprende dal punto raggiunto (HTTP Range) fino a MAX_ATTEMPTS volte.
DL_CONNECT_TIMEOUT = 20
DL_READ_TIMEOUT = 60
DL_STALL_SECONDS = 60
DL_MAX_SECONDS = 15 * 60
DL_MAX_ATTEMPTS = 4
DL_PROGRESS_STEP = 5 * 1024 * 1024


def _abort_response(r: requests.Response) -> None:
    """Interrompe una lettura bloccata chiudendo il socket da un altro thread."""
    try:
        conn = getattr(r.raw, "_connection", None)
        sock = getattr(conn, "sock", None)
        if sock is not None:
            sock.shutdown(socket.SHUT_RDWR)
    except Exception:
        pass
    try:
        r.close()
    except Exception:
        pass


def _fetch(url: str, shown: str, target: str, log: Callable[[str], None],
           progress: Optional[Callable[[int, int], None]] = None) -> Optional[int]:
    """Scarica url in target, con watchdog e ripresa. None = HTTP diverso da 200 (prova
    l'URL successivo); solleva FeedError per chiave rifiutata o download non riuscito."""
    headers = {"User-Agent": USER_AGENT}
    done = 0
    started = time.monotonic()
    last_err = ""
    for attempt in range(1, DL_MAX_ATTEMPTS + 1):
        h = dict(headers)
        if done:
            h["Range"] = f"bytes={done}-"
        try:
            r = requests.get(url, headers=h, timeout=(DL_CONNECT_TIMEOUT, DL_READ_TIMEOUT), stream=True)
        except Exception as exc:
            last_err = str(exc)
            log(f"{shown}: connection failed ({exc}), attempt {attempt}/{DL_MAX_ATTEMPTS}")
            time.sleep(min(5 * attempt, 15))
            continue
        if r.status_code in (401, 403):
            r.close()
            raise FeedError("abuse.ch refused the Auth-Key (401/403): check it in the Threat Intel page "
                            f"or get a free one at {AUTH_PORTAL}")
        if done and r.status_code == 200:
            done = 0  # il server ignora Range: si riparte da capo
        elif done and r.status_code != 206:
            last_err = f"HTTP {r.status_code} on resume"
            r.close()
            done = 0
            continue
        elif not done and r.status_code != 200:
            r.close()
            if attempt == 1:
                return None
            last_err = f"HTTP {r.status_code}"
            continue

        state = {"last": time.monotonic(), "why": ""}
        stop = threading.Event()

        def watchdog() -> None:
            while not stop.wait(2):
                now = time.monotonic()
                if now - state["last"] > DL_STALL_SECONDS:
                    state["why"] = f"no data for {DL_STALL_SECONDS}s"
                elif now - started > DL_MAX_SECONDS:
                    state["why"] = f"took longer than {DL_MAX_SECONDS // 60} min"
                else:
                    continue
                _abort_response(r)
                return

        threading.Thread(target=watchdog, daemon=True).start()
        total = 0
        try:
            total = int(r.headers.get("Content-Length") or 0)
            if total and r.status_code == 206:
                total += done
        except ValueError:
            total = 0
        last_tick = 0.0
        next_report = (done // DL_PROGRESS_STEP + 1) * DL_PROGRESS_STEP
        try:
            with open(target, "ab" if done else "wb") as f:
                for chunk in r.iter_content(1 << 16):
                    if not chunk:
                        continue
                    f.write(chunk)
                    done += len(chunk)
                    state["last"] = time.monotonic()
                    if progress and state["last"] - last_tick >= 0.25:
                        last_tick = state["last"]
                        progress(done, total)
                    if done >= next_report:
                        log(f"{shown}: {done // (1024 * 1024)} MB downloaded...")
                        next_report += DL_PROGRESS_STEP
            expected = r.headers.get("Content-Length")
            if state["why"]:
                raise IOError(state["why"])
            if expected and r.status_code == 200 and done < int(expected):
                raise IOError(f"incomplete ({done} of {expected} bytes)")
            if progress:
                progress(done, total or done)
            return done
        except Exception as exc:
            last_err = state["why"] or str(exc)
            if state["why"] and "longer" in state["why"]:
                break
            log(f"{shown}: download interrupted at {done // 1024} KB ({last_err}), "
                f"resuming (attempt {attempt + 1}/{DL_MAX_ATTEMPTS})" if attempt < DL_MAX_ATTEMPTS
                else f"{shown}: download interrupted at {done // 1024} KB ({last_err})")
        finally:
            stop.set()
            try:
                r.close()
            except Exception:
                pass
    try:
        os.remove(target)
    except OSError:
        pass
    raise FeedError(f"{shown}: download failed ({last_err})")


def _download_first(urls: List[str], target: str, log: Callable[[str], None],
                    progress: Optional[Callable[[int, int], None]] = None) -> str:
    """Scarica il primo URL che risponde 200; distingue chiave mancante/non valida."""
    last = ""
    for url in urls:
        shown = re.sub(r"/exports/[^/]+/", "/exports/<key>/", url)
        log(f"Downloading {shown}...")
        size = _fetch(url, shown, target, log, progress)
        if size is None:
            last = f"{shown}: not available"
            continue
        log(f"Downloaded {shown} ({size // 1024} KB)")
        return os.path.basename(url)
    raise FeedError(f"no export available ({last})")


def _read_text(path: str) -> str:
    with open(path, "rb") as f:
        head = f.read(4)
    if head[:2] == b"PK":
        with zipfile.ZipFile(path) as z:
            names = [n for n in z.namelist() if not n.endswith("/")]
            if not names:
                raise FeedError("empty zip")
            return z.read(names[0]).decode("utf-8", errors="replace")
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        return f.read()


def _csv_rows(text: str) -> List[List[str]]:
    """Righe CSV di un export abuse.ch (le righe di commento iniziano con '#')."""
    lines = [l for l in text.splitlines() if l.strip() and not l.lstrip().startswith("#")]
    return [row for row in csv.reader(lines) if row]


def parse_threatfox(text: str) -> List[Dict[str, Any]]:
    """Export CSV di ThreatFox -> record normalizzati.

    Colonne: first_seen_utc, ioc_id, ioc_value, ioc_type, threat_type, fk_malware,
    malware_alias, malware_printable, last_seen_utc, confidence_level, reference, tags,
    anonymous, reporter.
    """
    out = []
    text = text.lstrip("﻿")
    if text.lstrip().startswith(("{", "[")):
        data = json.loads(text)
        items = data.values() if isinstance(data, dict) else data
        for group in items:
            for e in (group if isinstance(group, list) else [group]):
                if isinstance(e, dict) and e.get("ioc_value"):
                    out.append({
                        "value": str(e["ioc_value"]).strip(), "type": str(e.get("ioc_type") or ""),
                        "threat": str(e.get("threat_type") or ""),
                        "malware": str(e.get("malware_printable") or e.get("malware") or ""),
                        "confidence": int(e.get("confidence_level") or 0),
                        "first_seen": str(e.get("first_seen_utc") or e.get("first_seen") or "")[:10],
                        "reference": str(e.get("reference") or ""),
                        "tags": str(e.get("tags") or ""),
                    })
        return out
    for row in _csv_rows(text):
        if len(row) < 10:
            continue
        row = [c.strip().strip('"') for c in row]
        if row[2] == "ioc_value":
            continue
        try:
            conf = int(row[9])
        except ValueError:
            conf = 0
        out.append({"value": row[2], "type": row[3], "threat": row[4],
                    "malware": row[7] or row[5], "confidence": conf, "first_seen": row[0][:10],
                    "reference": row[10] if len(row) > 10 else "",
                    "tags": row[11] if len(row) > 11 else ""})
    return out


def parse_urlhaus(text: str) -> List[Dict[str, Any]]:
    """Export CSV di URLhaus: id, dateadded, url, url_status, last_online, threat, tags,
    urlhaus_link, reporter."""
    out = []
    text = text.lstrip("﻿")
    for row in _csv_rows(text):
        if len(row) < 6 or row[2] == "url":
            continue
        row = [c.strip().strip('"') for c in row]
        url = row[2]
        try:
            host = (urlparse(url if "://" in url else "http://" + url).hostname or "").lower()
        except Exception:
            continue
        if host:
            out.append({"url": url, "host": host, "status": row[3], "threat": row[5],
                        "tags": row[6] if len(row) > 6 else "", "added": row[1][:10],
                        "reference": row[7] if len(row) > 7 else ""})
    return out


def _save_info(folder: str, info: Dict[str, Any]) -> None:
    with open(os.path.join(folder, "info.json"), "w", encoding="utf-8") as f:
        json.dump(info, f, indent=2)


def download_feeds(app_dir: str, auth_key: str, log: Optional[Callable[[str], None]] = None,
                   which: Iterable[str] = ("threatfox", "urlhaus"),
                   progress: Optional[Callable[[str, int, int, int, int], None]] = None) -> Dict[str, Any]:
    """Scarica i feed scelti in tools/threat-intel/ e aggiorna info.json.

    progress(feed, scaricati, totale, indice, quanti): chiamata dal thread del download
    (totale = 0 se il server non indica la dimensione)."""
    say = log or print
    key = (auth_key or "").strip()
    if not key:
        raise FeedError(f"an abuse.ch Auth-Key is required (free): {AUTH_PORTAL}")
    folder = ti_dir(app_dir)
    os.makedirs(folder, exist_ok=True)
    info = feed_info(app_dir)
    which = list(which)
    for idx, name in enumerate(which, 1):
        label = {"threatfox": "ThreatFox", "urlhaus": "URLhaus"}.get(name, name)
        cb = (lambda d, t, lb=label, i=idx: progress(lb, d, t, i, len(which))) if progress else None
        if name == "threatfox":
            tmp = os.path.join(folder, "threatfox.download")
            used = _download_first([TF_EXPORT_URL.format(key=key, name=n) for n in TF_EXPORTS], tmp, say, cb)
            records = parse_threatfox(_read_text(tmp))
            if not records:
                raise FeedError("ThreatFox export: no IOC parsed (format changed?)")
            os.replace(tmp, os.path.join(folder, "threatfox.data"))
            info["threatfox"] = {"date": time.strftime("%Y-%m-%d %H:%M:%S"), "file": used,
                                 "iocs": len(records)}
            _save_info(folder, info)
            say(f"ThreatFox: {len(records)} IOCs")
        elif name == "urlhaus":
            tmp = os.path.join(folder, "urlhaus.download")
            used = _download_first([UH_EXPORT_URL.format(key=key, name=n) for n in UH_EXPORTS], tmp, say, cb)
            records = parse_urlhaus(_read_text(tmp))
            if not records:
                raise FeedError("URLhaus export: no URL parsed (format changed?)")
            os.replace(tmp, os.path.join(folder, "urlhaus.data"))
            info["urlhaus"] = {"date": time.strftime("%Y-%m-%d %H:%M:%S"), "file": used,
                               "urls": len(records), "hosts": len({r['host'] for r in records})}
            _save_info(folder, info)
            say(f"URLhaus: {len(records)} URLs")
    return info


# ================================================================== matching


class ThreatIntel:
    """Feed locali + ricerche online opzionali (tutte con cache)."""

    CACHE_FILE = "ti_cache.json"

    def __init__(self, app_dir: str, auth_key: str = "", online: bool = False,
                 rdap: bool = False, cache_days: int = 7, log: Optional[Callable[[str], None]] = None):
        self.app_dir = app_dir
        self.key = (auth_key or "").strip()
        self.online = online and bool(self.key)
        self.rdap = rdap
        self.cache_days = max(1, int(cache_days or 7))
        self.log = log or print
        self.disabled = ""
        self._last_call = 0.0
        self.cache_path = os.path.join(app_dir, self.CACHE_FILE)
        try:
            with open(self.cache_path, "r", encoding="utf-8") as f:
                self.cache: Dict[str, Any] = json.load(f) or {}
        except Exception:
            self.cache = {}
        # indici dei feed locali
        self.tf_domains: Dict[str, Dict[str, Any]] = {}
        self.tf_ips: Dict[str, Dict[str, Any]] = {}
        self.tf_urls: Dict[str, Dict[str, Any]] = {}
        self.tf_hashes: Dict[str, Dict[str, Any]] = {}
        self.uh_hosts: Dict[str, Dict[str, Any]] = {}
        self.uh_urls: Dict[str, Dict[str, Any]] = {}
        self.loaded: Dict[str, int] = {}
        self._load_feeds()

    # ------------------------------------------------------------ feed locali

    def _load_feeds(self) -> None:
        folder = ti_dir(self.app_dir)
        p = os.path.join(folder, "threatfox.data")
        if os.path.isfile(p):
            try:
                n = 0
                for r in parse_threatfox(_read_text(p)):
                    v = r["value"].lower()
                    t = r["type"]
                    if t in ("domain",):
                        self.tf_domains[v] = r
                    elif t in ("ip:port", "ip"):
                        self.tf_ips[v.split(":")[0]] = r
                    elif t == "url":
                        k = url_key(r["value"])
                        if k:
                            self.tf_urls[k] = r
                    elif t in ("sha256_hash", "md5_hash", "sha1_hash"):
                        self.tf_hashes[v] = r
                    n += 1
                self.loaded["threatfox"] = n
            except Exception as exc:
                self.log(f"ThreatFox feed not readable: {exc}")
        p = os.path.join(folder, "urlhaus.data")
        if os.path.isfile(p):
            try:
                n = 0
                for r in parse_urlhaus(_read_text(p)):
                    n += 1
                    k = url_key(r["url"])
                    if k:
                        self.uh_urls.setdefault(k, r)
                    if host_only_ioc_ok(r["host"]):
                        self.uh_hosts.setdefault(r["host"], r)
                self.loaded["urlhaus"] = n
            except Exception as exc:
                self.log(f"URLhaus feed not readable: {exc}")


    def _host_hit(self, host: str, table: Dict[str, Any]) -> Optional[Tuple[str, Any]]:
        """L'host esatto, oppure un suo "padre" fino al dominio registrabile (escluso un
        host condiviso tipo appspot.com, che non puo' valere per tutti i suoi figli)."""
        host = host.lower()
        if not host_only_ioc_ok(host):
            return None
        if host in table:
            return host, table[host]
        reg = registrable(host)
        parts = host.split(".")
        for i in range(1, len(parts)):
            cand = ".".join(parts[i:])
            if cand in table and host_only_ioc_ok(cand):
                return cand, table[cand]
            if cand == reg:
                break
        return None

    def match(self, urls: Iterable[str], ips: Iterable[str], hashes: Iterable[str]) -> List[Dict[str, Any]]:
        """Confronto offline con i feed scaricati."""
        hits: Dict[str, Dict[str, Any]] = {}
        urls = list(urls or [])
        # URL completi (anche sulle piattaforme condivise: li' e' l'unico confronto valido)
        for u in urls:
            k = url_key(u)
            if not k:
                continue
            rec = self.tf_urls.get(k)
            if rec:
                hits[f"tfu:{k}"] = {"source": "ThreatFox", "kind": "c2 url", "value": u,
                                    "malware": rec["malware"], "threat": rec["threat"],
                                    "confidence": rec["confidence"], "reference": rec["reference"],
                                    "first_seen": rec["first_seen"]}
            rec = self.uh_urls.get(k)
            if rec:
                hits[f"uhu:{k}"] = {"source": "URLhaus", "kind": "malware download url", "value": u,
                                    "malware": rec["tags"] or rec["threat"], "threat": rec["threat"],
                                    "confidence": 100 if rec["status"] == "online" else 60,
                                    "reference": rec["reference"], "first_seen": rec["added"]}
        for h in hosts_of(urls):
            r = self._host_hit(h, self.tf_domains)
            if r:
                v, rec = r
                hits[f"tf:{v}"] = {"source": "ThreatFox", "kind": "c2 domain", "value": v,
                                   "malware": rec["malware"], "threat": rec["threat"],
                                   "confidence": rec["confidence"], "reference": rec["reference"],
                                   "first_seen": rec["first_seen"]}
            r = self._host_hit(h, self.uh_hosts)
            if r:
                v, rec = r
                hits[f"uh:{v}"] = {"source": "URLhaus", "kind": "malware distribution host", "value": v,
                                   "malware": rec["tags"] or rec["threat"], "threat": rec["threat"],
                                   "confidence": 100 if rec["status"] == "online" else 60,
                                   "reference": rec["reference"], "first_seen": rec["added"]}
        for ip in ips or []:
            rec = self.tf_ips.get(ip)
            if rec:
                hits[f"tf:{ip}"] = {"source": "ThreatFox", "kind": "c2 ip", "value": ip,
                                    "malware": rec["malware"], "threat": rec["threat"],
                                    "confidence": rec["confidence"], "reference": rec["reference"],
                                    "first_seen": rec["first_seen"]}
        for hv in hashes or []:
            rec = self.tf_hashes.get((hv or "").lower())
            if rec:
                hits[f"tf:{hv}"] = {"source": "ThreatFox", "kind": "malware hash", "value": hv,
                                    "malware": rec["malware"], "threat": rec["threat"],
                                    "confidence": rec["confidence"], "reference": rec["reference"],
                                    "first_seen": rec["first_seen"]}
        return list(hits.values())

    # ----------------------------------------------------------------- cache

    def _save(self) -> None:
        try:
            with open(self.cache_path, "w", encoding="utf-8") as f:
                json.dump(self.cache, f)
        except Exception as exc:
            self.log(f"Threat-intel cache not saved ({exc})")

    def _cached(self, key: str, days: Optional[int] = None) -> Optional[Any]:
        item = self.cache.get(key)
        if not item:
            return None
        if time.time() - item.get("ts", 0) > (days or self.cache_days) * 86400:
            return None
        return item.get("result")

    def _store(self, key: str, result: Any) -> Any:
        self.cache[key] = {"ts": time.time(), "result": result}
        self._save()
        return result

    def _pace(self, interval: float = 1.2) -> None:
        wait = self._last_call + interval - time.time()
        if wait > 0:
            time.sleep(wait)
        self._last_call = time.time()

    def _post(self, url: str, **kwargs) -> Optional[requests.Response]:
        if self.disabled:
            return None
        self._pace()
        try:
            r = requests.post(url, headers={"Auth-Key": self.key, "User-Agent": USER_AGENT},
                              timeout=30, **kwargs)
        except Exception as exc:
            self.log(f"abuse.ch request failed: {exc}")
            return None
        if r.status_code in (401, 403):
            self.disabled = "Auth-Key rejected"
            self.log(f"abuse.ch: Auth-Key rejected - online lookups disabled for this scan ({AUTH_PORTAL})")
            return None
        if r.status_code == 429:
            self.disabled = "rate limited"
            self.log("abuse.ch: rate limit reached - online lookups disabled for this scan")
            return None
        return r

    # --------------------------------------------------------- ricerche online

    def malwarebazaar(self, sha256: str) -> Optional[Dict[str, Any]]:
        """Campione noto a MalwareBazaar? None se non controllabile."""
        if not self.online:
            return None
        key = f"mb:{sha256.lower()}"
        cached = self._cached(key)
        if cached is not None:
            return cached
        r = self._post(MB_API, data={"query": "get_info", "hash": sha256})
        if r is None:
            return None
        try:
            data = r.json()
        except ValueError:
            return None
        status = data.get("query_status")
        if status == "hash_not_found":
            return self._store(key, {"status": "not_found"})
        if status != "ok":
            return None
        item = (data.get("data") or [{}])[0]
        return self._store(key, {"status": "found", "signature": item.get("signature") or "",
                                 "file_type": item.get("file_type") or "", "tags": item.get("tags") or [],
                                 "first_seen": str(item.get("first_seen") or "")[:10],
                                 "link": f"https://bazaar.abuse.ch/sample/{sha256.lower()}/"})

    def threatfox_lookup(self, domain: str) -> Optional[List[Dict[str, Any]]]:
        if not self.online:
            return None
        key = f"tf:{domain.lower()}"
        cached = self._cached(key)
        if cached is not None:
            return cached
        r = self._post(TF_API, json={"query": "search_ioc", "search_term": domain, "exact_match": True})
        if r is None:
            return None
        try:
            data = r.json()
        except ValueError:
            return None
        if data.get("query_status") == "no_result":
            return self._store(key, [])
        if data.get("query_status") != "ok":
            return None
        out = [{"source": "ThreatFox", "kind": "c2 domain", "value": e.get("ioc", domain),
                "malware": e.get("malware_printable") or e.get("malware") or "",
                "threat": e.get("threat_type") or "", "confidence": int(e.get("confidence_level") or 0),
                "reference": e.get("reference") or "", "first_seen": str(e.get("first_seen") or "")[:10]}
               for e in data.get("data") or []]
        return self._store(key, out)

    def urlhaus_lookup(self, host: str) -> Optional[List[Dict[str, Any]]]:
        if not self.online or not host_only_ioc_ok(host):
            return None
        key = f"uh:{host.lower()}"
        cached = self._cached(key)
        if cached is not None:
            return cached
        r = self._post(UH_API, data={"host": host})
        if r is None:
            return None
        try:
            data = r.json()
        except ValueError:
            return None
        if data.get("query_status") == "no_results":
            return self._store(key, [])
        if data.get("query_status") != "ok":
            return None
        urls = data.get("urls") or []
        online = sum(1 for u in urls if u.get("url_status") == "online")
        out = [{"source": "URLhaus", "kind": "malware distribution host", "value": host,
                "malware": ", ".join(sorted({t for u in urls for t in (u.get("tags") or [])}))[:80],
                "threat": (urls[0].get("threat") if urls else "") or "",
                "confidence": 100 if online else 60, "reference": data.get("urlhaus_reference") or "",
                "first_seen": str(data.get("firstseen") or "")[:10]}] if urls else []
        return self._store(key, out)

    def domain_age(self, domain: str) -> Optional[Dict[str, Any]]:
        """Data di registrazione via RDAP (nessuna chiave). None se sconosciuta."""
        if not self.rdap:
            return None
        key = f"rdap:{domain.lower()}"
        cached = self._cached(key, days=30)
        if cached is not None:
            return cached or None
        self._pace(0.8)
        try:
            r = requests.get(RDAP_URL.format(domain=domain), timeout=25, allow_redirects=True,
                             headers={"Accept": "application/rdap+json", "User-Agent": USER_AGENT})
            if r.status_code == 404:
                return self._store(key, {"status": "unregistered"})
            if r.status_code != 200:
                return None
            data = r.json()
        except Exception:
            return None
        events = {e.get("eventAction"): e.get("eventDate") for e in data.get("events") or []}
        reg = str(events.get("registration") or "")[:10]
        if not reg:
            return self._store(key, {})
        try:
            import datetime as dt
            days = (dt.date.today() - dt.date.fromisoformat(reg)).days
        except Exception:
            days = None
        return self._store(key, {"status": "registered", "registered": reg, "days": days,
                                 "expires": str(events.get("expiration") or "")[:10]})

    def enrich(self, urls: Iterable[str], ips: Iterable[str], apk_sha256: str,
               max_domains: int = 15) -> Dict[str, Any]:
        """Tutto insieme: feed locali + (se attive) ricerche online e eta' dei domini."""
        urls = list(urls or [])
        hits = self.match(urls, ips, [apk_sha256])
        ages: List[Dict[str, Any]] = []
        candidates = unusual_domains(urls, limit=max_domains)
        if self.online:
            known = {h["value"] for h in hits}
            for d in candidates:
                if d in known:
                    continue
                for res in (self.threatfox_lookup(d) or []) + (self.urlhaus_lookup(d) or []):
                    hits.append(res)
        if self.rdap:
            for d in candidates:
                a = self.domain_age(d)
                if a and a.get("status") == "registered" and a.get("days") is not None:
                    ages.append({"domain": d, **a})
                elif a and a.get("status") == "unregistered":
                    ages.append({"domain": d, "status": "unregistered"})
        mb = self.malwarebazaar(apk_sha256) if apk_sha256 else None
        return {"hits": hits, "ages": sorted(ages, key=lambda x: x.get("days", 10 ** 9)),
                "malwarebazaar": mb, "checked_domains": candidates}

    def stats(self) -> Dict[str, Any]:
        n_mb = sum(1 for k in self.cache if k.startswith("mb:"))
        n_dom = sum(1 for k in self.cache if k.startswith(("tf:", "uh:")))
        n_rdap = sum(1 for k in self.cache if k.startswith("rdap:"))
        return {"feeds": dict(self.loaded), "cache_hashes": n_mb, "cache_domains": n_dom,
                "cache_rdap": n_rdap}


def clear_cache(app_dir: str) -> None:
    try:
        os.remove(os.path.join(app_dir, ThreatIntel.CACHE_FILE))
    except FileNotFoundError:
        pass
