# ApkScanner — scanner di rischio per app Android.  Copyright (C) 2026 Andrea Cumini <andrea@osintinfo.net>
# SPDX-License-Identifier: GPL-3.0-only
# GNU GPL v3 con termini aggiuntivi (attribuzione dell'autore): vedi LICENSE e NOTICE.
"""Indicatori di stalkerware (Echap / Coalition Against Stalkerware).

I dati NON sono inclusi nel programma: l'utente li scarica dalla fonte ufficiale
(https://github.com/AssoEchap/stalkerware-indicators) nella cartella
tools/stalkerware-indicators, cosi' restano sempre aggiornati. Sono distribuiti
con licenza CC BY 4.0: l'attribuzione (ATTRIBUTION) va riportata ovunque i
risultati vengano mostrati (interfaccia e report).

Contenuto usato:
  - nomi di pacchetto e impronte SHA-1 dei certificati di firma delle app spia;
  - domini e IP dei server di comando (C2) e siti dei produttori.
"""

from __future__ import annotations

import json
import os
import shutil
import tempfile
import time
import urllib.request
from typing import Any, Callable, Dict, Iterable, List, Optional
from urllib.parse import urlparse

SOURCE_URL = "https://github.com/AssoEchap/stalkerware-indicators"
RAW_BASE = "https://raw.githubusercontent.com/AssoEchap/stalkerware-indicators/master/"
FILES = ("ioc.yaml", "watchware.yaml")
ATTRIBUTION = ("Stalkerware indicators: Echap and contributors, "
               "github.com/AssoEchap/stalkerware-indicators - licensed CC BY 4.0")
LICENSE_URL = "https://creativecommons.org/licenses/by/4.0/"


CUSTOM_FILE = "stalkerware_custom.yaml"   # indicatori aggiunti dall'utente, stesso formato
CUSTOM_TEMPLATE = """\
# Custom stalkerware indicators (same format as the official ioc.yaml).
# Each entry: name, type (stalkerware / watchware), then any of:
#   packages:      Android package names
#   certificates:  SHA-1 or SHA-256 of the signing certificate (hex)
#   websites:      vendor websites
#   c2: {domains: [...], ips: [...]}   command servers found in the app code
#
# - name: Example Spy
#   type: stalkerware
#   packages:
#   - com.example.spy
#   certificates:
#   - 0123456789ABCDEF0123456789ABCDEF01234567
#   c2:
#     domains:
#     - panel.example-spy.com
"""


def ioc_dir(app_dir: str) -> str:
    return os.path.join(app_dir, "tools", "stalkerware-indicators")


def custom_path(app_dir: str) -> str:
    return os.path.join(app_dir, CUSTOM_FILE)


def read_custom(app_dir: str) -> str:
    try:
        with open(custom_path(app_dir), "r", encoding="utf-8") as f:
            return f.read()
    except FileNotFoundError:
        return CUSTOM_TEMPLATE


def write_custom(app_dir: str, text: str) -> None:
    with open(custom_path(app_dir), "w", encoding="utf-8") as f:
        f.write(text)


def validate_custom(text: str) -> List[Dict[str, Any]]:
    """Controlla il testo YAML degli indicatori personalizzati; solleva ValueError."""
    import yaml
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise ValueError(f"YAML syntax error: {exc}") from exc
    if data is None:
        return []
    if not isinstance(data, list):
        raise ValueError("the file must be a list of entries (each starting with '- name:')")
    out = []
    for i, e in enumerate(data, 1):
        if not isinstance(e, dict) or not e.get("name"):
            raise ValueError(f"entry {i}: missing 'name'")
        if e.get("type", "stalkerware") not in ("stalkerware", "watchware"):
            raise ValueError(f"entry {i} ({e['name']}): type must be stalkerware or watchware")
        for key in ("packages", "certificates", "websites"):
            if e.get(key) is not None and not isinstance(e[key], list):
                raise ValueError(f"entry {i} ({e['name']}): '{key}' must be a list")
        c2 = e.get("c2")
        if c2 is not None and not isinstance(c2, dict):
            raise ValueError(f"entry {i} ({e['name']}): 'c2' must have 'domains:' and/or 'ips:' lists")
        e.setdefault("type", "stalkerware")
        e["source"] = "custom"
        out.append(e)
    return out


def info(app_dir: str) -> Dict[str, Any]:
    """Metadati dell'ultimo download ({} se mai scaricati)."""
    try:
        with open(os.path.join(ioc_dir(app_dir), "info.json"), "r", encoding="utf-8") as f:
            return json.load(f) or {}
    except Exception:
        return {}


def _load_yaml(path: str) -> List[Dict[str, Any]]:
    import yaml  # PyYAML
    with open(path, "r", encoding="utf-8") as f:
        data = yaml.safe_load(f) or []
    if not isinstance(data, list):
        raise ValueError(f"{os.path.basename(path)}: unexpected format")
    return [e for e in data if isinstance(e, dict)]


def download(app_dir: str, log: Optional[Callable[[str], None]] = None) -> Dict[str, Any]:
    """Scarica gli indicatori dalla fonte ufficiale e li installa in tools/."""
    say = log or print
    target = ioc_dir(app_dir)
    os.makedirs(os.path.dirname(target), exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        for name in FILES:
            say(f"Downloading {name} from {SOURCE_URL}")
            req = urllib.request.Request(RAW_BASE + name, headers={"User-Agent": "ApkScanner"})
            with urllib.request.urlopen(req, timeout=60) as r, open(os.path.join(tmp, name), "wb") as f:
                shutil.copyfileobj(r, f)
        # verifica che i file siano leggibili prima di sostituire quelli vecchi
        entries = []
        for name in FILES:
            entries += _load_yaml(os.path.join(tmp, name))
        ind = Indicators(entries)
        meta = {
            "date": time.strftime("%Y-%m-%d %H:%M:%S"),
            "source": SOURCE_URL,
            "license": "CC BY 4.0",
            "attribution": ATTRIBUTION,
            **ind.stats(),
        }
        with open(os.path.join(tmp, "info.json"), "w", encoding="utf-8") as f:
            json.dump(meta, f, indent=2)
        with open(os.path.join(tmp, "LICENSE.txt"), "w", encoding="utf-8") as f:
            f.write(f"{ATTRIBUTION}\nSource: {SOURCE_URL}\nLicense: {LICENSE_URL}\n"
                    "The files in this folder are not modified by ApkScanner.\n")
        if os.path.isdir(target):
            shutil.rmtree(target, ignore_errors=True)
        shutil.copytree(tmp, target)
    say(f"Stalkerware indicators ready: {meta['families']} families, "
        f"{meta['packages']} packages, {meta['certificates']} certificates, "
        f"{meta['domains']} C2 domains")
    return meta


def _norm_host(h: str) -> str:
    return (h or "").strip().lower().rstrip(".")


class Indicators:
    """Indici per il confronto veloce di pacchetti, certificati e indirizzi."""

    def __init__(self, entries: Iterable[Dict[str, Any]]):
        self.packages: Dict[str, Dict[str, str]] = {}
        self.certs: Dict[str, Dict[str, str]] = {}
        self.c2_domains: Dict[str, Dict[str, str]] = {}
        self.c2_ips: Dict[str, Dict[str, str]] = {}
        self.websites: Dict[str, Dict[str, str]] = {}
        self.cert_orgs: Dict[str, Dict[str, str]] = {}
        self.families = 0
        self.custom_families = 0
        self.entries: List[Dict[str, Any]] = []   # per la tabella nell'interfaccia
        for e in entries:
            fam = {"name": str(e.get("name") or "?"), "type": str(e.get("type") or "stalkerware"),
                   "source": str(e.get("source") or "official")}
            self.families += 1
            if fam["source"] == "custom":
                self.custom_families += 1
            c2 = e.get("c2") or {}
            self.entries.append({
                "name": fam["name"], "type": fam["type"], "source": fam["source"],
                "aliases": [str(a) for a in (e.get("names") or []) if str(a) != fam["name"]],
                "packages": [str(p) for p in (e.get("packages") or [])],
                "certificates": len(e.get("certificates") or []),
                "domains": [str(d) for d in (c2.get("domains") or [])],
                "websites": [str(w) for w in (e.get("websites") or [])],
            })
            for p in e.get("packages") or []:
                self.packages[str(p).strip()] = fam
            for c in e.get("certificates") or []:
                self.certs[str(c).strip().lower().replace(":", "")] = fam
            for o in e.get("certificate_organizations") or []:
                self.cert_orgs[str(o).strip().lower()] = fam
            c2 = e.get("c2") or {}
            for d in c2.get("domains") or []:
                self.c2_domains[_norm_host(str(d))] = fam
            for ip in (c2.get("ips") or []) + (c2.get("ip") or []):
                self.c2_ips[str(ip).strip()] = fam
            for w in e.get("websites") or []:
                host = _norm_host(urlparse(w if "://" in str(w) else f"http://{w}").hostname or "")
                if host.startswith("www."):
                    host = host[4:]
                if host:
                    self.websites[host] = fam

    def stats(self) -> Dict[str, int]:
        return {"families": self.families, "packages": len(self.packages),
                "certificates": len(self.certs), "domains": len(self.c2_domains),
                "ips": len(self.c2_ips), "websites": len(self.websites)}

    @classmethod
    def load(cls, app_dir: str, custom_text: Optional[str] = None) -> Optional["Indicators"]:
        """Indicatori ufficiali scaricati + quelli personalizzati (file o testo passato)."""
        folder = ioc_dir(app_dir)
        entries: List[Dict[str, Any]] = []
        for name in FILES:
            p = os.path.join(folder, name)
            if os.path.isfile(p):
                entries += _load_yaml(p)
        text = custom_text if custom_text is not None else (
            read_custom(app_dir) if os.path.isfile(custom_path(app_dir)) else "")
        if text.strip():
            try:
                entries += validate_custom(text)
            except ValueError as exc:
                print(f"[!] {CUSTOM_FILE}: {exc} (custom indicators ignored)")
        return cls(entries) if entries else None

    # ------------------------------------------------------------ confronti

    def match_app(self, package: str, certs: List[Dict[str, str]]) -> List[Dict[str, str]]:
        """Corrispondenze forti: nome del pacchetto o certificato di firma."""
        hits: List[Dict[str, str]] = []
        fam = self.packages.get(package or "")
        if fam:
            hits.append({**fam, "kind": "package", "value": package})
        for c in certs or []:
            fam = self.certs.get((c.get("sha1") or "").lower())
            if fam:
                hits.append({**fam, "kind": "certificate", "value": c.get("sha1", "")})
            subject = (c.get("subject") or "").lower()
            for org, fam in self.cert_orgs.items():
                if f"organization: {org}" in subject:
                    hits.append({**fam, "kind": "certificate organization", "value": org})
        return hits

    def _host_hit(self, host: str, table: Dict[str, Dict[str, str]]) -> Optional[str]:
        parts = host.split(".")
        for i in range(len(parts) - 1):
            cand = ".".join(parts[i:])
            if cand in table:
                return cand
        return None

    def match_network(self, urls: List[str], ips: List[str]) -> List[Dict[str, str]]:
        """Server di comando (C2) e siti dei produttori trovati nel codice dell'app."""
        hits: Dict[str, Dict[str, str]] = {}
        for u in urls or []:
            try:
                host = _norm_host(urlparse(u).hostname or "")
            except Exception:
                continue
            if not host:
                continue
            d = self._host_hit(host, self.c2_domains)
            if d:
                hits[d] = {**self.c2_domains[d], "kind": "c2 domain", "value": d}
                continue
            w = self._host_hit(host, self.websites)
            if w and w not in hits:
                hits[w] = {**self.websites[w], "kind": "vendor website", "value": w}
        for ip in ips or []:
            fam = self.c2_ips.get(ip)
            if fam:
                hits[ip] = {**fam, "kind": "c2 ip", "value": ip}
        return list(hits.values())

    def installed(self, packages: Iterable[str]) -> List[Dict[str, str]]:
        """Pacchetti installati sul telefono che compaiono negli indicatori."""
        out = []
        for p in sorted(set(packages)):
            fam = self.packages.get(p)
            if fam:
                out.append({**fam, "kind": "package", "value": p})
        return out
