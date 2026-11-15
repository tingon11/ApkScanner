#!/usr/bin/env python3
# ApkScanner — raccolta delle licenze di terze parti.  Copyright (C) 2026 Andrea Cumini <andrea@osintinfo.net>
# SPDX-License-Identifier: GPL-3.0-only
"""Copia in licenses/ i testi di licenza di tutto cio' che finisce nell'eseguibile.

Parte dalle dipendenze dirette (requirements.txt), segue ricorsivamente quelle indirette
installate (androguard ne porta molte) e per ognuna copia i file di licenza dal suo
.dist-info (LICENSE*, COPYING*, NOTICE*, AUTHORS*, licenses/...). Aggiunge le licenze di
CPython e Tcl/Tk (incorporati da PyInstaller) e scrive licenses/INDEX.md con nome, versione
e licenza dichiarata di ogni pacchetto. Lo chiama build.py; si puo' lanciare anche a mano:

    python scripts/collect_licenses.py            # -> ./licenses
"""
from __future__ import annotations

import re
import shutil
import sys
from importlib import metadata
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "licenses"
# nessun pacchetto in piu' nell'eseguibile oltre a requirements.txt
BUILD_RUNTIME: list[str] = []
LICENSE_NAMES = re.compile(r"(^|/)(licen[cs]e|copying|notice|authors|copyright)[^/]*$", re.I)


def _norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def direct_requirements() -> list[str]:
    names = []
    req = ROOT / "requirements.txt"
    for line in req.read_text(encoding="utf-8").splitlines():
        line = line.split("#", 1)[0].strip()
        if line:
            names.append(re.split(r"[<>=!~;\[ ]", line, 1)[0])
    return names + BUILD_RUNTIME


def _requires(dist: metadata.Distribution) -> list[str]:
    out = []
    for r in dist.requires or []:
        if "extra ==" in r:                       # dipendenze facoltative: non installate di norma
            continue
        if ";" in r:                              # marcatori di piattaforma (es. sys_platform == "win32")
            try:
                from packaging.requirements import Requirement
                if not Requirement(r).marker.evaluate():
                    continue
            except Exception:  # noqa: BLE001 - senza packaging si include
                pass
        out.append(re.split(r"[<>=!~;\[ (]", r.strip(), 1)[0])
    return out


def closure(names: list[str]) -> dict[str, metadata.Distribution]:
    seen: dict[str, metadata.Distribution] = {}
    todo = list(names)
    while todo:
        n = _norm(todo.pop())
        if n in seen:
            continue
        try:
            dist = metadata.distribution(n)
        except metadata.PackageNotFoundError:
            continue                                # non installato (es. solo per altri sistemi)
        seen[n] = dist
        todo.extend(_requires(dist))
    return seen


def declared_license(dist: metadata.Distribution) -> str:
    md = dist.metadata
    expr = md.get("License-Expression")
    if expr:
        return expr
    lic = (md.get("License") or "").strip()
    if lic and len(lic) < 80 and "\n" not in lic:
        return lic
    classifiers = [c.split("::")[-1].strip() for c in md.get_all("Classifier") or []
                   if c.startswith("License ::")]
    return ", ".join(classifiers) or (lic.splitlines()[0][:80] if lic else "see files")


def copy_dist(dist: metadata.Distribution, dest: Path) -> int:
    n = 0
    for f in dist.files or []:
        p = str(f).replace("\\", "/")
        if ".dist-info/" not in p and ".egg-info/" not in p:
            continue
        if not LICENSE_NAMES.search(p) and "/licenses/" not in p.lower():
            continue
        src = Path(dist.locate_file(f))
        if src.is_file():
            dest.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dest / src.name)
            n += 1
    lic = dist.metadata.get("License") or ""
    if not n and len(lic) > 200:                   # testo completo solo nei metadati
        dest.mkdir(parents=True, exist_ok=True)
        (dest / "LICENSE").write_text(lic, encoding="utf-8")
        n = 1
    return n


def copy_python_and_tk(out: Path) -> list[tuple[str, str, str]]:
    rows = []
    base = Path(sys.base_prefix)
    for cand in (base / "LICENSE.txt", base / "LICENSE", base / "lib" / f"python{sys.version_info.major}."
                 f"{sys.version_info.minor}" / "LICENSE.txt"):
        if cand.is_file():
            (out / "CPython").mkdir(parents=True, exist_ok=True)
            shutil.copy2(cand, out / "CPython" / "LICENSE.txt")
            rows.append(("CPython", sys.version.split()[0], "PSF-2.0"))
            break
    for cand in sorted(base.glob("tcl/tcl8*/license.terms")) + sorted(base.glob("lib/tcl8*/license.terms")):
        (out / "Tcl-Tk").mkdir(parents=True, exist_ok=True)
        shutil.copy2(cand, out / "Tcl-Tk" / "license.terms")
        rows.append(("Tcl/Tk", cand.parent.name.replace("tcl", ""), "TCL (BSD-style)"))
        break
    return rows


def main(out: Path = OUT) -> int:
    if out.exists():
        shutil.rmtree(out)
    out.mkdir(parents=True)
    rows = copy_python_and_tk(out)
    missing = []
    for key, dist in sorted(closure(direct_requirements()).items()):
        name = dist.metadata.get("Name") or key
        if copy_dist(dist, out / name) == 0:
            missing.append(name)
        rows.append((name, dist.version, declared_license(dist)))
    lines = ["# Third-party licenses bundled with ApkScanner", "",
             "Generated by `scripts/collect_licenses.py` from the packages installed when the executable was "
             "built. Each folder holds the license files shipped by that package. See also "
             "`THIRD_PARTY_LICENSES.md` for the data and tools downloaded at runtime (not bundled).", "",
             "| Component | Version | License |", "|---|---|---|"]
    lines += [f"| {n} | {v} | {l} |" for n, v, l in rows]
    if missing:
        lines += ["", "No license file found in the package metadata for: " + ", ".join(missing) +
                  ". Their license is the one declared above (see the project page on PyPI)."]
    (out / "INDEX.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"licenses/: {len(rows)} components" + (f", without files: {', '.join(missing)}" if missing else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main(Path(sys.argv[1]) if len(sys.argv) > 1 else OUT))
