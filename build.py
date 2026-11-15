#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
build.py - crea l'eseguibile di ApkScanner con PyInstaller.

ApkScanner e' open source (GNU GPL v3): l'eseguibile contiene i moduli Python
cosi' come sono nel repository, senza cifratura, offuscamento o controlli
anti-debug. Il risultato va in final_dist/ApkScanner/.

Uso:
    pip install -r requirements-build.txt
    python build.py
"""

import hashlib
import re
import shutil
import subprocess
import sys
from pathlib import Path

# =============================================================================
# CONFIGURAZIONE
# =============================================================================

SOURCE_DIR = Path(__file__).resolve().parent
BUILD_DIR = SOURCE_DIR / "scan_build"
FINAL_DIR = SOURCE_DIR / "final_dist"
ENTRY_POINT = "scan.py"
APP_NAME = "ApkScanner"
ICON_FILE = "apkscanner.ico"   # in assets/

# Cartelle di dati incluse nell'eseguibile e copiate accanto a esso.
# docs/manual/<lingua>/: manuale con le immagini. assets/fonts NON viene incluso:
# la licenza ITF del carattere Panchang non ne permette la ridistribuzione.
DATA_DIRS = ["assets", "docs"]
# Cartelle create vuote: tools/ si riempie con i download (ADB, YARA-Forge, indicatori,
# feed abuse.ch) che per licenza non vanno ridistribuiti; reports/ contiene i dati dei
# telefoni analizzati.
EMPTY_DIRS = ["tools", "reports"]
# File di licenza e termini d'uso accanto all'eseguibile (li apre anche la pagina Info)
LEGAL_FILES = ["LICENSE", "NOTICE", "THIRD_PARTY_LICENSES.md", "TERMS.md"]
LEGAL_DIRS = ["licenses"]
# File dei sorgenti che non fanno parte del programma
SKIP_SOURCES = {"build.py"}

HIDDEN_IMPORTS = [
    "androguard",
    "androguard.core",
    "androguard.core.apk",
    "androguard.core.analysis",
    "androguard.core.analysis.analysis",
    "androguard.misc",
    "yara",
    "requests",
    "customtkinter",
    "darkdetect",
    "tkinter",
    "PIL",
    "PIL._tkinter_finder",
    "reportlab",
    "reportlab.lib",
    "reportlab.lib.pagesizes",
    "reportlab.lib.styles",
    "reportlab.platypus",
    "packaging",
    "yaml",
]

# =============================================================================
# UTILITA'
# =============================================================================


def print_header(text: str) -> None:
    print("\n" + "=" * 76)
    print(f" {text}")
    print("=" * 76)


def run_cmd(cmd, cwd=None) -> None:
    print("$ " + " ".join(str(c) for c in cmd))
    subprocess.run(cmd, cwd=cwd, check=True)


def ensure_clean_dir(path: Path) -> None:
    if path.exists():
        shutil.rmtree(path)
    path.mkdir(parents=True, exist_ok=True)


def check_dependencies() -> bool:
    print_header("VERIFICA DIPENDENZE")
    deps = {
        "PyInstaller": "pyinstaller",
        "yara": "yara-python",
        "androguard": "androguard",
        "requests": "requests",
        "customtkinter": "customtkinter",
        "darkdetect": "darkdetect",
        "reportlab": "reportlab",
        "PIL": "pillow",
        "yaml": "PyYAML",
        "loguru": "loguru",
    }
    ok = True
    for module, package in deps.items():
        try:
            __import__(module)
            print(f"✅ {package}")
        except ImportError:
            print(f"❌ {package} - MANCANTE  (pip install {package})")
            ok = False
    return ok

# =============================================================================
# PREPARAZIONE DEI FILE
# =============================================================================


def copy_sources() -> None:
    print_header("COPIA SORGENTI")
    src, dst = SOURCE_DIR, BUILD_DIR
    ensure_clean_dir(dst)

    for py_file in sorted(src.glob("*.py")):
        if py_file.name in SKIP_SOURCES:
            continue
        shutil.copy2(py_file, dst / py_file.name)
        print(f"✅ Copiato: {py_file.name}")

    icon_src = src / "assets" / ICON_FILE
    if icon_src.exists():
        shutil.copy2(icon_src, dst / ICON_FILE)
        print(f"✅ Copiata icona: {ICON_FILE}")

    for data_dir in DATA_DIRS:
        data_path = src / data_dir
        if data_path.exists():
            shutil.copytree(data_path, dst / data_dir, dirs_exist_ok=True,
                            ignore=shutil.ignore_patterns("temp", "*.zip", "__pycache__", "fonts"))
            print(f"✅ Copiata directory: {data_dir}/")
        else:
            (dst / data_dir).mkdir(exist_ok=True)
            print(f"ℹ️  Creata directory vuota: {data_dir}/")

    prepare_legal(src, dst)


def prepare_legal(src: Path, dst: Path) -> None:
    """Licenze di terze parti (licenses/) e TERMS.md generati al momento, poi copiati con LICENSE e NOTICE."""
    try:
        sys.path.insert(0, str(src / "scripts"))
        import collect_licenses  # type: ignore
        collect_licenses.main(src / "licenses")
    except Exception as e:  # noqa: BLE001
        print(f"⚠️  Licenze di terze parti non raccolte: {e}")
    try:
        sys.path.insert(0, str(src))
        import terms  # type: ignore
        (src / "TERMS.md").write_text(terms.markdown(), encoding="utf-8")
    except Exception as e:  # noqa: BLE001
        print(f"⚠️  TERMS.md non generato: {e}")
    for name in LEGAL_FILES:
        if (src / name).is_file():
            shutil.copy2(src / name, dst / name)
            print(f"✅ Copiato: {name}")
        else:
            print(f"⚠️  Manca {name}")
    for name in LEGAL_DIRS:
        if (src / name).is_dir():
            shutil.copytree(src / name, dst / name, dirs_exist_ok=True)
            print(f"✅ Copiata directory: {name}/")

# =============================================================================
# PYINSTALLER
# =============================================================================


def create_spec() -> Path:
    print_header("CREAZIONE SPEC PYINSTALLER")
    datas = [(d, d) for d in DATA_DIRS if (BUILD_DIR / d).exists()]
    icon_line = f"    icon='{ICON_FILE}',\n" if (BUILD_DIR / ICON_FILE).exists() else ""

    spec = f'''# -*- mode: python ; coding: utf-8 -*-
from PyInstaller.utils.hooks import collect_all, collect_data_files

# androguard legge file di dati propri (es. core/resources/public.xml): senza collect_all
# l'import di androguard.core.apk fallisce dentro l'eseguibile e gli APK non vengono letti.
ag_datas, ag_binaries, ag_hidden = collect_all('androguard')

a = Analysis(
    ['{ENTRY_POINT}'],
    pathex=[],
    binaries=ag_binaries,
    datas={datas!r} + collect_data_files('customtkinter') + ag_datas,
    hiddenimports={HIDDEN_IMPORTS!r} + ag_hidden,
    hookspath=[],
    hooksconfig={{}},
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
)

pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name='{APP_NAME}',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    runtime_tmpdir=None,
    console=False,
    disable_windowed_traceback=False,
{icon_line})
'''
    spec_path = BUILD_DIR / f"{APP_NAME.lower()}.spec"
    spec_path.write_text(spec, encoding="utf-8")
    print(f"✅ Spec creato: {spec_path}")
    return spec_path


def build_exe(spec_path: Path) -> None:
    print_header("COMPILAZIONE CON PYINSTALLER")
    try:
        run_cmd([sys.executable, "-m", "PyInstaller", spec_path.name, "--clean", "--noconfirm"], cwd=BUILD_DIR)
    except subprocess.CalledProcessError as e:
        print(f"\n❌ Build fallita: {e}")
        sys.exit(1)
    print("\n✅ Compilazione completata")

# =============================================================================
# DISTRIBUZIONE
# =============================================================================


def copy_dist_to_final() -> None:
    print_header("PREPARAZIONE DISTRIBUZIONE FINALE")
    dist_dir = BUILD_DIR / "dist"
    candidates = [dist_dir / f"{APP_NAME}.exe", dist_dir / APP_NAME]
    exe = next((p for p in candidates if p.is_file()), None)
    if exe is None:
        print("❌ Nessun eseguibile trovato in", dist_dir)
        sys.exit(1)

    ensure_clean_dir(FINAL_DIR)
    out = FINAL_DIR / APP_NAME
    out.mkdir()
    shutil.copy2(exe, out / exe.name)
    print(f"📄 Eseguibile: {exe.name}")

    for name in LEGAL_FILES:
        if (BUILD_DIR / name).is_file():
            shutil.copy2(BUILD_DIR / name, out / name)
    for name in LEGAL_DIRS + DATA_DIRS:
        if (BUILD_DIR / name).is_dir():
            shutil.copytree(BUILD_DIR / name, out / name)
    for empty in EMPTY_DIRS:
        (out / empty).mkdir(exist_ok=True)

    print(f"\n✅ Distribuzione pronta in: {out}")
    for item in sorted(out.iterdir()):
        print(f"   {'📁' if item.is_dir() else '📄'} {item.name}")

# =============================================================================
# PACCHETTO DI RILASCIO
# =============================================================================


def app_version() -> str:
    src = (SOURCE_DIR / ENTRY_POINT).read_text(encoding="utf-8")
    m = re.search(r"""^APP_VERSION\s*=\s*["']([^"']+)["']""", src, re.M)
    return m.group(1) if m else "0.0.0"


def make_release_zip() -> Path:
    """final_dist/ApkScanner-<versione>-windows-x64.zip piu' il file .sha256 da pubblicare accanto."""
    print_header("PACCHETTO DI RILASCIO")
    out = FINAL_DIR / APP_NAME
    # nessun dato personale nel pacchetto: tools/ e reports/ devono essere vuote
    for empty in EMPTY_DIRS:
        if any((out / empty).iterdir()):
            print(f"❌ {empty}/ non e' vuota: pacchetto non creato")
            sys.exit(1)
    arch = "windows-x64" if sys.platform == "win32" else f"{sys.platform}-x64"
    base = FINAL_DIR / f"{APP_NAME}-{app_version()}-{arch}"
    zip_path = Path(shutil.make_archive(str(base), "zip", root_dir=FINAL_DIR, base_dir=APP_NAME))
    digest = hashlib.sha256(zip_path.read_bytes()).hexdigest()
    sha_path = zip_path.with_name(zip_path.name + ".sha256")
    sha_path.write_text(f"{digest}  {zip_path.name}\n", encoding="utf-8")
    print(f"📦 {zip_path.name}  ({zip_path.stat().st_size / 1048576:.1f} MB)")
    print(f"🔑 SHA-256 {digest}")
    return zip_path


# =============================================================================
# MAIN
# =============================================================================


def main() -> None:
    print_header(f"BUILD {APP_NAME}")
    if not check_dependencies():
        print("\n❌ Dipendenze mancanti: pip install -r requirements-build.txt")
        sys.exit(1)
    copy_sources()
    spec = create_spec()
    build_exe(spec)
    copy_dist_to_final()
    make_release_zip()
    print_header("BUILD COMPLETATA")
    print(f"🚀 Avvio: final_dist/{APP_NAME}/{APP_NAME}.exe")
    print(f"📦 Da pubblicare: final_dist/{APP_NAME}-{app_version()}-*.zip e il file .sha256")
    print("   Le cartelle tools/ e reports/ sono vuote: ADB, regole e feed si scaricano")
    print("   dalla scheda Strumenti del programma.")


if __name__ == "__main__":
    main()
