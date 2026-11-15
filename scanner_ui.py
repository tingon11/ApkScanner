# ApkScanner — scanner di rischio per app Android.  Copyright (C) 2026 Andrea Cumini <andrea@osintinfo.net>
# SPDX-License-Identifier: GPL-3.0-only
# GNU GPL v3 con termini aggiuntivi (attribuzione dell'autore): vedi LICENSE e NOTICE.
#
# Interfaccia nello stile di AndrOsint (tema scuro "Seity"), dello stesso autore.
"""Aspetto dell'interfaccia di ApkScanner: tema scuro, finestra senza barra del
titolo (solo Windows), barra di navigazione laterale, riquadri e tabelle.

Palette, caratteri, tema CustomTkinter, finestra "frameless" e componenti sono
gli stessi di AndrOsint. apply() va chiamata una volta, prima di creare
qualsiasi widget.
"""

from __future__ import annotations

import ctypes
import os
import sys
import tkinter as tk
from pathlib import Path
from tkinter import font as tkfont
from tkinter import ttk
from typing import Callable

import customtkinter as ctk

import i18n
from i18n import tr_auto


# ------------------------------------------------------------------ traduzione
# Etichette, pulsanti, caselle e interruttori traducono da soli il proprio testo
# (tr_auto: testo esatto o modello con segnaposto). Il codice resta in inglese.
def _translating(cls) -> None:
    if getattr(cls, "_apk_i18n", False):
        return
    init, conf = cls.__init__, cls.configure

    def __init__(self, *args, **kw):
        if isinstance(kw.get("text"), str):
            kw["text"] = tr_auto(kw["text"])
        init(self, *args, **kw)

    def configure(self, *args, **kw):
        if isinstance(kw.get("text"), str):
            kw["text"] = tr_auto(kw["text"])
        return conf(self, *args, **kw)

    cls.__init__ = __init__
    cls.configure = configure
    cls._apk_i18n = True


for _cls in (ctk.CTkLabel, ctk.CTkButton, ctk.CTkCheckBox, ctk.CTkSwitch, ctk.CTkRadioButton):
    _translating(_cls)


def release_entry_traces(widget) -> None:
    """Scollega i campi di testo dalle loro variabili prima di distruggerli.

    CTkEntry.destroy() non toglie il trace sulla textvariable: se la variabile
    sopravvive (interfaccia ricostruita per cambiare lingua), il campo distrutto
    riceverebbe ancora le modifiche e Tk segnalerebbe "invalid command name".
    """
    for child in widget.winfo_children():
        release_entry_traces(child)
    if isinstance(widget, ctk.CTkEntry):
        var = getattr(widget, "_textvariable", None)
        name = getattr(widget, "_textvariable_callback_name", "")
        if var is not None and name:
            try:
                var.trace_remove("write", name)
            except tk.TclError:
                pass
            widget._textvariable_callback_name = ""


class TrVar(ctk.StringVar):
    """StringVar che mostra il testo tradotto e ricorda l'originale (per cambiare lingua)."""

    def __init__(self, master=None, value: str = "", name=None) -> None:
        self._src = value
        super().__init__(master, tr_auto(value), name)

    def set(self, value) -> None:
        self._src = value
        super().set(tr_auto(value) if isinstance(value, str) else value)

    def retranslate(self) -> None:
        self.set(self._src)


# --------------------------------------------------------------- percorsi
def app_dir() -> str:
    """Cartella base dell'applicazione (anche per l'eseguibile PyInstaller)."""
    if getattr(sys, "frozen", False):
        return os.path.dirname(sys.executable)
    return os.path.dirname(os.path.abspath(__file__))


ASSETS = Path(app_dir()) / "assets"
LOGO_FILE = ASSETS / "logo.png"
ICON_FILE = ASSETS / "apkscanner.ico"
FONTS_DIR = ASSETS / "fonts"
APP_USER_MODEL_ID = "SeityAI.ApkScanner"

# ------------------------------------------------ logo: carattere Panchang
# La scritta "ApkScanner" e' disegnata con Panchang Semibold (Fontshare), come
# DroidSnex. Se il file del carattere c'e' (assets/fonts, oppure installato in
# Windows) il logo viene disegnato al volo alla risoluzione esatta dello
# schermo, nitido a qualunque zoom di Windows 11; altrimenti si usa logo.png.
LOGO_WHITE = "Apk"
LOGO_ACCENT = "Scanner"
BRAND_FONT_NAMES = ("Panchang-Variable.ttf", "Panchang-Semibold.ttf", "Panchang-Semibold.otf",
                    "Panchang-Bold.ttf", "Panchang-Bold.otf")
BRAND_WEIGHT = b"Semibold"

PAD = 12
GAP = 8

# ------------------------------------------- palette: scuro, essenziale, un accento
BG = "#07090c"
PANEL = "#0d1117"
PANEL_2 = "#121821"
PANEL_3 = "#161d27"
BORDER = "#1c2530"
BORDER_STRONG = "#2a3644"
HOVER = "#18212c"
INPUT = "#0a0e13"
TEXT = "#d5dde6"
TEXT_SOFT = "#aab6c3"
TEXT_DIM = "#6e7b89"
TEXT_FAINT = "#3e4955"
# accento = colore della seconda parte del logo
ACCENT = "#7b95dd"
ACCENT_DIM = "#4a63b5"
ACCENT_BG = "#141c33"
SELECT_BG = "#1d2847"
OK = "#34d399"
WARN = "#fbbf24"
ERR = "#f87171"

# pulsanti pieni: testo chiaro leggibile su tutti
BTN = "#4a63b5"
BTN_HOVER = "#5b75c9"
DANGER = "#b42335"
DANGER_HOVER = "#8f1c2a"
NEUTRAL = "#1f2a36"
NEUTRAL_HOVER = "#2a3746"
BTN_TEXT = "#f1f4fd"
CLOSE_HOVER = "#c42b1c"

# alias usati dal resto del programma

# risk colors per le tabelle dei risultati
RISK_HIGH = ERR
RISK_MEDIUM = WARN
RISK_LOW = OK

# ----------------------------------------------------------------- caratteri
UI_FONTS = ["Segoe UI Variable Text", "Segoe UI", "Inter", "Helvetica Neue", "DejaVu Sans"]
MONO_FONTS = ["Cascadia Mono", "JetBrains Mono", "Consolas", "DejaVu Sans Mono", "Menlo"]
ICON_FONTS = ["Segoe Fluent Icons", "Segoe MDL2 Assets"]
_picked: dict[str, str] = {}


def _pick(key: str, candidates: list[str], fallback: str) -> str:
    if key in _picked:
        return _picked[key]
    root = tk._default_root
    if root is None:
        return fallback  # nessuna finestra ancora: non si memorizza
    try:
        available = {name.lower(): name for name in tkfont.families(root)}
    except tk.TclError:
        return fallback
    _picked[key] = next((available[c.lower()] for c in candidates if c.lower() in available), fallback)
    return _picked[key]


def font_dirs() -> list[Path]:
    """Cartelle dove cercare il carattere del logo: prima quella del programma, poi Windows."""
    dirs = [FONTS_DIR]
    if os.environ.get("LOCALAPPDATA"):
        dirs.append(Path(os.environ["LOCALAPPDATA"]) / "Microsoft" / "Windows" / "Fonts")
    dirs.append(Path(os.environ.get("WINDIR", r"C:\Windows")) / "Fonts")
    dirs += [Path.home() / ".local" / "share" / "fonts", Path("/usr/share/fonts")]
    return dirs


_brand_font_path: "str | None | bool" = False   # False = non ancora cercato


def brand_font_path() -> "str | None":
    """File del carattere Panchang (variabile o Semibold statico); None se non c'e'."""
    global _brand_font_path
    if _brand_font_path is not False:
        return _brand_font_path  # type: ignore[return-value]
    found = None
    for folder in font_dirs():
        if not folder.is_dir():
            continue
        for name in BRAND_FONT_NAMES:
            if (folder / name).is_file():
                found = str(folder / name)
                break
        if found:
            break
        others = sorted(p for p in folder.glob("Panchang*") if p.suffix.lower() in (".ttf", ".otf"))
        if others:
            found = str(others[0])
            break
    _brand_font_path = found
    return found


def register_brand_font() -> bool:
    """Rende Panchang disponibile al solo processo (Windows), senza installarlo nel sistema.

    Serve per scrivere testi nel carattere del logo con Tk (es. titolo in "About").
    """
    path = brand_font_path()
    if not path or not sys.platform.startswith("win"):
        return False
    try:
        FR_PRIVATE = 0x10
        return bool(ctypes.windll.gdi32.AddFontResourceExW(ctypes.c_wchar_p(path), FR_PRIVATE, 0))
    except (AttributeError, OSError):
        return False


def ui_font() -> str:
    return _pick("ui", UI_FONTS, "Segoe UI")


def mono_font() -> str:
    return _pick("mono", MONO_FONTS, "Consolas")


def icon_font() -> str:
    """Carattere delle icone di Windows; stringa vuota se non c'e'."""
    return _pick("icons", ICON_FONTS, "")


class Fonts:
    """Caratteri condivisi: vanno creati dopo la finestra principale."""

    def __init__(self) -> None:
        ui, mono = ui_font(), mono_font()
        self.body = ctk.CTkFont(family=ui, size=12)
        self.small = ctk.CTkFont(family=ui, size=11)
        self.bold = ctk.CTkFont(family=ui, size=12, weight="bold")
        self.title = ctk.CTkFont(family=mono, size=10, weight="bold")   # titoli dei riquadri
        self.page = ctk.CTkFont(family=ui, size=19, weight="bold")      # titolo della pagina
        self.button = ctk.CTkFont(family=ui, size=12, weight="bold")
        self.mono = ctk.CTkFont(family=mono, size=12)
        self.caption = ctk.CTkFont(family=mono, size=9, weight="bold")  # etichette maiuscole
        self.tiny = ctk.CTkFont(family=mono, size=9)

    def icon(self, size: int) -> ctk.CTkFont:
        return ctk.CTkFont(family=icon_font() or mono_font(), size=size)


# --------------------------------------------------------- tema CustomTkinter
_THEME = {
    "CTk": {"fg_color": [BG, BG]},
    "CTkToplevel": {"fg_color": [BG, BG]},
    "CTkFrame": {
        "corner_radius": 4, "border_width": 0,
        "fg_color": [PANEL, PANEL],
        "top_fg_color": [PANEL_2, PANEL_2],
        "border_color": [BORDER, BORDER],
    },
    "CTkButton": {
        "corner_radius": 4, "border_width": 0,
        "fg_color": [BTN, BTN],
        "hover_color": [BTN_HOVER, BTN_HOVER],
        "border_color": [BORDER, BORDER],
        "text_color": [BTN_TEXT, BTN_TEXT],
        "text_color_disabled": [TEXT_FAINT, TEXT_FAINT],
    },
    "CTkLabel": {
        "corner_radius": 0, "fg_color": "transparent",
        "text_color": [TEXT, TEXT],
    },
    "CTkEntry": {
        "corner_radius": 4, "border_width": 1,
        "fg_color": [INPUT, INPUT],
        "border_color": [BORDER, BORDER],
        "text_color": [TEXT, TEXT],
        "placeholder_text_color": [TEXT_FAINT, TEXT_FAINT],
    },
    "CTkCheckBox": {
        "corner_radius": 3, "border_width": 2,
        "fg_color": [ACCENT_DIM, ACCENT_DIM],
        "border_color": [BORDER_STRONG, BORDER_STRONG],
        "hover_color": [BTN_HOVER, BTN_HOVER],
        "checkmark_color": [BTN_TEXT, BTN_TEXT],
        "text_color": [TEXT, TEXT],
        "text_color_disabled": [TEXT_FAINT, TEXT_FAINT],
    },
    "CTkSwitch": {
        "corner_radius": 1000, "border_width": 3, "button_length": 0,
        "fg_color": [BORDER_STRONG, BORDER_STRONG],
        "progress_color": [ACCENT_DIM, ACCENT_DIM],
        "button_color": [TEXT_SOFT, TEXT_SOFT],
        "button_hover_color": ["#ffffff", "#ffffff"],
        "text_color": [TEXT, TEXT],
        "text_color_disabled": [TEXT_FAINT, TEXT_FAINT],
    },
    "CTkProgressBar": {
        "corner_radius": 1000, "border_width": 0,
        "fg_color": [PANEL_3, PANEL_3],
        "progress_color": [ACCENT, ACCENT],
        "border_color": [BORDER, BORDER],
    },
    "CTkOptionMenu": {
        "corner_radius": 4,
        "fg_color": [PANEL_2, PANEL_2],
        "button_color": [PANEL_3, PANEL_3],
        "button_hover_color": [HOVER, HOVER],
        "text_color": [TEXT, TEXT],
        "text_color_disabled": [TEXT_FAINT, TEXT_FAINT],
    },
    "CTkScrollbar": {
        "corner_radius": 1000, "border_spacing": 4, "fg_color": "transparent",
        "button_color": [BORDER, BORDER],
        "button_hover_color": [BORDER_STRONG, BORDER_STRONG],
    },
    "CTkTextbox": {
        "corner_radius": 4, "border_width": 0,
        "fg_color": [INPUT, INPUT],
        "border_color": [BORDER, BORDER],
        "text_color": [TEXT, TEXT],
        "scrollbar_button_color": [BORDER, BORDER],
        "scrollbar_button_hover_color": [BORDER_STRONG, BORDER_STRONG],
    },
    "DropdownMenu": {
        "fg_color": [PANEL_2, PANEL_2],
        "hover_color": [SELECT_BG, SELECT_BG],
        "text_color": [TEXT, TEXT],
    },
}


def _deep_update(target: dict, source: dict) -> None:
    for key, value in source.items():
        if isinstance(value, dict) and isinstance(target.get(key), dict):
            _deep_update(target[key], value)
        else:
            target[key] = value


def apply() -> None:
    """Imposta il tema: va chiamata una volta, prima di creare qualsiasi widget."""
    if sys.platform == "win32":
        # Identita' propria nella barra di Windows: senza, le finestre finiscono
        # sotto python.exe con l'icona di Python.
        try:
            ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(APP_USER_MODEL_ID)
        except (AttributeError, OSError):
            pass
    ctk.set_appearance_mode("dark")
    ctk.set_default_color_theme("blue")  # base, poi sovrascritta
    _deep_update(ctk.ThemeManager.theme, _THEME)
    register_brand_font()


def set_icon(window) -> None:
    """Icona dell'applicazione sulla finestra (e, per la principale, nella barra di Windows)."""
    if not ICON_FILE.is_file():
        return
    try:
        if isinstance(window, ctk.CTk):
            window.iconbitmap(default=str(ICON_FILE))
        window.iconbitmap(str(ICON_FILE))
    except tk.TclError:
        pass


_logo_cache: dict = {}


def _wordmark(height_px: int, first_color: str = "#ffffff"):
    """Scritta bicolore "Apk" + "Scanner" in Panchang, alta `height_px` pixel reali."""
    from PIL import Image, ImageDraw, ImageFont

    path = brand_font_path()
    if not path:
        return None
    size = max(40, height_px * 3)           # si disegna grande e si riduce: bordi puliti
    face = ImageFont.truetype(path, size)
    try:
        face.set_variation_by_name(BRAND_WEIGHT)   # solo per il font variabile
    except (OSError, ValueError, AttributeError):
        pass
    width = int(face.getlength(LOGO_WHITE + LOGO_ACCENT)) + size
    image = Image.new("RGBA", (width, size * 2), (0, 0, 0, 0))
    draw = ImageDraw.Draw(image)
    x = y = size // 2
    draw.text((x, y), LOGO_WHITE, font=face, fill=first_color)
    draw.text((x + face.getlength(LOGO_WHITE), y), LOGO_ACCENT, font=face, fill=ACCENT)
    box = image.getbbox()
    if not box:
        return None
    mark = image.crop(box)
    w = max(1, round(mark.width * height_px / mark.height))
    return mark.resize((w, height_px), Image.LANCZOS)


def logo(height: int, widget=None) -> "ctk.CTkImage | None":
    """Logo alto `height` punti logici; None se non disponibile.

    Con Panchang disponibile il logo e' disegnato alla risoluzione reale dello
    schermo (zoom 100-300% di Windows 11), altrimenti si riduce logo.png.
    """
    scale = 1.0
    try:
        if widget is not None:
            scale = window_scaling(widget.winfo_toplevel())
    except Exception:  # noqa: BLE001
        scale = 1.0
    key = (height, round(scale, 2))
    if key in _logo_cache:
        return _logo_cache[key]
    image = None
    try:
        image = _wordmark(max(8, round(height * max(scale, 1.0) * 2)))
    except Exception:  # noqa: BLE001 - carattere illeggibile: si ripiega sul PNG
        image = None
    if image is None:
        try:
            from PIL import Image

            image = Image.open(LOGO_FILE).convert("RGBA")
        except (OSError, ImportError):
            return None
    width = round(image.width * height / image.height)
    try:
        result = ctk.CTkImage(light_image=image, dark_image=image, size=(width, height))
    except ImportError:
        return None
    _logo_cache[key] = result
    return result


def scaling(widget) -> float:
    return ctk.ScalingTracker.get_widget_scaling(widget)


def window_scaling(window) -> float:
    return ctk.ScalingTracker.get_window_scaling(window) or 1.0


def style_tables(root) -> None:
    """Stile scuro piatto per le tabelle ttk (Treeview), allineato allo zoom dello schermo."""
    style = ttk.Style(root)
    style.theme_use("clam")
    style.configure(
        "Treeview",
        background=PANEL,
        fieldbackground=PANEL,
        foreground=TEXT,
        borderwidth=0,
        relief="flat",
        rowheight=int(27 * scaling(root)),
        font=(ui_font(), 10),
    )
    style.configure(
        "Treeview.Heading",
        background=BG,
        foreground=TEXT_DIM,
        borderwidth=0,
        relief="flat",
        padding=(8, 6),
        font=(mono_font(), 9, "bold"),
    )
    style.map("Treeview.Heading", background=[("active", HOVER)])
    style.map(
        "Treeview",
        background=[("selected", SELECT_BG)],
        foreground=[("selected", "#ffffff")],
    )
    style.layout("Treeview", [("Treeview.treearea", {"sticky": "nswe"})])


# =====================================================================
# Finestra senza barra del titolo (solo Windows)
# =====================================================================

IS_WINDOWS = sys.platform.startswith("win")

WM_NCCALCSIZE = 0x0083
WM_NCLBUTTONDOWN = 0x00A1
GWLP_WNDPROC = -4
HTCAPTION = 2
HTTOP = 12
SM_CYSIZEFRAME = 33
SM_CXPADDEDBORDER = 92
SWP_FLAGS = 0x0001 | 0x0002 | 0x0004 | 0x0010 | 0x0020
DWMWA_BORDER_COLOR = 34
DWMWA_CAPTION_COLOR = 35
DWMWA_TEXT_COLOR = 36
DWMWA_USE_IMMERSIVE_DARK_MODE = 20
DWMWA_WINDOW_CORNER_PREFERENCE = 33
DWMWCP_ROUND = 2
RESIZE_BAND = 5

_hooks: dict = {}

if IS_WINDOWS:
    from ctypes import wintypes

    LRESULT = ctypes.c_ssize_t
    WNDPROC = ctypes.WINFUNCTYPE(LRESULT, wintypes.HWND, wintypes.UINT,
                                 wintypes.WPARAM, wintypes.LPARAM)

    class NCCALCSIZE_PARAMS(ctypes.Structure):
        _fields_ = [("rgrc", wintypes.RECT * 3), ("lppos", ctypes.c_void_p)]

    _user32 = ctypes.windll.user32
    _user32.GetParent.argtypes = [wintypes.HWND]
    _user32.GetParent.restype = wintypes.HWND
    _user32.SetWindowLongPtrW.argtypes = [wintypes.HWND, ctypes.c_int, ctypes.c_void_p]
    _user32.SetWindowLongPtrW.restype = ctypes.c_void_p
    _user32.GetWindowLongPtrW.argtypes = [wintypes.HWND, ctypes.c_int]
    _user32.GetWindowLongPtrW.restype = ctypes.c_void_p
    _user32.CallWindowProcW.argtypes = [ctypes.c_void_p, wintypes.HWND, wintypes.UINT,
                                        wintypes.WPARAM, wintypes.LPARAM]
    _user32.CallWindowProcW.restype = LRESULT
    _user32.PostMessageW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM,
                                     wintypes.LPARAM]
    _user32.IsZoomed.argtypes = [wintypes.HWND]
    _user32.SetWindowPos.argtypes = [wintypes.HWND, wintypes.HWND, ctypes.c_int, ctypes.c_int,
                                     ctypes.c_int, ctypes.c_int, wintypes.UINT]


def _hwnd(root):
    return _user32.GetParent(root.winfo_id()) or root.winfo_id()


def _colorref(color: str):
    rgb = color.lstrip("#")
    return ctypes.c_uint(int(rgb[4:6] + rgb[2:4] + rgb[0:2], 16))  # COLORREF = 0x00BBGGRR


def _dwm_color(hwnd, attribute: int, color: str) -> None:
    try:
        ref = _colorref(color)
        ctypes.windll.dwmapi.DwmSetWindowAttribute(hwnd, attribute, ctypes.byref(ref),
                                                   ctypes.sizeof(ref))
    except (AttributeError, OSError):
        pass  # Windows 10 o precedenti: ignorato


def _dwm_int(hwnd, attribute: int, value: int) -> None:
    try:
        ref = ctypes.c_int(value)
        ctypes.windll.dwmapi.DwmSetWindowAttribute(hwnd, attribute, ctypes.byref(ref),
                                                   ctypes.sizeof(ref))
    except (AttributeError, OSError):
        pass


def win11_frame(window, border_color: "str | None" = None) -> None:
    """Rifiniture di Windows 11: angoli arrotondati, cornice scura, bordo nel colore del tema.

    Su Windows 10 gli attributi sconosciuti vengono ignorati senza errori.
    """
    if not IS_WINDOWS:
        return
    try:
        window.update_idletasks()
        hwnd = _hwnd(window)
    except Exception:  # noqa: BLE001 - finestra gia' distrutta
        return
    _dwm_int(hwnd, DWMWA_USE_IMMERSIVE_DARK_MODE, 1)
    _dwm_int(hwnd, DWMWA_WINDOW_CORNER_PREFERENCE, DWMWCP_ROUND)
    if border_color:
        _dwm_color(hwnd, DWMWA_BORDER_COLOR, border_color)


def style_titlebar(window, caption: str = BG, text: str = TEXT_SOFT, border: str = BORDER) -> None:
    """Finestre secondarie (dialoghi): barra di sistema scura e colorata come il tema (Windows 11)."""
    if not IS_WINDOWS:
        return
    win11_frame(window, border)
    try:
        hwnd = _hwnd(window)
    except Exception:  # noqa: BLE001
        return
    _dwm_color(hwnd, DWMWA_CAPTION_COLOR, caption)
    _dwm_color(hwnd, DWMWA_TEXT_COLOR, text)


def make_frameless(root, border_color: "str | None" = None) -> bool:
    """Rimuove la barra del titolo mantenendo la finestra nativa.

    Restituisce False se non applicabile: in quel caso resta la barra standard.
    """
    if not IS_WINDOWS:
        return False
    try:
        root.update_idletasks()
        hwnd = _hwnd(root)
        if hwnd in _hooks:
            current = _user32.GetWindowLongPtrW(hwnd, GWLP_WNDPROC)
            if current == ctypes.cast(_hooks[hwnd][0], ctypes.c_void_p).value:
                return True
            del _hooks[hwnd]

        def wndproc(handle, msg, wparam, lparam):
            if msg == WM_NCCALCSIZE and wparam:
                params = NCCALCSIZE_PARAMS.from_address(lparam)
                top = params.rgrc[0].top
                result = _user32.CallWindowProcW(old, handle, msg, wparam, lparam)
                if result == 0:
                    params.rgrc[0].top = top
                    if _user32.IsZoomed(handle):
                        params.rgrc[0].top += (_user32.GetSystemMetrics(SM_CYSIZEFRAME)
                                               + _user32.GetSystemMetrics(SM_CXPADDEDBORDER))
                return result
            return _user32.CallWindowProcW(old, handle, msg, wparam, lparam)

        callback = WNDPROC(wndproc)
        old = _user32.SetWindowLongPtrW(hwnd, GWLP_WNDPROC, ctypes.cast(callback, ctypes.c_void_p))
        if not old:
            return False
        _hooks[hwnd] = (callback, old)
        _dwm_int(hwnd, DWMWA_USE_IMMERSIVE_DARK_MODE, 1)
        _dwm_int(hwnd, DWMWA_WINDOW_CORNER_PREFERENCE, DWMWCP_ROUND)  # angoli Windows 11
        if border_color:
            _dwm_color(hwnd, DWMWA_BORDER_COLOR, border_color)
        _user32.SetWindowPos(hwnd, None, 0, 0, 0, 0, SWP_FLAGS)
        return True
    except Exception:  # noqa: BLE001 - qualunque intoppo: resta la barra standard
        return False


def enable_drag(root, widget) -> None:
    """Il widget si comporta come una barra del titolo: trascina, doppio clic massimizza."""
    if not IS_WINDOWS:
        return

    def at_top_edge(event) -> bool:
        return root.state() != "zoomed" and event.y_root - root.winfo_rooty() < RESIZE_BAND

    def on_motion(event) -> None:
        try:
            event.widget.configure(cursor="sb_v_double_arrow" if at_top_edge(event) else "")
        except Exception:  # noqa: BLE001
            pass

    def on_press(event) -> None:
        hit = HTTOP if at_top_edge(event) else HTCAPTION
        point = ((event.y_root & 0xFFFF) << 16) | (event.x_root & 0xFFFF)
        _user32.ReleaseCapture()
        _user32.PostMessageW(_hwnd(root), WM_NCLBUTTONDOWN, hit, point)

    def on_double(event) -> None:
        if not at_top_edge(event):
            toggle_maximize(root)

    widget.bind("<Motion>", on_motion, add=True)
    widget.bind("<ButtonPress-1>", on_press, add=True)
    widget.bind("<Double-Button-1>", on_double, add=True)


def toggle_maximize(root) -> None:
    root.state("normal" if root.state() == "zoomed" else "zoomed")


# =====================================================================
# Componenti riusati dalle pagine
# =====================================================================

class Card(ctk.CTkFrame):
    """Riquadro bordato con titolo in maiuscolo; il contenuto va dentro `body`."""

    def __init__(self, parent, title: str, fonts: Fonts, translate: bool = True) -> None:
        super().__init__(parent, fg_color=PANEL, border_width=1,
                         border_color=BORDER, corner_radius=4)
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(1, weight=1)

        head = ctk.CTkFrame(self, fg_color="transparent", corner_radius=0)
        head.grid(row=0, column=0, sticky="ew", padx=PAD, pady=(PAD - 2, 0))
        # barretta d'accento accanto al titolo
        self._accent_bar = ctk.CTkFrame(head, fg_color=ACCENT, width=2, height=11, corner_radius=0)
        self._accent_bar.pack(side="left", padx=(0, 7))
        self._title_label = ctk.CTkLabel(head, text=i18n.upper(tr_auto(title) if translate else title),
                                         font=fonts.title,
                                         text_color=TEXT_DIM, anchor="w", height=14)
        self._title_label.pack(side="left", fill="x")

        self.body = ctk.CTkFrame(self, fg_color="transparent", corner_radius=0)
        self.body.grid(row=1, column=0, sticky="nsew", padx=PAD, pady=(GAP, PAD))


    def set_alert(self, color: "str | None") -> None:
        """Evidenzia il riquadro (bordo, barretta e titolo nel colore dato); None lo riporta normale."""
        self.configure(border_color=color or BORDER, border_width=2 if color else 1)
        self._accent_bar.configure(fg_color=color or ACCENT)
        self._title_label.configure(text_color=color or TEXT_DIM)


def button(parent, text: str, command, primary: bool = False, width: int = 0,
           danger: bool = False, **kwargs) -> ctk.CTkButton:
    """Pulsante principale (accento), secondario (neutro) o distruttivo (bordo rosso)."""
    if danger:
        kwargs.setdefault("fg_color", "transparent")
        kwargs.setdefault("hover_color", HOVER)
        kwargs.setdefault("border_width", 1)
        kwargs.setdefault("border_color", ERR)
        kwargs.setdefault("text_color", ERR)
    elif not primary:
        kwargs.setdefault("fg_color", NEUTRAL)
        kwargs.setdefault("hover_color", NEUTRAL_HOVER)
        kwargs.setdefault("text_color", TEXT)
    kwargs.setdefault("font", (ui_font(), 12, "bold"))
    kwargs.setdefault("height", 30)
    if width:
        kwargs["width"] = width
    return ctk.CTkButton(parent, text=text, command=command, **kwargs)


def link(parent, text: str, command) -> ctk.CTkButton:
    """Pulsante dall'aspetto di collegamento, per aprire un sito."""
    return ctk.CTkButton(
        parent, text=text, command=command, height=26, width=0,
        fg_color="transparent", hover_color=HOVER, text_color=ACCENT,
        font=(ui_font(), 12, "bold"),
    )


def note(parent, text: str, fonts: Fonts, wraplength: int = 0) -> ctk.CTkLabel:
    """Testo esplicativo attenuato."""
    return ctk.CTkLabel(
        parent, text=text, font=fonts.small, text_color=TEXT_DIM,
        anchor="w", justify="left", wraplength=wraplength,
    )


def caption(parent, text: str, fonts: Fonts) -> ctk.CTkLabel:
    """Etichetta di sezione in maiuscolo, attenuata (come il titolo della barra laterale)."""
    return ctk.CTkLabel(parent, text=i18n.upper(tr_auto(text)), anchor="w", font=fonts.caption,
                        text_color=TEXT_FAINT)


def rule(parent, horizontal: bool) -> ctk.CTkFrame:
    """Filetto di separazione da un pixel."""
    size = {"height": 1} if horizontal else {"width": 1}
    return ctk.CTkFrame(parent, fg_color=BORDER, corner_radius=0, **size)


class TabBar(ctk.CTkFrame):
    """Schede orizzontali con l'aspetto della navigazione: scheda attiva su fondo d'accento
    con barretta sotto, le altre attenuate. `items`: lista di (chiave, etichetta)."""

    def __init__(self, parent, fonts: Fonts, items: list, on_select: Callable[[str], None]) -> None:
        super().__init__(parent, fg_color="transparent", corner_radius=0)
        self._fonts = fonts
        self._on_select = on_select
        self._tabs: dict = {}
        self.current = ""
        for key, label in items:
            box = ctk.CTkFrame(self, fg_color="transparent", corner_radius=4, width=10, height=34)
            box.pack(side="left", padx=(0, 2))
            inner = ctk.CTkFrame(box, fg_color="transparent", corner_radius=0, width=10, height=10)
            inner.pack(fill="both", expand=True, padx=12, pady=(5, 0))
            text = ctk.CTkLabel(inner, text=label, font=fonts.body, text_color=TEXT_DIM, height=22)
            text.pack(side="left")
            count = ctk.CTkLabel(inner, text="", font=fonts.title, text_color=TEXT_FAINT, height=22)
            count.pack(side="left", padx=(6, 0))
            bar = ctk.CTkFrame(box, fg_color="transparent", width=1, height=2, corner_radius=0)
            bar.pack(fill="x", side="bottom")
            self._tabs[key] = {"box": box, "text": text, "count": count, "bar": bar, "hover": False}
            for w in (box, inner, text, count):
                w.bind("<Button-1>", lambda _e, k=key: self._on_select(k))
                w.bind("<Enter>", lambda _e, k=key: self._hover(k, True))
                w.bind("<Leave>", lambda _e, k=key: self._hover(k, False))
                w.configure(cursor="hand2")

    def select(self, key: str) -> None:
        previous, self.current = self.current, key
        if previous in self._tabs:
            self._paint(previous)
        self._paint(key)

    def set_count(self, key: str, value, color: "str | None" = None) -> None:
        self._tabs[key]["count"].configure(text=str(value), text_color=color or TEXT_FAINT)

    def _hover(self, key: str, on: bool) -> None:
        self._tabs[key]["hover"] = on
        self._paint(key)

    def _paint(self, key: str) -> None:
        tab = self._tabs[key]
        if key == self.current:
            tab["box"].configure(fg_color=ACCENT_BG)
            tab["bar"].configure(fg_color=ACCENT)
            tab["text"].configure(text_color=TEXT, font=self._fonts.bold)
        else:
            tab["box"].configure(fg_color=HOVER if tab["hover"] else "transparent")
            tab["bar"].configure(fg_color="transparent")
            tab["text"].configure(text_color=TEXT_SOFT if tab["hover"] else TEXT_DIM,
                                  font=self._fonts.body)


def dialog(root, title: str, text: str, fonts: Fonts, ok_text: str = "OK",
           on_ok: "Callable[[], None] | None" = None, cancel_text: str = "",
           danger: bool = False) -> ctk.CTkToplevel:
    """Finestra di messaggio / conferma nel tema del programma (modale), al posto di messagebox.

    Con `cancel_text` vuoto e' un semplice avviso con un solo pulsante.
    """
    title = tr_auto(title)
    win = ctk.CTkToplevel(root)
    win.title(title)
    win.resizable(False, False)
    win.transient(root)
    set_icon(win)
    box = ctk.CTkFrame(win, fg_color=PANEL, border_width=1, border_color=BORDER, corner_radius=4)
    box.pack(fill="both", expand=True, padx=10, pady=10)
    ctk.CTkLabel(box, text=i18n.upper(title), font=fonts.title, text_color=ERR if danger else TEXT_DIM,
                 anchor="w").pack(fill="x", padx=18, pady=(16, 6))
    ctk.CTkLabel(box, text=text, font=fonts.body, text_color=TEXT, justify="left", anchor="w",
                 wraplength=400).pack(fill="x", padx=18, pady=(0, 16))
    row = ctk.CTkFrame(box, fg_color="transparent")
    row.pack(fill="x", padx=18, pady=(0, 16))

    def close() -> None:
        try:
            win.grab_release()
        except tk.TclError:
            pass
        win.destroy()

    def ok() -> None:
        close()
        if on_ok:
            on_ok()

    button(row, ok_text, ok, danger=danger, primary=not danger).pack(side="right")
    if cancel_text:
        button(row, cancel_text, close).pack(side="right", padx=(0, 8))
    win.protocol("WM_DELETE_WINDOW", close)
    win.bind("<Escape>", lambda _e: close())
    win.bind("<Return>", lambda _e: ok())
    win.update_idletasks()
    w, h = win.winfo_reqwidth(), win.winfo_reqheight()
    x = root.winfo_rootx() + (root.winfo_width() - w) // 2
    y = root.winfo_rooty() + (root.winfo_height() - h) // 3
    win.geometry(f"+{max(x, 0)}+{max(y, 0)}")
    style_titlebar(win)
    win.after(50, lambda: (win.lift(), win.focus_force(), win.grab_set()) if win.winfo_exists() else None)
    return win


class Table(ctk.CTkFrame):
    """Tabella ttk con barra di scorrimento e colori del tema.

    `columns` e' una lista di (chiave, titolo, larghezza, si_allarga). `tags`
    associa un nome di riga a un colore del testo.
    """

    def __init__(self, parent, columns: list, selectmode: str = "browse",
                 tags: "dict[str, str] | None" = None, rows: int = 10,
                 show: str = "headings") -> None:
        super().__init__(parent, fg_color=PANEL, border_width=1,
                         border_color=BORDER, corner_radius=4)
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(0, weight=1)
        scale = scaling(self)
        self._columns = [(key, int(width * scale), stretch) for key, _t, width, stretch in columns]
        self._min_width = int(40 * scale)
        self._fitted_width = 0

        # `rows` e' solo l'altezza richiesta: con sticky nsew la tabella cresce con la finestra
        self.tree = ttk.Treeview(
            self, columns=[c[0] for c in columns], show=show, selectmode=selectmode,
            height=rows,
        )
        # colonna iniziale "#0" (solo con show="tree headings"): ospita un'icona per riga
        self._tree_width = int(38 * scale) if "tree" in show else 0
        if self._tree_width:
            self.tree.column("#0", width=self._tree_width, minwidth=self._tree_width,
                             stretch=False, anchor="center")
        for key, title, _width, _stretch in columns:
            self.tree.heading(key, text=i18n.upper(tr_auto(title)), anchor="w")
        for key, width, _stretch in self._columns:
            self.tree.column(key, width=width, minwidth=self._min_width, anchor="w", stretch=False)
        self.tree.grid(row=0, column=0, sticky="nsew", padx=(1, 0), pady=1)
        self.tree.bind("<Configure>", self._fit, add="+")

        bar = ctk.CTkScrollbar(self, command=self.tree.yview)
        bar.grid(row=0, column=1, sticky="ns", padx=(0, 1), pady=1)
        self.tree.configure(yscrollcommand=bar.set)

        for name, color in (tags or {}).items():
            self.tree.tag_configure(name, foreground=color)

    def _fit(self, event) -> None:
        if event.width == self._fitted_width or event.width < 50:
            return
        self._fitted_width = event.width
        fixed = self._tree_width + sum(width for _key, width, stretch in self._columns if not stretch)
        flexible = sum(width for _key, width, stretch in self._columns if stretch)
        if flexible <= 0:
            return
        factor = max(0.0, event.width - fixed) / flexible
        for key, width, stretch in self._columns:
            if stretch:
                self.tree.column(key, width=max(self._min_width, int(width * factor)))

    def clear(self) -> None:
        self.tree.delete(*self.tree.get_children())


def check_image(size: int, checked: bool):
    """Casella di spunta disegnata (come quelle di customtkinter) per le righe ttk."""
    from PIL import Image, ImageDraw, ImageTk
    ss = 4
    s = size * ss
    img = Image.new("RGBA", (s, s), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    pad = int(s * 0.08)
    box = (pad, pad, s - pad - 1, s - pad - 1)
    radius = int(s * 0.2)
    if checked:
        d.rounded_rectangle(box, radius=radius, fill=ACCENT)
        d.line([(s * 0.28, s * 0.52), (s * 0.44, s * 0.67), (s * 0.73, s * 0.35)],
               fill="#ffffff", width=max(1, int(s * 0.11)), joint="curve")
    else:
        d.rounded_rectangle(box, radius=radius, outline=TEXT_DIM, width=max(1, int(s * 0.08)))
    return ImageTk.PhotoImage(img.resize((size, size), Image.LANCZOS))


class CheckTable(Table):
    """Tabella con una casella di spunta per riga.

    Clic su una riga (o Spazio sulla riga attiva) la spunta o la toglie; clic sulla
    casella dell'intestazione spunta o toglie tutte le righe visibili. Le spunte stanno
    in `checked` (insieme di iid) e sopravvivono a clear(): si possono filtrare le righe
    senza perdere la selezione.
    """

    def __init__(self, parent, columns: list, tags: "dict[str, str] | None" = None,
                 rows: int = 10, on_change: "Callable[[], None] | None" = None) -> None:
        super().__init__(parent, columns, selectmode="browse", tags=tags, rows=rows,
                         show="tree headings")
        self.checked: set = set()
        self._on_change = on_change
        size = int(16 * scaling(self))
        self._img_on = check_image(size, True)
        self._img_off = check_image(size, False)
        self.tree.heading("#0", image=self._img_off, command=self.toggle_visible)
        self.tree.bind("<Button-1>", self._click, add="+")
        self.tree.bind("<space>", self._space, add="+")

    def insert(self, iid: str, values: tuple, checked: bool = False, tags: tuple = ()) -> None:
        if checked:
            self.checked.add(iid)
        else:
            self.checked.discard(iid)
        self.tree.insert("", "end", iid=iid, values=values, tags=tags,
                         image=self._img_on if checked else self._img_off)

    def visible(self) -> list:
        return list(self.tree.get_children())

    def set_checked(self, iids, value: bool) -> None:
        for iid in iids:
            if value:
                self.checked.add(iid)
            else:
                self.checked.discard(iid)
            if self.tree.exists(iid):
                self.tree.item(iid, image=self._img_on if value else self._img_off)
        self._changed()

    def toggle(self, iid: str) -> None:
        self.set_checked([iid], iid not in self.checked)

    def toggle_visible(self) -> None:
        rows = self.visible()
        self.set_checked(rows, not all(r in self.checked for r in rows))

    def sync_header(self) -> None:
        """Casella dell'intestazione spuntata se lo sono tutte le righe visibili."""
        rows = self.visible()
        full = bool(rows) and all(r in self.checked for r in rows)
        self.tree.heading("#0", image=self._img_on if full else self._img_off)

    def _changed(self) -> None:
        self.sync_header()
        if self._on_change:
            self._on_change()

    def _click(self, event) -> None:
        if self.tree.identify_region(event.x, event.y) not in ("cell", "tree"):
            return
        iid = self.tree.identify_row(event.y)
        if iid:
            self.toggle(iid)

    def _space(self, _event) -> str:
        iid = self.tree.focus()
        if iid:
            self.toggle(iid)
        return "break"


# =====================================================================
# Guscio: barra di navigazione laterale e pulsanti finestra
# =====================================================================

GLYPH_MENU = ""
GLYPH_REFRESH = ""
GLYPH_MINIMIZE = ""
GLYPH_MAXIMIZE = ""
GLYPH_RESTORE = ""
GLYPH_CLOSE = ""


class NavRail(ctk.CTkFrame):
    """Voci di navigazione verticali, in una barra che si comprime sulle finestre strette."""

    OPEN = 200
    CLOSED = 58

    def __init__(self, master, fonts: Fonts, items: list, on_select: Callable[[str], None],
                 title: str = "MODULES") -> None:
        super().__init__(master, fg_color=PANEL, corner_radius=0, width=self.OPEN)
        self._fonts = fonts
        self._on_select = on_select
        self._rows: dict = {}
        self._status: dict = {}      # chiave -> (colore, testo): stato di banche dati / regole
        self._labels = {key: label for key, label, _glyph in items}
        self._current = ""
        self._has_icons = bool(icon_font())
        self._tip = None
        self.collapsed = False
        self.user_choice = None

        self.grid_propagate(False)
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(1, weight=1)

        self._title = ctk.CTkLabel(self, text=title, anchor="w", font=fonts.caption,
                                   text_color=TEXT_FAINT)
        self._title.grid(row=0, column=0, sticky="ew", padx=20, pady=(16, 8))

        self._list = ctk.CTkFrame(self, fg_color="transparent", corner_radius=0)
        self._list.grid(row=1, column=0, sticky="nsew")
        self._list.grid_columnconfigure(0, weight=1)
        for index, (key, label, glyph) in enumerate(items):
            self._add_row(index, key, label, glyph)

        ctk.CTkButton(
            self, text=GLYPH_MENU if self._has_icons else "≡", width=34, height=30,
            corner_radius=4, fg_color="transparent", hover_color=HOVER,
            text_color=TEXT_DIM, font=fonts.icon(13), command=self._toggle,
        ).grid(row=2, column=0, sticky="w", padx=12, pady=12)

    def _add_row(self, index: int, key: str, label: str, glyph: str) -> None:
        row = ctk.CTkFrame(self._list, fg_color="transparent", corner_radius=4, height=38)
        row.grid(row=index, column=0, sticky="ew", padx=8, pady=1)
        row.grid_propagate(False)
        row.grid_columnconfigure(2, weight=1)
        row.grid_rowconfigure(0, weight=1)
        bar = ctk.CTkFrame(row, fg_color="transparent", width=3, corner_radius=2)
        bar.grid(row=0, column=0, sticky="ns", pady=8)
        icon = ctk.CTkLabel(
            row, text=glyph if self._has_icons else label[:2].upper(), width=36,
            font=self._fonts.icon(15) if self._has_icons else self._fonts.caption,
            text_color=TEXT_DIM,
        )
        icon.grid(row=0, column=1, padx=(6, 2))
        text = ctk.CTkLabel(row, text=label, anchor="w", font=self._fonts.body,
                            text_color=TEXT_DIM)
        text.grid(row=0, column=2, sticky="ew", padx=(4, 2))
        dot = ctk.CTkLabel(row, text="", width=14, font=(mono_font(), 10), text_color=TEXT_FAINT)
        dot.grid(row=0, column=3, padx=(0, 10))
        self._rows[key] = {"row": row, "bar": bar, "icon": icon, "label": text, "dot": dot,
                           "hover": False}
        for widget in (row, icon, text, dot):
            widget.bind("<Button-1>", lambda _e, k=key: self._on_select(k))
            widget.bind("<Enter>", lambda _e, k=key: self._hover(k, True))
            widget.bind("<Leave>", lambda _e, k=key: self._hover(k, False))
            widget.configure(cursor="hand2")

    def select(self, key: str) -> None:
        previous, self._current = self._current, key
        self._hide_tip()
        if previous in self._rows:
            self._paint(previous)
        self._paint(key)

    def _hover(self, key: str, on: bool) -> None:
        item = self._rows[key]
        item["hover"] = on
        self._paint(key)
        if on and self.collapsed:
            self._show_tip(key, item["row"])
        else:
            self._hide_tip()

    def set_status(self, key: str, color: "str | None", text: str = "") -> None:
        """Colora la voce secondo lo stato di cio' che governa (verde aggiornato, giallo
        vecchio, rosso non scaricato) con un pallino accanto. None toglie lo stato."""
        if key not in self._rows:
            return
        if color:
            self._status[key] = (color, text)
        else:
            self._status.pop(key, None)
        self._rows[key]["dot"].configure(text="●" if color else "", text_color=color or TEXT_FAINT)
        self._paint(key)

    def _paint(self, key: str) -> None:
        item = self._rows[key]
        status = self._status.get(key, (None, ""))[0]
        if key == self._current:
            item["row"].configure(fg_color=ACCENT_BG)
            item["bar"].configure(fg_color=ACCENT)
            item["icon"].configure(text_color=status or ACCENT)
            item["label"].configure(text_color=TEXT, font=self._fonts.bold)
        else:
            soft = TEXT_SOFT if item["hover"] else TEXT_DIM
            item["row"].configure(fg_color=HOVER if item["hover"] else "transparent")
            item["bar"].configure(fg_color="transparent")
            item["icon"].configure(text_color=status or soft)
            item["label"].configure(text_color=status or soft, font=self._fonts.body)

    def _show_tip(self, key: str, anchor) -> None:
        self._hide_tip()
        try:
            tip = ctk.CTkToplevel(self)
            tip.overrideredirect(True)
            tip.attributes("-topmost", True)
            tip.configure(fg_color=BORDER)
            ctk.CTkLabel(
                tip, text=f"  {tr_auto(self._labels[key])}"
                          + (f"  ·  {tr_auto(self._status[key][1])}" if self._status.get(key, (0, ""))[1] else "")
                          + "  ", font=self._fonts.bold, text_color=TEXT,
                fg_color=PANEL_2, corner_radius=0, height=26,
            ).pack(padx=1, pady=1)
            x = anchor.winfo_rootx() + anchor.winfo_width() + 8
            y = anchor.winfo_rooty() + (anchor.winfo_height() - 28) // 2
            tip.geometry(f"+{x}+{y}")
            self._tip = tip
        except tk.TclError:
            self._tip = None

    def _hide_tip(self) -> None:
        tip, self._tip = self._tip, None
        if tip is not None:
            try:
                tip.destroy()
            except tk.TclError:
                pass

    def _toggle(self) -> None:
        self.user_choice = not self.collapsed
        self.set_collapsed(self.user_choice)

    def set_collapsed(self, collapsed: bool) -> None:
        if collapsed == self.collapsed:
            return
        self.collapsed = collapsed
        self.configure(width=self.CLOSED if collapsed else self.OPEN)
        for item in self._rows.values():
            if collapsed:
                item["label"].grid_remove()
                item["dot"].grid_remove()
            else:
                item["label"].grid()
                item["dot"].grid()
        if collapsed:
            self._title.grid_remove()
        else:
            self._title.grid()


def window_buttons(root, master, on_close: Callable[[], None]) -> ctk.CTkFrame:
    """Riduci / massimizza / chiudi, disegnati nell'intestazione (finestra senza barra)."""
    family = icon_font()
    glyphs = (GLYPH_MINIMIZE, GLYPH_MAXIMIZE, GLYPH_CLOSE) if family else ("—", "□", "✕")
    restore = GLYPH_RESTORE if family else "❐"
    font = ctk.CTkFont(family=family or ui_font(), size=10 if family else 13)
    box = ctk.CTkFrame(master, fg_color="transparent", corner_radius=0)
    buttons = []
    for glyph, command, hover in (
        (glyphs[0], root.iconify, HOVER),
        (glyphs[1], lambda: toggle_maximize(root), HOVER),
        (glyphs[2], on_close, CLOSE_HOVER),
    ):
        item = ctk.CTkButton(
            box, text=glyph, command=command, width=46, height=34, corner_radius=0,
            fg_color="transparent", hover_color=hover, text_color=TEXT_DIM, font=font,
        )
        item.pack(side="left")
        buttons.append(item)

    def sync(event=None) -> None:
        if event is not None and event.widget is not root:
            return
        try:
            glyph = restore if root.state() == "zoomed" else glyphs[1]
            if buttons[1].winfo_exists() and buttons[1].cget("text") != glyph:
                buttons[1].configure(text=glyph)
        except tk.TclError:
            pass

    root.bind("<Configure>", sync, add="+")
    sync()
    return box
