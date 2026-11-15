# ApkScanner — finestra iniziale: lingua e termini d'uso.  Copyright (C) 2026 Andrea Cumini <andrea@osintinfo.net>
# SPDX-License-Identifier: GPL-3.0-only
"""Finestra bloccante alla prima apertura (stesso schema di DroidSnex).

1. scelta della lingua, se in config.json non ce n'e' ancora una;
2. termini d'uso ed esclusione di responsabilita' (terms.py) nella lingua scelta.
   "Accetto" si attiva solo dopo aver fatto scorrere il testo fino in fondo e salva in config.json
   lingua, versione dei termini e data; "Rifiuto" chiude il programma. Se TERMS_VERSION cambia,
   i termini vengono richiesti di nuovo.

    welcome.run(app, need_language, on_accept, on_reject)   # all'avvio, finestra principale nascosta
    welcome.show_terms(root)                                 # sola lettura, dalla pagina About
"""
from __future__ import annotations

import time
import tkinter as tk

import customtkinter as ctk

import i18n
import scanner_ui as ui
import terms

WIDTH, HEIGHT = 780, 580


class WelcomeWindow(ctk.CTkToplevel):
    def __init__(self, root, need_language: bool, on_accept=None, on_reject=None,
                 read_only: bool = False, version: str = "") -> None:
        super().__init__(root, fg_color=ui.BG)
        self.root = root
        self.on_accept, self.on_reject = on_accept, on_reject
        self.read_only = read_only
        self.lang = i18n.language() or "en"
        self.result: dict = {}
        self.fonts = ui.Fonts()
        self._accept_ready = False
        self._styled = False
        self.title("ApkScanner")
        self.resizable(False, False)
        ui.set_icon(self)
        if read_only:
            self.transient(root)
        self.protocol("WM_DELETE_WINDOW", self._close if read_only else self._reject)
        self.bind("<Escape>", lambda _e: self._close() if read_only else None)

        outer = ctk.CTkFrame(self, fg_color=ui.PANEL, border_width=1, border_color=ui.BORDER, corner_radius=0)
        outer.pack(fill="both", expand=True)
        self.bar = ctk.CTkFrame(outer, fg_color=ui.BG, corner_radius=0, height=40)
        self.bar.pack(fill="x", padx=1, pady=(1, 0))
        self.bar.pack_propagate(False)
        img = ui.logo(18, self)
        if img is not None:
            ctk.CTkLabel(self.bar, text="", image=img).pack(side="left", padx=(14, 8))
        self.bar_title = ctk.CTkLabel(self.bar, text="", font=self.fonts.bold, text_color=ui.TEXT_SOFT, anchor="w")
        self.bar_title.pack(side="left", padx=(0 if img is not None else 14, 0))
        if version:
            ctk.CTkLabel(self.bar, text=f"v{version}", font=self.fonts.tiny,
                         text_color=ui.TEXT_DIM).pack(side="right", padx=14)
        ui.rule(outer, True).pack(fill="x", padx=1)
        self.body = ctk.CTkFrame(outer, fg_color=ui.PANEL, corner_radius=0)
        self.body.pack(fill="both", expand=True, padx=1, pady=(0, 1))

        if need_language and not read_only:
            self._build_language()
        else:
            self._build_terms()
        self._place()
        self.after(60, self._raise)

    # ---------------------------------------------------------------- finestra
    def _place(self) -> None:
        self.update_idletasks()
        s = ui.window_scaling(self) if hasattr(ui, "window_scaling") else 1.0
        sw, sh = self.winfo_screenwidth(), self.winfo_screenheight()
        x = max(0, int((sw - WIDTH * s) // 2))
        y = max(0, int((sh - HEIGHT * s) // 2))
        self.geometry(f"{WIDTH}x{HEIGHT}+{x}+{y}")

    def _style(self) -> None:
        """Senza barra del titolo come la finestra principale (Windows); trascinabile dalla barra."""
        if self._styled:
            return
        self._styled = True
        if ui.make_frameless(self, border_color=ui.BORDER):
            ui.enable_drag(self, self.bar)
            ui.enable_drag(self, self.bar_title)
        else:
            ui.style_titlebar(self)

    def _raise(self, n: int = 0) -> None:
        """CTkToplevel su Windows nasconde e rimostra la finestra: la si porta davanti, modale."""
        if not self.winfo_exists():
            return
        try:
            self.deiconify()
            self.update_idletasks()
            self._style()
            if not self.read_only:
                self.attributes("-topmost", True)
            self.lift()
            self.focus_force()
            self.grab_set()
        except tk.TclError:
            if n < 10:
                self.after(150, lambda: self._raise(n + 1))

    def _clear(self) -> None:
        for w in self.body.winfo_children():
            w.destroy()

    # ---------------------------------------------------------------- passo 1: lingua
    def _build_language(self) -> None:
        self._clear()
        self.bar_title.configure(text="")
        box = ctk.CTkFrame(self.body, fg_color="transparent")
        box.place(relx=0.5, rely=0.5, anchor="center")
        # titolo in piu' lingue: chi apre il programma non ha ancora scelto
        ctk.CTkLabel(box, text="  ·  ".join(terms.labels(c)[3] for c in ("it", "en", "de", "fr")),
                     font=self.fonts.bold, text_color=ui.TEXT).pack(pady=(0, 2))
        ctk.CTkLabel(box, text="  ·  ".join(terms.labels(c)[3] for c in ("es", "nl", "pl", "el", "sq")),
                     font=self.fonts.small, text_color=ui.TEXT_DIM).pack(pady=(0, 20))
        grid = ctk.CTkFrame(box, fg_color="transparent")
        grid.pack()
        for i, (code, name) in enumerate(i18n.LANGUAGES.items()):
            selected = code == self.lang
            ctk.CTkButton(grid, text=name, width=180, height=42, corner_radius=4, font=self.fonts.body,
                          fg_color=ui.ACCENT_BG if selected else ui.NEUTRAL, hover_color=ui.SELECT_BG,
                          text_color=ui.TEXT, border_width=1,
                          border_color=ui.ACCENT_DIM if selected else ui.BORDER_STRONG,
                          command=lambda c=code: self._pick_language(c)).grid(row=i // 3, column=i % 3, padx=6, pady=6)

    def _pick_language(self, code: str) -> None:
        self.lang = code
        i18n.set_language(code)
        self._build_terms()

    # ---------------------------------------------------------------- passo 2: termini
    def _build_terms(self) -> None:
        self._clear()
        title, ok, no, _lang, note = terms.labels(self.lang)
        self.bar_title.configure(text=title)
        ctk.CTkLabel(self.body, text=title.upper(), font=self.fonts.title, text_color=ui.ACCENT,
                     anchor="w").pack(fill="x", padx=20, pady=(16, 6))
        self.text = ctk.CTkTextbox(self.body, fg_color=ui.INPUT, text_color=ui.TEXT, font=self.fonts.body,
                                   wrap="word", border_width=1, border_color=ui.BORDER, corner_radius=4,
                                   scrollbar_button_color=ui.BORDER_STRONG,
                                   scrollbar_button_hover_color=ui.ACCENT_DIM)
        self.text.pack(fill="both", expand=True, padx=20, pady=(0, 10))
        self.text.insert("1.0", terms.text(self.lang))
        self.text.configure(state="disabled")
        row = ctk.CTkFrame(self.body, fg_color="transparent")
        row.pack(fill="x", padx=20, pady=(0, 16))
        if self.read_only:
            ui.button(row, "OK", self._close, primary=True, width=120).pack(side="right")
            ctk.CTkLabel(row, text=f"v{terms.TERMS_VERSION} · {terms.TERMS_DATE}", font=self.fonts.small,
                         text_color=ui.TEXT_DIM).pack(side="left")
            return
        ui.link(row, "‹ " + terms.labels(self.lang)[3], self._build_language).pack(side="left", padx=(0, 12))
        self.note = ctk.CTkLabel(row, text=note, font=self.fonts.small, text_color=ui.TEXT_DIM, anchor="w",
                                 justify="left", wraplength=340)
        self.note.pack(side="left", fill="x", expand=True)
        self.btn_ok = ui.button(row, ok, self._accept, primary=True, width=130)
        self.btn_ok.pack(side="right")
        self.btn_ok.configure(state="disabled")
        ui.button(row, no, self._reject, danger=True, width=130).pack(side="right", padx=(0, 10))
        self._accept_ready = False
        self.after(300, self._watch_scroll)

    def _watch_scroll(self) -> None:
        """"Accetto" si attiva solo quando il testo e' stato fatto scorrere fino in fondo."""
        if not self.winfo_exists() or self._accept_ready:
            return
        try:
            _top, bottom = self.text.yview()
        except tk.TclError:
            return
        if bottom >= 0.999:
            self._accept_ready = True
            self.btn_ok.configure(state="normal")
            self.note.configure(text_color=ui.OK)
            return
        self.after(250, self._watch_scroll)

    def _accept(self) -> None:
        if not self._accept_ready:
            return
        self.result = {"language": self.lang, "terms_accepted": terms.TERMS_VERSION,
                       "terms_accepted_at": time.strftime("%Y-%m-%d %H:%M:%S")}
        self._close()
        if self.on_accept:
            self.on_accept(self.result)

    def _reject(self) -> None:
        self._close()
        if self.on_reject:
            self.on_reject()

    def _close(self) -> None:
        try:
            self.grab_release()
        except tk.TclError:
            pass
        self.destroy()


def needed(cfg: dict) -> tuple:
    """(serve la lingua, servono i termini) secondo config.json."""
    need_lang = not cfg.get("language")
    need_terms = str(cfg.get("terms_accepted") or "") != terms.TERMS_VERSION
    return need_lang, need_lang or need_terms


def run(app, need_language: bool, on_accept, on_reject, version: str = "") -> WelcomeWindow:
    """All'avvio: lingua (se `need_language`) e termini. `on_accept(result)` prosegue, `on_reject` chiude."""
    return WelcomeWindow(app, need_language, on_accept, on_reject, version=version)


def show_terms(root, version: str = "") -> WelcomeWindow:
    """Termini in sola lettura, nella lingua corrente."""
    return WelcomeWindow(root, False, read_only=True, version=version)
