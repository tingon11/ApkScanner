# ApkScanner — scanner di rischio per app Android.  Copyright (C) 2026 Andrea Cumini <andrea@osintinfo.net>
# SPDX-License-Identifier: GPL-3.0-only
# GNU GPL v3 con termini aggiuntivi (attribuzione dell'autore): vedi LICENSE e NOTICE.
"""Report PDF con la grafica del programma, in versione chiara stampabile.

Stessi elementi dell'interfaccia: riquadri arrotondati con barretta d'accento e
titolo in maiuscolo a carattere fisso, un solo colore d'accento, i tre colori di
rischio, i pallini della scala di pericolosita'. Sfondi chiari (si stampa).
"""

from __future__ import annotations

import os
import re
import time
from typing import Any, Dict, Iterable, List, Optional, Sequence

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_JUSTIFY
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import cm
from reportlab.platypus import (Flowable, Image, SimpleDocTemplate, Spacer, Table,
                                TableStyle)
from reportlab.platypus import Paragraph as _RLParagraph

from i18n import tr, tr_auto
from i18n import upper as _upper


def Paragraph(text, style=None, *args, **kwargs):  # noqa: N802 - sostituisce quello di ReportLab
    """Paragrafo di ReportLab con il testo nella lingua scelta (tr_auto: testo esatto o modello).

    Il report si compone in inglese come l'analisi; qui, all'ultimo momento, si traduce.
    """
    if isinstance(text, str):
        text = tr_auto(text)
    return _RLParagraph(text, style, *args, **kwargs)

import device_checks
import indicators
from urllib.parse import quote

import threat_intel

# ------------------------------------------------------------- palette (stampa)
INK = "#0d1117"
TEXT = "#1f2933"
TEXT_SOFT = "#4a5668"
TEXT_DIM = "#6e7b89"
TEXT_FAINT = "#9aa5b1"
ACCENT = "#7b95dd"
ACCENT_DARK = "#4a63b5"
ACCENT_TINT = "#eef2fb"
CARD_BG = "#f7f9fc"
CARD_BORDER = "#c9d2de"
RULE = "#dfe5ee"
HEAD_BG = "#1c2530"      # testata delle tabelle (navy del tema)
CRIT_RED = "#b42335"
RISK = {
    "HIGH": ("#b42335", "#fbe9ec"),
    "MEDIUM": ("#b45309", "#fff3e0"),
    "LOW": ("#1e7a3c", "#e8f5ec"),
}
URL_LIMIT_PDF = 60    # URL mostrati per app nel PDF (tutti nel JSON)
IP_LIMIT_PDF = 40
RADIUS = 7

# ----------------------------------------------------- criteri "critici"
CRITICAL_PERMS = {
    "android.permission.BIND_ACCESSIBILITY_SERVICE",
    "android.permission.REQUEST_INSTALL_PACKAGES",
    "android.permission.SEND_SMS",
    "android.permission.READ_SMS",
    "android.permission.RECEIVE_SMS",
    "android.permission.SYSTEM_ALERT_WINDOW",
    "android.permission.READ_CALL_LOG",
    "android.permission.PACKAGE_USAGE_STATS",
}
CRITICAL_YARA_KEYWORDS = ("EICAR", "Malware", "Trojan", "Backdoor", "Flubot",
                          "Banker", "Spy", "Ransom", "Stealer", "Dropper")
CRITICAL_YARA_TOKENS = {"rat"}
CRITICAL_SUSPICIOUS = {
    "magisk", "xposed", "frida", "/su/bin/su", "/system/bin/su", "Superuser",
    "DexClassLoader", "ptrace", "LD_PRELOAD",
}


def _esc(s: Any) -> str:
    """Rende un testo sicuro per i Paragraph di reportlab."""
    return str(s).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _short_perm(perm: str) -> str:
    return perm.rsplit(".", 1)[-1]


def is_critical_yara(name: str) -> bool:
    low = name.lower()
    if CRITICAL_YARA_TOKENS & set(re.split(r"[^a-z0-9]+", low)):
        return True
    return any(k.lower() in low for k in CRITICAL_YARA_KEYWORDS)


def is_critical_finding(finding: Any) -> bool:
    """Va nella tabella "Critical Findings": rischio HIGH o un segnale forte."""
    if finding.risk == "HIGH" or finding.flags:
        return True
    vt = finding.vt or {}
    if vt.get("status") == "found" and vt.get("malicious", 0) > 0:
        return True
    if (finding.trust or {}).get("impersonation"):
        return True
    return any(is_critical_yara(y) for y in finding.yara_matches)


def critical_reasons(finding: Any) -> List[str]:
    """Motivi critici di un'app, in ordine di gravita', per metterli in evidenza."""
    reasons: List[str] = list(finding.flags or [])
    if not (finding.trust or {}).get("verified"):
        reasons += [a for a in (finding.active or []) if not a.startswith("Exempt")][:3]
    vt = finding.vt or {}
    if vt.get("status") == "found" and vt.get("malicious", 0) > 0:
        lab = f" ({vt['label']})" if vt.get("label") else ""
        reasons.append(f"VirusTotal: {vt['malicious']}/{vt.get('total', 0)} engines{lab}")
    if (finding.trust or {}).get("impersonation"):
        reasons.append(f"Possible impersonation of {finding.trust.get('claimed')}: not verified")
    if any("EICAR" in y for y in finding.yara_matches):
        reasons.append("EICAR test-malware signature")
    for y in finding.yara_matches:
        if is_critical_yara(y) and "EICAR" not in y:
            reasons.append(f"YARA: {y}")
    crit_perms = [p for p in finding.permissions if p in CRITICAL_PERMS]
    if crit_perms:
        reasons.append("Critical permissions: " + ", ".join(_short_perm(p) for p in crit_perms[:5]))
    crit_susp = [s for s in finding.suspicious_strings if s in CRITICAL_SUSPICIOUS]
    if crit_susp:
        reasons.append("Root/anti-analysis: " + ", ".join(crit_susp[:5]))
    return reasons


# ------------------------------------------------- pallini di pericolosita'
_DANGER_STOPS = (
    (0, (0x1E, 0x9E, 0x4F)), (8, (0x7C, 0xC2, 0x42)), (15, (0xF2, 0xC0, 0x14)),
    (25, (0xF0, 0x8C, 0x00)), (35, (0xE0, 0x3A, 0x2F)), (50, (0xA5, 0x0F, 0x24)),
)


def danger_value(finding: Any) -> float:
    """Punteggio per il colore, tenuto dentro la fascia del livello di rischio."""
    s = float(finding.score)
    if finding.risk == "HIGH":
        return max(s, 35.0)
    if finding.risk == "MEDIUM":
        return min(max(s, 15.0), 34.0)
    return min(s, 14.0)


def danger_hex(value: float) -> str:
    stops = _DANGER_STOPS
    if value <= stops[0][0]:
        rgb = stops[0][1]
    elif value >= stops[-1][0]:
        rgb = stops[-1][1]
    else:
        rgb = stops[-1][1]
        for (v0, c0), (v1, c1) in zip(stops, stops[1:]):
            if v0 <= value <= v1:
                t = (value - v0) / float(v1 - v0)
                rgb = tuple(round(a + (b - a) * t) for a, b in zip(c0, c1))
                break
    return "#%02x%02x%02x" % tuple(rgb)


class RiskDot(Flowable):
    """Pallino pieno disegnato come cerchio: non dipende dai glifi del carattere."""

    def __init__(self, color: str, size: float = 7):
        super().__init__()
        self.color = colors.HexColor(color)
        self.size = size
        self.width = self.height = size

    def wrap(self, avail_width, avail_height):
        return self.size, self.size

    def draw(self):
        r = self.size / 2.0
        self.canv.setFillColor(self.color)
        self.canv.circle(r, r, r, stroke=0, fill=1)


# -------------------------------------------------------------------- font
_FONTS: Dict[str, str] = {}


def pdf_fonts() -> Dict[str, str]:
    """TrueType Unicode (Segoe UI / Arial / DejaVu) e mono (Consolas / Cascadia / DejaVu Mono).

    I font standard del PDF non hanno cirillico, greco, arabo, CJK...
    """
    if _FONTS:
        return _FONTS
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.pdfmetrics import registerFontFamily
    from reportlab.pdfbase.ttfonts import TTFont
    win = os.path.join(os.environ.get("WINDIR", r"C:\Windows"), "Fonts")
    sans = [(os.path.join(win, "segoeui.ttf"), os.path.join(win, "segoeuib.ttf")),
            (os.path.join(win, "arial.ttf"), os.path.join(win, "arialbd.ttf")),
            ("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
             "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf"),
            ("/System/Library/Fonts/Supplemental/Arial.ttf",
             "/System/Library/Fonts/Supplemental/Arial Bold.ttf")]
    mono = [(os.path.join(win, "consola.ttf"), os.path.join(win, "consolab.ttf")),
            (os.path.join(win, "CascadiaMono.ttf"), os.path.join(win, "CascadiaMono.ttf")),
            ("/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
             "/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf"),
            ("/System/Library/Fonts/Menlo.ttc", "/System/Library/Fonts/Menlo.ttc")]
    _FONTS.update(regular="Helvetica", bold="Helvetica-Bold", mono="Courier", mono_bold="Courier-Bold")
    for reg, bold in sans:
        if os.path.isfile(reg) and os.path.isfile(bold):
            try:
                pdfmetrics.registerFont(TTFont("ApkSans", reg))
                pdfmetrics.registerFont(TTFont("ApkSans-Bold", bold))
                registerFontFamily("ApkSans", normal="ApkSans", bold="ApkSans-Bold",
                                   italic="ApkSans", boldItalic="ApkSans-Bold")
                _FONTS.update(regular="ApkSans", bold="ApkSans-Bold")
                break
            except Exception:
                continue
    for reg, bold in mono:
        if os.path.isfile(reg) and os.path.isfile(bold):
            try:
                pdfmetrics.registerFont(TTFont("ApkMono", reg))
                pdfmetrics.registerFont(TTFont("ApkMono-Bold", bold))
                registerFontFamily("ApkMono", normal="ApkMono", bold="ApkMono-Bold",
                                   italic="ApkMono", boldItalic="ApkMono-Bold")
                _FONTS.update(mono="ApkMono", mono_bold="ApkMono-Bold")
                break
            except Exception:
                continue
    return _FONTS


# --------------------------------------------------------------- utilita'

def create_bullet_list(items: List[str], limit: int = 20, highlight=None) -> str:
    """Lista con bullet; gli elementi in `highlight` in rosso grassetto."""
    if not items:
        return tr("None found.")
    hl = highlight or set()
    display_items = items[:limit]
    html_items = []
    for item in display_items:
        safe_item = _esc(tr_auto(item))
        if len(safe_item) > 120:
            safe_item = safe_item[:117] + "..."
        if item in hl:
            html_items.append(f'• <font color="{CRIT_RED}"><b>{safe_item}</b></font>')
        else:
            html_items.append(f"• {safe_item}")
    if len(items) > limit:
        html_items.append(tr("• ... and {p1} more (full list in the JSON report)", p1=len(items) - limit))
    return "<br/>".join(html_items)


def _human_size(n: Any) -> str:
    try:
        v = float(n)
    except Exception:
        return "-"
    for unit in ("B", "KB", "MB"):
        if v < 1024:
            return f"{v:.0f} {unit}" if unit == "B" else f"{v:.1f} {unit}"
        v /= 1024
    return f"{v:.2f} GB"


def _chunks(seq: Sequence[Any], n: int) -> List[Sequence[Any]]:
    return [seq[i:i + n] for i in range(0, len(seq), n)] or [seq]


# =================================================================== report

def scope_text(device: Optional[Dict[str, Any]], n: int) -> str:
    """'12' oppure '12 of 214 (selected in the pre-scan)' / '(app limit)'."""
    scope = (device or {}).get("scope") or {}
    mode = scope.get("mode")
    if mode == "selection":
        return f"{n} of {scope.get('available', '?')} (selected in the pre-scan)"
    if mode == "limit":
        return f"{n} of {scope.get('available', '?')} (app limit {scope.get('limit')})"
    return f"{n}"


class Report:
    """Costruisce il PDF. Un'istanza per report (porta con se' stili e larghezze)."""

    def __init__(self, app_name: str, app_version: str, credits: str, assets_dir: str,
                 dangerous_perms: Iterable[str]):
        self.app_name, self.app_version, self.credits = app_name, app_version, credits
        self.assets_dir = assets_dir
        self.dangerous = set(dangerous_perms)
        f = pdf_fonts()
        self.FN, self.FB, self.FM, self.FMB = f["regular"], f["bold"], f["mono"], f["mono_bold"]
        self.width = A4[0] - 2 * 1.2 * cm   # larghezza utile
        self._styles()

    # ----------------------------------------------------------- stili
    def _styles(self) -> None:
        FN, FB, FM, FMB = self.FN, self.FB, self.FM, self.FMB
        self.s_title = ParagraphStyle("title", fontName=FB, fontSize=19, leading=23, textColor=INK)
        self.s_sub = ParagraphStyle("sub", fontName=FN, fontSize=9.5, leading=12, textColor=TEXT_DIM)
        self.s_card = ParagraphStyle("card", fontName=FMB, fontSize=7.6, leading=10, textColor=TEXT_DIM)
        self.s_sect = ParagraphStyle("sect", fontName=FMB, fontSize=7.4, leading=10, textColor=ACCENT_DARK)
        self.s_body = ParagraphStyle("body", fontName=FN, fontSize=9, leading=12.5, textColor=TEXT,
                                     alignment=TA_JUSTIFY)
        self.s_small = ParagraphStyle("small", fontName=FN, fontSize=8, leading=10.5, textColor=TEXT)
        self.s_note = ParagraphStyle("note", fontName=FN, fontSize=7.8, leading=10, textColor=TEXT_DIM)
        self.s_cell = ParagraphStyle("cell", fontName=FN, fontSize=8, leading=10, textColor=TEXT)
        self.s_cell_name = ParagraphStyle("cellname", fontName=FN, fontSize=7.4, leading=9, textColor=TEXT,
                                          splitLongWords=1)
        self.s_key = ParagraphStyle("key", fontName=FMB, fontSize=7, leading=9.5, textColor=TEXT_DIM)
        self.s_mono = ParagraphStyle("mono", fontName=FM, fontSize=6.6, leading=8.6, textColor=TEXT_SOFT)
        self.s_num = ParagraphStyle("num", fontName=FB, fontSize=22, leading=24, alignment=TA_CENTER)
        self.s_numlab = ParagraphStyle("numlab", fontName=FMB, fontSize=7.2, leading=9, alignment=TA_CENTER)
        self.s_app = ParagraphStyle("app", fontName=FB, fontSize=13, leading=15, textColor=INK)
        self.s_pkg = ParagraphStyle("pkg", fontName=FM, fontSize=7.5, leading=9, textColor=TEXT_DIM)
        self.s_chip = ParagraphStyle("chip", fontName=FMB, fontSize=8, leading=10, alignment=TA_CENTER,
                                     textColor="#ffffff")
        self.s_banner = ParagraphStyle("banner", fontName=FB, fontSize=8.8, leading=12, textColor=TEXT)

    # ------------------------------------------------------- componenti
    def card(self, title: str, rows: List[Any], tint: Optional[str] = None,
             accent: str = ACCENT, pad: float = 9) -> Table:
        """Riquadro arrotondato: barretta d'accento + titolo maiuscolo, poi una riga per blocco."""
        head = Table([[Paragraph("", self.s_card), Paragraph(_upper(_esc(tr_auto(title))), self.s_card)]],
                     colWidths=[3, self.width - 2 * pad - 3], rowHeights=[11])
        head.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (0, 0), colors.HexColor(accent)),
            ("LEFTPADDING", (0, 0), (-1, -1), 0), ("RIGHTPADDING", (0, 0), (-1, -1), 0),
            ("TOPPADDING", (0, 0), (-1, -1), 0), ("BOTTOMPADDING", (0, 0), (-1, -1), 0),
            ("LEFTPADDING", (1, 0), (1, 0), 7), ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ]))
        data = [[head]] + [[r] for r in self._fit_rows(rows, self.width - 2 * pad)]
        t = Table(data, colWidths=[self.width])
        style = [
            ("ROUNDEDCORNERS", [RADIUS] * 4),
            ("BOX", (0, 0), (-1, -1), 0.8, colors.HexColor(CARD_BORDER)),
            ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor(tint or CARD_BG)),
            ("LEFTPADDING", (0, 0), (-1, -1), pad), ("RIGHTPADDING", (0, 0), (-1, -1), pad),
            ("TOPPADDING", (0, 0), (-1, -1), 4), ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ("TOPPADDING", (0, 0), (0, 0), pad - 1), ("BOTTOMPADDING", (0, -1), (0, -1), pad),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ]
        t.setStyle(TableStyle(style))
        return t

    # Una riga di card non puo' spezzarsi tra due pagine: se e' piu' alta di una
    # pagina, reportlab rinuncia (LayoutError). Qui le righe troppo alte vengono
    # divise in piu' righe, usando lo split() di tabelle e paragrafi.
    MAX_ROW_H = 600.0  # punti; la cornice utile della pagina e' circa 720

    def _fit_rows(self, rows: List[Any], inner_w: float) -> List[Any]:
        out: List[Any] = []
        for r in rows:
            if r is None:
                continue
            items = [x for x in r if x is not None] if isinstance(r, (list, tuple)) else [r]
            if items:
                out.extend(self._fit_row(items, inner_w))
        return out

    @staticmethod
    def _height(flow: Any, w: float) -> float:
        try:
            return float(flow.wrap(w, 10 ** 7)[1])
        except Exception:
            return 0.0

    def _fit_row(self, items: List[Any], w: float) -> List[Any]:
        heights = [self._height(it, w) for it in items]
        if sum(heights) <= self.MAX_ROW_H:
            return [items if len(items) > 1 else items[0]]
        head, last = items[:-1], items[-1]
        room = self.MAX_ROW_H - sum(heights[:-1])
        if room < 150:
            # il titolo resta da solo e l'elemento lungo riparte da una riga nuova
            pieces = self._split_flow(last, w, self.MAX_ROW_H)
            return ([head if len(head) > 1 else head[0]] if head else []) + pieces
        pieces = self._split_flow(last, w, room)
        first = head + [pieces[0]]
        return [first if len(first) > 1 else first[0]] + pieces[1:]

    def _split_flow(self, flow: Any, w: float, first_room: float) -> List[Any]:
        """Divide un flowable in pezzi alti al massimo first_room (il primo) e MAX_ROW_H (gli altri)."""
        out: List[Any] = []
        cur, room = flow, first_room
        for _ in range(2000):
            if self._height(cur, w) <= room:
                out.append(cur)
                break
            try:
                parts = cur.split(w, room)
            except Exception:
                parts = []
            if len(parts) < 2 and room < self.MAX_ROW_H:
                room = self.MAX_ROW_H
                try:
                    parts = cur.split(w, room)
                except Exception:
                    parts = []
            if len(parts) < 2:
                out.append(cur)  # non divisibile: si lascia com'e'
                break
            out.append(parts[0])
            cur, room = parts[1], self.MAX_ROW_H
        return out

    def section(self, title: str, *flowables: Any) -> List[List[Any]]:
        """Sottosezione dentro una card: titolino colorato + contenuto.

        Ritorna una lista di RIGHE della card (la prima con il titolo, poi un blocco per
        riga): cosi' una sezione lunga puo' continuare nella pagina successiva, mentre
        una riga sola piu' alta della pagina farebbe fallire l'impaginazione.
        """
        flows = [x for x in flowables if x is not None]
        if not flows:
            return []
        first = [Paragraph(_upper(_esc(tr_auto(title))), self.s_sect), Spacer(1, 2), flows[0]]
        return [first] + [[x] for x in flows[1:]]

    def bullets(self, items: List[str], limit: int, highlight=None) -> List[Paragraph]:
        """Lista a bullet spezzata in piu' paragrafi (ogni riga di card puo' andare a capo pagina)."""
        shown = items[:limit]
        out = [Paragraph(create_bullet_list(list(chunk), limit=len(chunk), highlight=highlight), self.s_small)
               for chunk in _chunks(shown, 28)]
        if len(items) > limit:
            out.append(Paragraph(f"… and {len(items) - limit} more (full list in the JSON report)", self.s_note))
        return out

    def kv(self, rows: List[Any], key_w: float = 3.3 * cm) -> Table:
        data = [[Paragraph(_upper(_esc(tr_auto(k))), self.s_key),
                 v if isinstance(v, Flowable) else Paragraph(_esc(tr_auto(v)), self.s_cell)] for k, v in rows]
        t = Table(data, colWidths=[key_w, self.width - 2 * 9 - key_w])
        t.setStyle(TableStyle([
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING", (0, 0), (-1, -1), 0), ("RIGHTPADDING", (0, 0), (-1, -1), 6),
            ("TOPPADDING", (0, 0), (-1, -1), 1.5), ("BOTTOMPADDING", (0, 0), (-1, -1), 1.5),
            ("LINEBELOW", (0, 0), (-1, -2), 0.3, colors.HexColor(RULE)),
        ]))
        return t

    def grid(self, rows: List[List[Any]], widths: List[float], head_bg: str = HEAD_BG,
             zebra: bool = True, align_center: Iterable[int] = ()) -> Table:
        """Tabella con testata scura (navy) e righe alternate chiare."""
        rows = [[tr_auto(c) if isinstance(c, str) else c for c in row] for row in rows]
        t = Table(rows, colWidths=widths, repeatRows=1)
        style = [
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor(head_bg)),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, 0), self.FMB), ("FONTSIZE", (0, 0), (-1, 0), 7),
            ("FONTNAME", (0, 1), (-1, -1), self.FN), ("FONTSIZE", (0, 1), (-1, -1), 8),
            ("TEXTCOLOR", (0, 1), (-1, -1), colors.HexColor(TEXT)),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ("LINEBELOW", (0, 0), (-1, -1), 0.4, colors.HexColor(RULE)),
            ("TOPPADDING", (0, 0), (-1, -1), 3.5), ("BOTTOMPADDING", (0, 0), (-1, -1), 3.5),
            ("LEFTPADDING", (0, 0), (-1, -1), 5), ("RIGHTPADDING", (0, 0), (-1, -1), 5),
            ("ROUNDEDCORNERS", [4, 4, 0, 0]),
        ]
        if zebra:
            style += [("BACKGROUND", (0, i), (-1, i), colors.white) for i in range(1, len(rows), 2)]
        for c in align_center:
            style.append(("ALIGN", (c, 0), (c, -1), "CENTER"))
        t.setStyle(TableStyle(style))
        return t

    def tile(self, value: Any, label: str, color: str, bg: str, w: float) -> Table:
        t = Table([[Paragraph(f'<font color="{color}">{_esc(value)}</font>', self.s_num)],
                   [Paragraph(f'<font color="{color}">{_upper(_esc(tr_auto(label)))}</font>', self.s_numlab)]],
                  colWidths=[w])
        t.setStyle(TableStyle([
            ("ROUNDEDCORNERS", [6] * 4), ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor(bg)),
            ("TOPPADDING", (0, 0), (0, 0), 9), ("BOTTOMPADDING", (0, -1), (0, -1), 8),
            ("TOPPADDING", (0, 1), (0, 1), 0), ("BOTTOMPADDING", (0, 0), (0, 0), 0),
        ]))
        return t

    def chip(self, text: str, color: str, w: float = 1.75 * cm) -> Table:
        t = Table([[Paragraph(_esc(tr_auto(text)), self.s_chip)]], colWidths=[w], rowHeights=[13])
        t.setStyle(TableStyle([("ROUNDEDCORNERS", [6] * 4),
                               ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor(color)),
                               ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                               ("TOPPADDING", (0, 0), (-1, -1), 0), ("BOTTOMPADDING", (0, 0), (-1, -1), 0)]))
        return t

    def banner(self, text: str, risk: str) -> Table:
        color, bg = RISK.get(risk, RISK["LOW"])
        t = Table([[Paragraph(f'<font color="{color}">{_esc(tr_auto(text))}</font>', self.s_banner)]],
                  colWidths=[self.width - 18])
        t.setStyle(TableStyle([("ROUNDEDCORNERS", [5] * 4),
                               ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor(bg)),
                               ("LEFTPADDING", (0, 0), (-1, -1), 8), ("RIGHTPADDING", (0, 0), (-1, -1), 8),
                               ("TOPPADDING", (0, 0), (-1, -1), 5), ("BOTTOMPADDING", (0, 0), (-1, -1), 5)]))
        return t

    def name_cell(self, name: str, pkg: str, link: str = "") -> Paragraph:
        label = self.href(_esc(name), link) if link else _esc(name)
        return Paragraph(f"{label}<br/><font name='{self.FM}' size='6.3' color='{TEXT_DIM}'>{_esc(pkg)}</font>",
                         self.s_cell_name)

    @staticmethod
    def href(markup: str, target: str) -> str:
        """Collegamento a un altro PDF con un URI RELATIVO ("apps/x.pdf", "../00_summary.pdf"):
        regge lo spostamento della cartella. Niente azione GoToR: Edge e Chrome la ignorano,
        mentre risolvono l'URI relativo rispetto al PDF aperto (come Acrobat e Firefox).
        Il testo e' blu d'accento e sottolineato."""
        markup = tr_auto(markup)          # "open ›", "‹ back to the summary"
        if not target:
            return markup
        t = _esc(quote(target.replace("\\", "/"), safe="/._-"))
        return f'<a href="{t}" color="{ACCENT_DARK}"><u>{markup}</u></a>'

    def _link_of(self, f: Any) -> str:
        return getattr(f, "detail_file", "") or ""

    # ------------------------------------------------------- decorazioni
    def _on_page(self, canvas, doc) -> None:
        w, h = A4
        f = pdf_fonts()
        canvas.saveState()
        # filetto d'accento in alto + intestazione a carattere fisso (come la barra del programma)
        canvas.setFillColor(colors.HexColor(ACCENT))
        canvas.rect(0, h - 0.18 * cm, w, 0.18 * cm, stroke=0, fill=1)
        canvas.setFont(f["mono_bold"], 7)
        canvas.setFillColor(colors.HexColor(TEXT_DIM))
        canvas.drawString(1.2 * cm, h - 1.25 * cm, tr_auto(f"{self.app_name.upper()}  ·  ANDROID APK SECURITY REPORT"))
        canvas.setFont(f["mono"], 7)
        canvas.drawRightString(w - 1.2 * cm, h - 1.25 * cm, self._device_tag[:70])
        canvas.setStrokeColor(colors.HexColor(RULE))
        canvas.setLineWidth(0.5)
        canvas.line(1.2 * cm, h - 1.5 * cm, w - 1.2 * cm, h - 1.5 * cm)
        # piede: crediti (attribuzione) e numero di pagina
        canvas.line(1.2 * cm, 1.55 * cm, w - 1.2 * cm, 1.55 * cm)
        canvas.setFont(f["mono"], 6.5)
        canvas.setFillColor(colors.HexColor(TEXT_FAINT))
        canvas.drawString(1.2 * cm, 1.05 * cm, self.credits)
        canvas.drawRightString(w - 1.2 * cm, 1.05 * cm, f"{tr('PAGE')} {canvas.getPageNumber()}")
        canvas.restoreState()

    # ============================================================ contenuto

    # --- copertina
    def _cover(self, findings, storage, device, device_str) -> List[Any]:
        out: List[Any] = []
        logo = os.path.join(self.assets_dir, "logo_print.png")
        if os.path.isfile(logo):
            try:
                from PIL import Image as PILImage
                with PILImage.open(logo) as im:
                    ratio = im.width / im.height
                out.append(Image(logo, width=34 * ratio, height=34, hAlign="LEFT"))
                out.append(Spacer(1, 6))
            except Exception:
                pass
        out.append(Paragraph("Android APK Security Report", self.s_title))
        out.append(Paragraph(f"Generated {time.strftime('%Y-%m-%d %H:%M:%S')}  ·  {self.app_name} {self.app_version}",
                             self.s_sub))
        out.append(Spacer(1, 10))
        rows = [("Device", device_str or "Unknown")]
        if device.get("serial"):
            rows.append(("Serial", device["serial"]))
        props = device.get("props") or {}
        if props.get("ro.build.fingerprint"):
            rows.append(("Build", Paragraph(_esc(props["ro.build.fingerprint"]), self.s_mono)))
        rows.append(("Apps scanned", tr_auto(scope_text(device, len(findings)))
                     + (tr_auto(f"  +  {len(storage)} APK files in storage") if storage else "")))
        rows.append(("Scan date", time.strftime("%Y-%m-%d %H:%M:%S")))
        out.append(self.card("Device", [self.kv(rows)]))
        out.append(Spacer(1, 8))
        return out

    # --- sommario
    def _summary(self, findings, storage, ioc_info, ti_info) -> List[Any]:
        stats = {"HIGH": 0, "MEDIUM": 0, "LOW": 0}
        for f in findings:
            stats[f.risk] = stats.get(f.risk, 0) + 1
        gap = 8
        tw = (self.width - 18 - 2 * gap) / 3
        tiles = Table([[self.tile(stats["HIGH"], "high risk", *RISK["HIGH"], tw),
                        self.tile(stats["MEDIUM"], "medium risk", *RISK["MEDIUM"], tw),
                        self.tile(stats["LOW"], "low risk", *RISK["LOW"], tw)]],
                      colWidths=[tw + gap, tw + gap, tw])
        tiles.setStyle(TableStyle([("LEFTPADDING", (0, 0), (-1, -1), 0), ("RIGHTPADDING", (0, 0), (-1, -1), 0),
                                   ("RIGHTPADDING", (0, 0), (1, 0), gap),
                                   ("TOPPADDING", (0, 0), (-1, -1), 0), ("BOTTOMPADDING", (0, 0), (-1, -1), 0)]))
        notes: List[str] = [f"Analysis of <b>{len(findings)}</b> installed applications. High-risk apps show "
                            "patterns such as excessive permissions, suspicious code, known malware signatures, "
                            "or verified threat-intelligence matches."]
        scope = (getattr(self, "_device", None) or {}).get("scope") or {}
        if scope.get("mode") in ("selection", "limit"):
            why = ("only the apps selected in the pre-scan" if scope["mode"] == "selection"
                   else f"only the first {scope.get('limit')} apps (app limit)")
            notes.append(f'<font color="{ACCENT_DARK}"><b>Partial scan:</b></font> {why} were analysed, '
                         f'<b>{len(findings)}</b> of {scope.get("available", "?")}. The other apps on the phone '
                         'were not checked.')
        vt_checked = [f for f in findings if f.vt and f.vt.get("status") in ("found", "not_found")]
        if vt_checked:
            flagged = sum(1 for f in vt_checked if f.vt.get("status") == "found" and f.vt.get("malicious", 0) > 0)
            unknown = sum(1 for f in vt_checked if f.vt.get("status") == "not_found")
            ftxt = f'<font color="{CRIT_RED}"><b>{flagged}</b></font>' if flagged else "<b>0</b>"
            notes.append(f"VirusTotal (hash lookup): {len(vt_checked)} apps checked, {ftxt} detected by at least "
                         f"one engine, {unknown} not known to VirusTotal.")
        imp = sum(1 for f in findings if (f.trust or {}).get("impersonation"))
        if imp:
            notes.append(f'<font color="{CRIT_RED}"><b>{imp}</b> app(s) use the name of a well-known company '
                         f'but could not be verified (possible impersonation).</font>')
        side = sum(1 for f in findings if not f.is_system and (f.trust or {}).get("installer_known")
                   and not (f.trust or {}).get("store"))
        if side:
            notes.append(f"{side} app(s) were not installed from an official store (sideloaded).")
        stalker = [f for f in findings + storage if any(h["kind"] in ("package", "certificate",
                                                                      "certificate organization") for h in f.ioc_hits)]
        # stalkerware nota installata sul telefono ma non analizzata (scansione parziale)
        analysed = {f.package for f in findings + storage}
        skipped = [k for k in (getattr(self, "_device", None) or {}).get("known_stalkerware") or []
                   if k.get("package") not in analysed]
        if skipped:
            names = ", ".join(f"{k['package']} ({k.get('name') or '?'})" for k in skipped[:6])
            notes.append(f'<font color="{CRIT_RED}"><b>{len(skipped)}</b> known stalkerware package(s) are '
                         f'installed on the phone but were NOT analysed in this scan: {_esc(names)}. '
                         f'Select them and scan again.</font>')
        if stalker:
            notes.append(f'<font color="{CRIT_RED}"><b>{len(stalker)}</b> app(s) match known stalkerware/watchware '
                         f'indicators.</font>')
        elif skipped:
            pass
        elif ioc_info:
            notes.append(f"No app matches the stalkerware indicators ({ioc_info.get('families', '?')} families, "
                         f"updated {str(ioc_info.get('date', '?'))[:10]}).")
        else:
            notes.append("Stalkerware indicators were not available for this scan (Stalkerware page).")
        ti_apps = [f for f in findings + storage if (f.threat_intel or {}).get("hits")
                   or ((f.threat_intel or {}).get("malwarebazaar") or {}).get("status") == "found"]
        if ti_apps:
            notes.append(f'<font color="{CRIT_RED}"><b>{len(ti_apps)}</b> app(s) match abuse.ch threat intelligence '
                         f'(known malware or malicious infrastructure).</font>')
        elif ti_info and ti_info.get("feeds"):
            notes.append("No app matches the abuse.ch threat-intelligence feeds ("
                         + ", ".join(f"{k}: {v}" for k, v in ti_info["feeds"].items()) + " IOCs).")
        running_bad = [f for f in findings if (f.activity or {}).get("running") and f.risk == "HIGH"]
        if running_bad:
            notes.append(f'<font color="{CRIT_RED}"><b>{len(running_bad)}</b> HIGH-risk app(s) were running during '
                         f'the scan: {", ".join(_esc(f.app_name or f.package) for f in running_bad[:4])}.</font>')
        rows: List[Any] = [tiles, Spacer(1, 4)] + [Paragraph(n, self.s_body) for n in notes]
        return [self.card("Executive summary", rows), Spacer(1, 8)]

    # --- critici
    def _critical(self, findings) -> List[Any]:
        critical = sorted((f for f in findings if is_critical_finding(f)), key=lambda x: x.score, reverse=True)
        if not critical:
            return []
        rows: List[List[Any]] = [["", "Application", "Score", "Why it is critical"]]
        for f in critical[:12]:
            reasons = critical_reasons(f) or ["High overall risk score"]
            rows.append([RiskDot(danger_hex(danger_value(f)), 8),
                         Paragraph(self.href(f'<font color="{CRIT_RED}"><b>{_esc(f.app_name or f.package)}</b></font>',
                                             self._link_of(f)) + "<br/>"
                                   f"<font name='{self.FM}' size='6.3' color='{TEXT_DIM}'>{_esc(f.package)}</font>",
                                   self.s_cell_name),
                         Paragraph(f'<font color="{CRIT_RED}"><b>{f.score}</b></font>', self.s_cell),
                         Paragraph(_esc("; ".join(reasons)), self.s_cell)])
        w = self.width - 18
        t = self.grid(rows, [0.6 * cm, 4.6 * cm, 1.3 * cm, w - 6.5 * cm], head_bg=CRIT_RED, align_center=[0, 2])
        body: List[Any] = [Paragraph(f"<b>{len(critical)}</b> application(s) stand out and should be reviewed first.",
                                     self.s_body), Spacer(1, 4), t]
        if len(critical) > 12:
            body.append(Paragraph(f"… and {len(critical) - 12} more critical app(s).", self.s_note))
        return [self.card("Critical findings", body, tint=RISK["HIGH"][1], accent=CRIT_RED), Spacer(1, 8)]

    # --- stato del telefono
    def _posture(self, device) -> List[Any]:
        checks = device.get("checks") or []
        if not checks:
            return []
        color = {"ok": RISK["LOW"][0], "warn": RISK["MEDIUM"][0], "bad": CRIT_RED, "info": TEXT_SOFT}
        rows: List[List[Any]] = [["", "Check", "Value", "Note"]]
        for c in checks:
            val = _esc(tr_auto(c["value"]))
            if c["status"] in ("warn", "bad"):
                val = f'<font color="{color[c["status"]]}"><b>{val}</b></font>'
            rows.append([RiskDot(danger_hex({"ok": 2, "info": 2, "warn": 24, "bad": 45}[c["status"]]), 8),
                         Paragraph(f"<b>{_esc(tr_auto(c['label']))}</b>", self.s_cell),
                         Paragraph(val, self.s_cell), Paragraph(_esc(c.get("note") or ""), self.s_cell)])
        w = self.width - 18
        t = self.grid(rows, [0.6 * cm, 4.1 * cm, 5.0 * cm, w - 9.7 * cm], align_center=[0])
        t.setStyle(TableStyle([("BACKGROUND", (0, i), (-1, i), colors.HexColor(RISK["HIGH"][1]))
                               for i, c in enumerate(checks, start=1) if c["status"] == "bad"]
                              + [("BACKGROUND", (0, i), (-1, i), colors.HexColor(RISK["MEDIUM"][1]))
                                 for i, c in enumerate(checks, start=1) if c["status"] == "warn"]))
        intro = Paragraph("State of the phone itself, read via ADB: a weak posture lets malware hide more "
                          "easily and makes the per-app checks less reliable.", self.s_note)
        return [self.card("Device security posture", [intro, Spacer(1, 4), t]), Spacer(1, 8)]

    # --- differenze
    def _changes(self, changes) -> List[Any]:
        if not changes or not (changes.get("new") or changes.get("removed") or changes.get("changed")
                               or changes.get("device")):
            return []
        rows: List[List[Any]] = [["", "Change", "Application", "Details"]]
        for it in changes.get("device") or []:
            bad = it.get("status") in ("bad", "warn")
            detail = (f"{_esc(tr_auto(it['old']))} → <b>{_esc(tr_auto(it['new']))}</b>" if it.get("old")
                      else _esc(tr("new: {p1}", p1=tr_auto(it["new"]))))
            rows.append([RiskDot(danger_hex({"bad": 45, "warn": 24}.get(it.get("status"), 2)), 8),
                         Paragraph(f'<font color="{CRIT_RED}"><b>{_esc(tr("PHONE"))}</b></font>' if bad
                                   else f"<b>{_esc(tr('PHONE'))}</b>", self.s_cell),
                         Paragraph(f"<b>{_esc(tr_auto(it['label']))}</b>", self.s_cell),
                         Paragraph(detail, self.s_cell)])
        for it in changes["new"]:
            if not it.get("scanned", True):
                rows.append([RiskDot(danger_hex(24), 8), Paragraph("<b>NEW</b>", self.s_cell),
                             self.name_cell(it["name"], it["package"]),
                             Paragraph("installed since the last scan · <b>not analysed</b> in this scan "
                                       "(not selected)", self.s_cell)])
                continue
            rows.append([RiskDot(danger_hex({"HIGH": 45, "MEDIUM": 24}.get(it["risk"], 2)), 8),
                         Paragraph("<b>NEW</b>", self.s_cell),
                         self.name_cell(it["name"], it["package"], self._links.get(it["package"], "")),
                         Paragraph(_esc(f"{it['risk']} ({it['score']}) · installed {str(it['installed'])[:16]} via {it['via']}"),
                                   self.s_cell)])
        for it in changes["changed"]:
            cert = any("CERTIFICATE" in w for w in it["what"])
            rows.append([RiskDot(danger_hex(45 if cert or it["risk"] == "HIGH" else 24), 8),
                         Paragraph(f'<font color="{CRIT_RED}"><b>CHANGED</b></font>' if cert else "<b>CHANGED</b>",
                                   self.s_cell),
                         self.name_cell(it["name"], it["package"], self._links.get(it["package"], "")),
                         Paragraph(_esc("; ".join(it["what"])), self.s_cell)])
        for it in changes["removed"]:
            rows.append([RiskDot(danger_hex(2), 8), Paragraph("REMOVED", self.s_cell),
                         self.name_cell(it["name"], it["package"]),
                         Paragraph(_esc("uninstalled since the last scan"
                                        + (" · " + tr("was {p1}", p1=tr(it["risk"])) if it.get("risk") else "")),
                                   self.s_cell)])
        w = self.width - 18
        tables = [self.grid([rows[0]] + list(c), [0.6 * cm, 2.1 * cm, 6.2 * cm, w - 8.9 * cm], align_center=[0])
                  for c in _chunks(rows[1:], 22)]
        intro = Paragraph(f"Compared with the previous report of this phone "
                          f"({_esc(changes.get('previous', ''))}, {_esc(changes.get('previous_date', '?'))}).",
                          self.s_note)
        return [self.card("Changes since last scan", [intro, Spacer(1, 4)] + tables), Spacer(1, 8)]

    # --- installate di recente
    def _timeline(self, findings) -> List[Any]:
        dated = [((f.runtime or {}).get("first_install") or "", f) for f in findings
                 if (f.runtime or {}).get("first_install")]
        dated = [(d, f) for d, f in dated if not d.startswith(("1970", "2008", "2009"))]
        if not dated:
            return []
        dated.sort(key=lambda t: t[0], reverse=True)
        rows: List[List[Any]] = [["", "Installed", "Application", "Installed by", "Risk"]]
        for d, f in dated[:15]:
            via = (f.trust or {}).get("store") or f.installer or (f.runtime or {}).get("initiating") or "unknown / sideloaded"
            rows.append([RiskDot(danger_hex(danger_value(f)), 8), d[:16],
                         self.name_cell(f.app_name or f.package, f.package, self._link_of(f)),
                         Paragraph(_esc(via), self.s_cell),
                         Paragraph(f'<font color="{RISK[f.risk][0]}"><b>{tr(f.risk)}</b></font>', self.s_cell)])
        w = self.width - 18
        t = self.grid(rows, [0.6 * cm, 2.8 * cm, 6.6 * cm, w - 12.1 * cm, 2.1 * cm], align_center=[0, 4])
        intro = Paragraph("User apps by installation date (most recent first) with who installed them: an infection "
                          "usually starts with a recently installed, sideloaded app.", self.s_note)
        return [self.card("Recently installed apps", [intro, Spacer(1, 4), t]), Spacer(1, 8)]

    # --- riepilogo: tutte le app, con il link al dettaglio
    def _concerns(self, f: Any) -> str:
        concerns = []
        if f.flags:
            concerns.append(f.flags[0])
        if f.vt and f.vt.get("status") == "found" and f.vt.get("malicious", 0):
            concerns.append(f"VirusTotal {f.vt['malicious']}/{f.vt.get('total', 0)}")
        if (f.trust or {}).get("impersonation"):
            concerns.append("possible impersonation")
        if f.active and not (f.trust or {}).get("verified"):
            concerns.append(f.active[0].split(" (")[0])
        dp = [p for p in f.permissions if p in self.dangerous]
        if dp:
            concerns.append(f"{len(dp)} dangerous perms")
        if f.yara_matches:
            concerns.append(f"{len(f.yara_matches)} YARA hits")
        return ", ".join(tr_auto(c) for c in concerns[:3]) + ("…" if len(concerns) > 3 else "")

    def _all_apps(self, findings: List[Any], title: str, intro: str) -> List[Any]:
        if not findings:
            return []
        rows: List[List[Any]] = [["", "Application", "Risk", "Score", "Installed by", "Key concerns", "Details"]]
        for f in findings:
            trust = f.trust or {}
            if f.source != "installed":
                via = "file in storage"
            elif f.is_system:
                via = "firmware"
            else:
                via = trust.get("store") or f.installer or "unknown / sideloaded"
            if trust.get("verified"):
                via += " (verified)"
            link = self._link_of(f)
            rows.append([RiskDot(danger_hex(danger_value(f)), 8),
                         self.name_cell(f.app_name or f.package, f.package, link),
                         Paragraph(f'<font color="{RISK[f.risk][0]}"><b>{tr(f.risk)}</b></font>', self.s_cell),
                         str(f.score), Paragraph(_esc(via), self.s_cell),
                         Paragraph(_esc(self._concerns(f) or "None"), self.s_cell),
                         Paragraph(self.href("open ›", link) if link else
                                   f'<font color="{TEXT_FAINT}">n/a</font>', self.s_cell)])
        w = self.width - 18
        widths = [0.6 * cm, 5.0 * cm, 1.6 * cm, 1.1 * cm, 2.9 * cm, w - 12.6 * cm, 1.4 * cm]
        tables = [self.grid([rows[0]] + list(c), widths, align_center=[0, 2, 3, 6]) for c in _chunks(rows[1:], 22)]
        legend = Table([[Paragraph("DANGER SCALE", self.s_key), Paragraph("low", self.s_note)]
                        + [RiskDot(danger_hex(v), 8) for v in (0, 8, 15, 25, 35, 50)] + [Paragraph("high", self.s_note)]],
                       colWidths=[2.3 * cm, 0.8 * cm] + [0.45 * cm] * 6 + [1.0 * cm], hAlign="LEFT")
        legend.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "MIDDLE"), ("ALIGN", (2, 0), (-2, 0), "CENTER"),
                                    ("LEFTPADDING", (0, 0), (-1, -1), 2), ("RIGHTPADDING", (0, 0), (-1, -1), 2)]))
        body = [Paragraph(intro, self.s_note), Spacer(1, 4)] + tables + [Spacer(1, 5), legend]
        return [self.card(title, body), Spacer(1, 8)]

    def _folder_card(self, n_details: int, extra_files: List[str]) -> List[Any]:
        lines = ["<b>00_summary.pdf</b> - this summary.",
                 f"<b>apps/</b> - one PDF per application ({n_details} files): full analysis, permissions, network "
                 "indicators, signing certificate and the hashes of every analysed file. Click an app name or "
                 "<i>open ›</i> to open it; every detail page links back here."]
        lines += extra_files
        lines.append("Links are relative: keep the folder structure when copying or archiving the report. If your "
                     "PDF viewer does not follow links between files, open the files from the folder directly.")
        return [self.card("Contents of this report folder", [Paragraph(l, self.s_small) for l in lines]),
                Spacer(1, 8)]

    def build_summary(self, findings: List[Any], device_str: str, pdf_path: str, device: Dict[str, Any],
                      storage: List[Any], ioc_info: Optional[Dict[str, Any]], changes: Optional[Dict[str, Any]],
                      ti_info: Optional[Dict[str, Any]], extra_files: Optional[List[str]] = None) -> None:
        """Riepilogo leggero: rischio e informazioni essenziali di ogni app, con i link ai dettagli."""
        self._device_tag = _upper(tr_auto(device_str or ""))
        self._device = device or {}
        self._links = {f.package: self._link_of(f) for f in findings if self._link_of(f)}
        doc = SimpleDocTemplate(pdf_path, pagesize=A4, leftMargin=1.2 * cm, rightMargin=1.2 * cm,
                                topMargin=1.9 * cm, bottomMargin=1.9 * cm, title=f"{self.app_name} report - summary",
                                author=self.credits)
        story: List[Any] = []
        story += self._cover(findings, storage, device, device_str)
        story += self._summary(findings, storage, ioc_info, ti_info)
        story += self._critical(findings)
        story += self._posture(device)
        story += self._changes(changes)
        story += self._timeline(findings)
        story += self._all_apps(findings, "All applications",
                                "Every analysed app, most dangerous first. The name opens the detail PDF.")
        story += self._all_apps(storage, "APK files found in phone storage",
                                "Packages lying in the phone storage (not installed): leftovers of downloads "
                                "or droppers.")
        story += self._folder_card(sum(1 for f in findings if self._link_of(f)), extra_files or [])
        story += self._components((device or {}).get("components"))
        story += self._method(findings + storage, ioc_info, ti_info)
        doc.build(story, onFirstPage=self._on_page, onLaterPages=self._on_page)

    def build_app(self, f: Any, device_str: str, pdf_path: str, ioc_info: Optional[Dict[str, Any]],
                  ti_info: Optional[Dict[str, Any]], summary_link: str = "../00_summary.pdf",
                  scan_time: str = "", components: Optional[List[Dict[str, str]]] = None) -> None:
        """Dettaglio di una sola app (scritto appena l'app e' analizzata)."""
        self._device_tag = _upper(tr_auto(device_str or ""))
        self._links = {}
        doc = SimpleDocTemplate(pdf_path, pagesize=A4, leftMargin=1.2 * cm, rightMargin=1.2 * cm,
                                topMargin=1.9 * cm, bottomMargin=1.9 * cm,
                                title=f"{f.app_name or f.package} - {self.app_name}", author=self.credits)
        story: List[Any] = []
        logo = os.path.join(self.assets_dir, "logo_print.png")
        if os.path.isfile(logo):
            try:
                from PIL import Image as PILImage
                with PILImage.open(logo) as im:
                    ratio = im.width / im.height
                story.append(Image(logo, width=22 * ratio, height=22, hAlign="LEFT"))
                story.append(Spacer(1, 4))
            except Exception:
                pass
        story.append(Paragraph("Application detail", self.s_title))
        story.append(Paragraph(
            f"{_esc(device_str or 'Unknown device')}  ·  scan {_esc(scan_time or time.strftime('%Y-%m-%d %H:%M'))}"
            f"  ·  {self.href(chr(0x2039) + ' back to the summary', summary_link)}", self.s_sub))
        story.append(Spacer(1, 8))
        story.append(self._app_card(f))
        story.append(Spacer(1, 8))
        story += self._components(components)
        story += self._method([f], ioc_info, ti_info)
        doc.build(story, onFirstPage=self._on_page, onLaterPages=self._on_page)

    # --- tabella riassuntiva

    # --- dettaglio

    def _app_card(self, f) -> Table:
        color, tint = RISK.get(f.risk, RISK["LOW"])
        w = self.width - 18
        # intestazione: pallino, nome + pacchetto, chip del rischio e punteggio
        head = Table([[RiskDot(danger_hex(danger_value(f)), 12),
                       [Paragraph(_esc(f.app_name or f.package), self.s_app), Paragraph(_esc(f.package), self.s_pkg)],
                       [self.chip(f.risk, color), Paragraph(f"<b>{f.score}</b> pts", ParagraphStyle(
                           "pts", parent=self.s_key, alignment=TA_CENTER, textColor=color))]]],
                     colWidths=[0.8 * cm, w - 3.0 * cm, 2.2 * cm])
        head.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "MIDDLE"), ("ALIGN", (2, 0), (2, 0), "CENTER"),
                                  ("LEFTPADDING", (0, 0), (-1, -1), 0), ("RIGHTPADDING", (0, 0), (-1, -1), 4),
                                  ("TOPPADDING", (0, 0), (-1, -1), 2), ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                                  ("LINEBELOW", (0, 0), (-1, 0), 0.6, colors.HexColor(color))]))
        rows: List[Any] = [head]

        if f.risk in ("HIGH", "MEDIUM"):
            reasons = critical_reasons(f)
            label = ("RISK: HIGH — requires immediate attention" if f.risk == "HIGH"
                     else "RISK: MEDIUM — review recommended")
            if reasons:
                label += "  ·  " + "; ".join(reasons)
            rows.append(self.banner(label, f.risk))

        # panoramica
        trust = f.trust or {}
        rt = f.runtime or {}
        caps = f.capabilities or {}
        if f.is_system:
            via = "Firmware (preinstalled)"
        elif trust.get("store"):
            via = trust["store"]
        elif f.installer:
            via = f"{f.installer} (not an official store)"
        elif trust.get("installer_known", True):
            via = "Unknown / sideloaded"
        else:
            via = "Not available"
        if trust.get("verified"):
            verdict = f'<font color="{RISK["LOW"][0]}"><b>VERIFIED</b></font>'
        elif trust.get("impersonation"):
            verdict = f'<font color="{CRIT_RED}"><b>POSSIBLE IMPERSONATION</b></font>'
        else:
            verdict = "<b>Not verified</b>"
        kv: List[Any] = [("Version", f"{f.version_name or 'Unknown'} (code {f.version_code or '?'})")]
        if f.source != "installed":
            kv.append(("Source", Paragraph(_esc(f.source), self.s_small)))
        kv.append(("Installed by", via))
        if rt.get("first_install"):
            upd = rt.get("last_update") or ""
            kv.append(("Installed on", rt["first_install"] + (f"   (updated {upd})" if upd and upd != rt["first_install"] else "")))
        if rt.get("initiating") and rt["initiating"] != f.installer:
            kv.append(("Install started by", rt["initiating"]))
        kv.append(("System app", "Yes" if f.is_system else "No"))
        if caps.get("target_sdk"):
            kv.append(("Target SDK", f"{caps['target_sdk']}" + (f"   (min {caps['min_sdk']})" if caps.get("min_sdk") else "")))
        if f.debug_build is not None:
            kv.append(("Debug build", "Yes" if f.debug_build else "No"))
        kv.append(("Trust", Paragraph(f"{verdict} — {_esc(trust.get('reason', ''))}", self.s_small)))
        kv.append(("SHA-256 (base)", Paragraph(_esc(f.apk_sha256 or ""), self.s_mono)))
        rows.extend(self.section("Overview", self.kv(kv)))

        # indicatori stalkerware
        if f.ioc_hits:
            lines, hl = [], set()
            for h in f.ioc_hits:
                strong = h["kind"] in ("package", "certificate", "certificate organization")
                src = " [custom indicator]" if h.get("source") == "custom" else ""
                txt = f"{h['kind']}: {h['value']}  -  {h['type']} '{h['name']}'{src}"
                lines.append(txt)
                if strong:
                    hl.add(txt)
            rows.extend(self.section("Stalkerware indicators", *self.bullets(lines, 12, hl)))

        # privilegi attivi
        if f.active:
            rows.extend(self.section("Active privileges on this phone",
                                     *self.bullets(f.active, 10, {a for a in f.active if not a.startswith("Exempt")})))

        # uso recente
        last_used = rt.get("last_used") or {}
        if last_used:
            items = sorted(last_used.items(), key=lambda kv_: kv_[1].get("ago_s") or 0)
            lines, hl = [], set()
            for op, v in items[:10]:
                ago = v.get("ago_s")
                txt = f"{v['what']}: {device_checks.human_ago(ago)}"
                if v.get("duration_s"):
                    txt += f" (for {device_checks.human_ago(v['duration_s']).replace(' ago', '')})"
                lines.append(txt)
                if op in ("RECORD_AUDIO", "CAMERA", "FINE_LOCATION", "MONITOR_HIGH_POWER_LOCATION", "READ_SMS",
                          "PROJECT_MEDIA") and ago is not None and ago <= 7 * 86400 and not trust.get("verified"):
                    hl.add(txt)
            rows.extend(self.section("Recent use of sensitive permissions", *self.bullets(lines, 10, hl)))

        # attivita' in background
        act = f.activity or {}
        if act and f.source == "installed":
            lines = []
            if act.get("running"):
                lines.append("Running now: " + ", ".join(act.get("processes") or [f.package])[:120])
            if act.get("services"):
                lines.append(f"{len(act['services'])} active service(s)"
                             + (f", {act['foreground_services']} in foreground" if act.get("foreground_services") else "")
                             + ": " + ", ".join(s.rsplit(".", 1)[-1] for s in act["services"][:4]))
            if act.get("wakeups") or act.get("alarms"):
                lines.append(f"Alarms: {act.get('alarms', 0)} fired, {act.get('wakeups', 0)} woke the device")
            if act.get("jobs"):
                lines.append(f"Scheduled jobs: {act['jobs']}" + (f" ({act['periodic_jobs']} periodic)" if act.get("periodic_jobs") else ""))
            if any(act.get(k) for k in ("rx_bg", "tx_bg", "rx_fg", "tx_fg")):
                lines.append(f"Network: background {_human_size(act.get('rx_bg', 0))} down / {_human_size(act.get('tx_bg', 0))} up"
                             f" · foreground {_human_size(act.get('rx_fg', 0))} down / {_human_size(act.get('tx_fg', 0))} up")
            if lines:
                rows.extend(self.section("Background activity", *self.bullets(
                    lines, 8, {l for l in lines if l.startswith("Running now") and f.risk == "HIGH"})))

        # capacita' dichiarate
        cap_lines: List[str] = []
        for key, text in (("accessibility_services", "Accessibility service"), ("device_admin_receivers", "Device administrator"),
                          ("notification_listeners", "Notification listener"), ("input_methods", "Keyboard (input method)"),
                          ("vpn_services", "VPN service"), ("boot_receivers", "Starts at boot")):
            comps = caps.get(key) or []
            if comps:
                cap_lines.append(f"{text}: {', '.join(c.rsplit('.', 1)[-1] for c in comps[:3])}")
        for r in caps.get("sms_receivers") or []:
            cap_lines.append(f"SMS receiver ({r['action']}, priority {r['priority']}): {r['name'].rsplit('.', 1)[-1]}")
        if caps.get("has_launcher") is False:
            cap_lines.append("No launcher icon")
        if cap_lines:
            hl = {l for l in cap_lines if l.startswith(("Accessibility", "Device admin", "Notification", "Keyboard", "No launcher"))
                  or "priority 999" in l or "priority 2147483647" in l}
            rows.extend(self.section("Declared capabilities (manifest)", *self.bullets(cap_lines, 12, hl)))

        # threat intelligence
        tires = f.threat_intel or {}
        if tires:
            lines, hl = [], set()
            for h in tires.get("hits") or []:
                txt = (f"{h['source']}: {h['kind']} {h['value']} - {h.get('malware') or h.get('threat')} "
                       f"(confidence {h.get('confidence', 0)}" + (f", first seen {h['first_seen']}" if h.get("first_seen") else "") + ")")
                lines.append(txt)
                hl.add(txt)
            mb = tires.get("malwarebazaar") or {}
            if mb.get("status") == "found":
                txt = f"MalwareBazaar: known malware sample ({mb.get('signature') or 'unclassified'}, first seen {mb.get('first_seen', '?')})"
                lines.append(txt)
                hl.add(txt)
            elif mb.get("status") == "not_found":
                lines.append("MalwareBazaar: APK hash not known")
            for a in (tires.get("ages") or [])[:6]:
                if a.get("status") == "unregistered":
                    lines.append(f"Domain {a['domain']}: not registered (dead or future infrastructure)")
                elif a.get("days") is not None:
                    txt = f"Domain {a['domain']}: registered {a['registered']} ({a['days']} days ago)"
                    lines.append(txt)
                    if a["days"] < 30:
                        hl.add(txt)
            if not lines and tires.get("checked_domains"):
                lines.append(f"No match for {len(tires['checked_domains'])} unusual domain(s): "
                             + ", ".join(tires["checked_domains"][:5]))
            if lines:
                rows.extend(self.section("Threat intelligence", *self.bullets(lines, 12, hl)))

        # analisi profonda
        deep = f.deep or {}
        if deep:
            if deep.get("skipped"):
                rows.extend(self.section("Deep code analysis", Paragraph(_esc(f"Skipped: {deep['skipped']}"), self.s_small)))
            else:
                lines, hl = [], set()
                for c in deep.get("chains") or []:
                    lines.append("Chain: " + c["text"])
                    if c.get("strong"):
                        hl.add("Chain: " + c["text"])
                for o in deep.get("overrides") or []:
                    lines.append(f"{o['base']}: " + ", ".join(o["classes"][:3]))
                for u in deep.get("content_uris") or []:
                    lines.append(f"{u['label']} ({u['uri']}): " + ", ".join(u["classes"][:3]))
                for a in sorted(deep.get("apis") or [], key=lambda x: -x["weight"]):
                    tag = "" if a.get("app_count") else " [library code only]"
                    lines.append(f"{a['label']} - {a['method']} ({a['count']} call sites{tag}): " + ", ".join(a["callers"][:3]))
                lines.append(f"{deep.get('classes', 0)} classes analyzed in {deep.get('seconds', 0)} s; "
                             f"reflection call sites: {deep.get('reflection', 0)}")
                rows.extend(self.section("Deep code analysis", *self.bullets(lines, 20, hl)))

        # evasione / esfiltrazione
        extra: List[str] = []
        for e in f.exfil:
            extra.append(f"{e['desc']}: {', '.join(e['examples'][:2])}")
        for p in f.packers:
            extra.append(f"Packer: {p['packer']} ({p['evidence'].rsplit('/', 1)[-1]})")
        for p in f.payloads:
            extra.append(f"Hidden file: {p['desc']} - {p['file'].split('!', 1)[-1]}")
        if f.label_impersonation:
            extra.append(f"Name imitation: {f.label_impersonation}")
        if extra:
            hl = {l for l in extra if l.startswith(("Name imitation", "Hidden file: DEX bytecode disguised",
                                                    "Hidden file: another"))
                  or any(l.startswith(e["desc"]) for e in f.exfil if e["weight"] >= 6)}
            rows.extend(self.section("Evasion and exfiltration indicators", *self.bullets(extra, 12, hl)))

        # VirusTotal
        if f.vt:
            vt = f.vt
            st = vt.get("status")
            parts: List[Any] = []
            if st == "found":
                mal = vt.get("malicious", 0)
                c = CRIT_RED if mal else RISK["LOW"][0]
                line = f'<font color="{c}"><b>{mal}/{vt.get("total", 0)}</b> engines detect this APK as malicious</font>'
                if vt.get("suspicious"):
                    line += f", {vt['suspicious']} as suspicious"
                if vt.get("label"):
                    line += f" · label: <b>{_esc(vt['label'])}</b>"
                if vt.get("cached"):
                    line += " · (cached result)"
                parts.append(Paragraph(line, self.s_small))
                if vt.get("engines"):
                    parts.append(Paragraph(create_bullet_list(vt["engines"], limit=8), self.s_small))
            elif st == "not_found":
                parts.append(Paragraph("This exact file is not known to VirusTotal (never submitted): not a verdict, "
                                       "but unusual for a popular app.", self.s_small))
            else:
                parts.append(Paragraph(_esc(f"Lookup not available: {vt.get('error', st)}"), self.s_small))
            if vt.get("link"):
                parts.append(Paragraph(_esc(vt["link"]), self.s_mono))
            rows.extend(self.section("VirusTotal (hash lookup)", *parts))

        # certificato
        if f.certificates:
            parts = []
            for c in f.certificates:
                parts.append(Paragraph(_esc(c.get("subject", "")), self.s_small))
                parts.append(Paragraph(_esc(f"SHA-256 {c.get('sha256', '')}   ·   SHA-1 {c.get('sha1', '')}"), self.s_mono))
            rows.extend(self.section("Signing certificate", *parts))

        # permessi
        dp = [p for p in f.permissions if p in self.dangerous]
        if dp:
            granted = set(rt.get("granted") or [])
            title = "Dangerous permissions" + (f" ({sum(1 for p in dp if p in granted)} of {len(dp)} granted)" if granted else "")
            shown = [p + ("   [granted]" if p in granted else "") for p in dp]
            hl = {p + ("   [granted]" if p in granted else "") for p in dp if p in CRITICAL_PERMS}
            rows.extend(self.section(title, *self.bullets(shown, 15, hl)))

        # YARA
        if f.yara_matches:
            rows.extend(self.section("Security detections (YARA)",
                                     *self.bullets(f.yara_matches, 10, {y for y in f.yara_matches if is_critical_yara(y)})))

        # pattern
        if f.suspicious_strings:
            rows.extend(self.section("Suspicious code patterns",
                                     *self.bullets(f.suspicious_strings, 20, {s for s in f.suspicious_strings if s in CRITICAL_SUSPICIOUS})))

        # rete
        if f.urls and len(f.urls) > 5:
            hl = {u for u in f.urls if any(h["value"] in u for h in f.ioc_hits)}
            rows.extend(self.section(f"Network connections ({len(f.urls)} URLs)", *self.bullets(f.urls, URL_LIMIT_PDF, hl)))
        ext_ips = [ip for ip in f.ips if not ip.startswith(("127.", "192.168.", "10.", "0.0.0.0"))]
        if ext_ips:
            hl = {ip for ip in ext_ips if any(h["value"] == ip for h in f.ioc_hits)}
            rows.extend(self.section(f"External IP addresses ({len(ext_ips)})", *self.bullets(ext_ips, IP_LIMIT_PDF, hl)))

        # evidenze
        if f.evidence:
            rows.extend(self.section("Risk assessment details", *self.bullets(f.evidence, len(f.evidence))))

        # file e hash
        if f.files:
            n_apk = sum(1 for fl in f.files if fl.get("kind") == "apk")
            parts = []
            for chunk in _chunks(f.files, 14):
                hr: List[List[Any]] = [["File", "Size", "Hash"]]
                for fl in chunk:
                    if fl.get("kind") == "apk":
                        hashes = (f"SHA-256 {fl.get('sha256', '')}<br/>SHA-1&nbsp;&nbsp; {fl.get('sha1', '')}<br/>"
                                  f"MD5&nbsp;&nbsp;&nbsp;&nbsp; {fl.get('md5', '')}")
                        name = f"<b>{_esc(fl.get('name', ''))}</b>"
                    else:
                        hashes = f"SHA-256 {fl.get('sha256', '')}"
                        name = _esc(fl.get("name", ""))
                    hr.append([Paragraph(name, self.s_cell_name), _human_size(fl.get("size")), Paragraph(hashes, self.s_mono)])
                t = self.grid(hr, [5.2 * cm, 1.5 * cm, w - 6.7 * cm], zebra=False)
                t.setStyle(TableStyle([("BACKGROUND", (0, i), (-1, i), colors.HexColor(ACCENT_TINT))
                                       for i, fl in enumerate(chunk, start=1) if fl.get("kind") == "apk"]))
                parts.append(t)
            rows.extend(self.section(f"Analyzed files and hashes ({n_apk} APK, {len(f.files) - n_apk} code files)", *parts))

        return self.card("Application" if f.source == "installed" else "APK file", rows,
                         tint="#ffffff", accent=color)

    # --- indice hash

    # --- metodo e fonti
    def _components(self, components: Optional[List[Dict[str, str]]]) -> List[Any]:
        """Motori e banche dati usati nella scansione: versione/data e stato (usato, saltato, spento)."""
        if not components:
            return []
        label = {"used": ("USED", RISK["LOW"][0]), "skipped": ("SKIPPED", RISK["MEDIUM"][0]),
                 "off": ("OFF", TEXT_FAINT)}
        rows: List[List[Any]] = [["Component", "Version / database", "Status", "Note"]]
        for c in components:
            text, color = label.get(c.get("status", ""), (str(c.get("status", "")).upper(), TEXT_SOFT))
            rows.append([
                Paragraph(f"<b>{_esc(tr_auto(c.get('name', '')))}</b>", self.s_cell),
                Paragraph(_esc(tr_auto(c.get("version") or "-")), self.s_cell),
                Paragraph(f'<font color="{color}"><b>{_esc(tr(text))}</b></font>', self.s_cell),
                Paragraph(_esc(tr_auto(c.get("note") or "")), self.s_cell),
            ])
        w = self.width - 18
        t = self.grid(rows, [4.6 * cm, 6.4 * cm, 1.8 * cm, w - 12.8 * cm])
        intro = Paragraph("Engines, rules and indicator databases used for this scan, with their version or "
                          "download date. Modules that were not downloaded are skipped and marked as such: "
                          "their checks are not part of this report.", self.s_note)
        return [self.card("Engines and databases used", [intro, Spacer(1, 4), t]), Spacer(1, 8)]

    def _method(self, all_findings, ioc_info, ti_info) -> List[Any]:
        lines = [
            f"Report generated by {self.app_name} {self.app_version} ({self.credits}). Static analysis only: the apps "
            "were copied from the phone and examined on the PC without being executed. Risk scores are indicators, "
            "not verdicts: a HIGH result should be verified by hand.",
            "Device checks are read-only ADB queries (settings, dumpsys, appops); nothing on the phone was changed.",
        ]
        if ioc_info:
            n = int(ioc_info.get("custom") or 0)
            # frase composta: ogni pezzo si traduce da solo, poi si uniscono
            lines.append(tr_auto(f"Stalkerware indicators: {ioc_info.get('families', '?')} families ({ioc_info.get('packages', '?')} "
                                 f"packages, {ioc_info.get('certificates', '?')} certificates, {ioc_info.get('domains', '?')} C2 domains)")
                         + (tr_auto(f", of which {n} custom families added by the analyst ({indicators.CUSTOM_FILE})") if n else "")
                         + tr_auto(f". Official database downloaded {str(ioc_info.get('date', '?'))[:10]} from {indicators.SOURCE_URL}. "
                                   f"{indicators.ATTRIBUTION} ({indicators.LICENSE_URL})."))
        if any(f.vt for f in all_findings):
            lines.append("VirusTotal results come from hash lookups of the APK files (SHA-256); no file was uploaded. "
                         "https://www.virustotal.com")
        if any(f.yara_matches for f in all_findings):
            lines.append("YARA detections use the custom rules in yara.conf and, when enabled, rules from YARA-Forge "
                         "(https://github.com/YARAHQ/yara-forge), each under its own license.")
        if ti_info and (ti_info.get("feeds") or any(f.threat_intel for f in all_findings)):
            lines.append(tr_auto(threat_intel.ATTRIBUTION) + (" " + tr("Feeds:") + " " + ", ".join(
                tr_auto(f"{k} ({v} IOCs)") for k, v in (ti_info.get("feeds") or {}).items()) if ti_info.get("feeds") else ""))
        if any(f.deep for f in all_findings):
            lines.append("Deep code analysis reconstructs method calls with androguard (static call graph); callers inside "
                         "well-known libraries are listed but not scored.")
        return [self.card("Method and sources", [Paragraph(_esc(l), self.s_note) for l in lines])]


def render_summary(findings: List[Any], device_str: str, pdf_path: str, *, device: Optional[Dict[str, Any]] = None,
                   storage: Optional[List[Any]] = None, ioc_info: Optional[Dict[str, Any]] = None,
                   changes: Optional[Dict[str, Any]] = None, ti_info: Optional[Dict[str, Any]] = None,
                   extra_files: Optional[List[str]] = None, app_name: str = "ApkScanner", app_version: str = "",
                   credits: str = "", assets_dir: str = "", dangerous_perms: Iterable[str] = ()) -> None:
    """Riepilogo della scansione con i link ai PDF di dettaglio (f.detail_file, relativo)."""
    Report(app_name, app_version, credits, assets_dir, dangerous_perms).build_summary(
        findings, device_str, pdf_path, device or {}, storage or [], ioc_info, changes, ti_info, extra_files)


def render_app(finding: Any, device_str: str, pdf_path: str, *, ioc_info: Optional[Dict[str, Any]] = None,
               ti_info: Optional[Dict[str, Any]] = None, summary_link: str = "../00_summary.pdf",
               scan_time: str = "", app_name: str = "ApkScanner", app_version: str = "", credits: str = "",
               assets_dir: str = "", dangerous_perms: Iterable[str] = (),
               components: Optional[List[Dict[str, str]]] = None) -> None:
    """PDF di dettaglio di una singola app."""
    Report(app_name, app_version, credits, assets_dir, dangerous_perms).build_app(
        finding, device_str, pdf_path, ioc_info, ti_info, summary_link, scan_time, components)
