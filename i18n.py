"""Traduzioni dell'interfaccia e dei report (stesso schema di DroidSnex).

I testi nel codice sono in inglese e passano da tr() o tr_auto():

    tr("Save")                              -> "Salva" in italiano
    tr("Language: {p1}", p1="Deutsch")      -> segnaposto con str.format
    tr_auto("Found 27 installed packages")  -> "Trovati 27 pacchetti installati"

tr_auto() serve per i testi gia' composti (righe di log, evidenze dell'analisi,
etichette create con f-string): cerca il testo esatto, poi i modelli con segnaposto
("Found {p1} installed packages") e traduce anche i valori inseriti (per esempio
un'evidenza dentro una riga di log).

Le traduzioni stanno in i18n_strings.py (una riga per testo, una colonna per lingua).
Se un testo non e' tradotto resta in inglese. L'analisi lavora sempre in inglese
(controlli, scan.json, export IOC): si traduce solo quello che si mostra.
"""
from __future__ import annotations

import re
from typing import Dict, List, Optional, Tuple

try:
    from i18n_strings import ORDER, STRINGS
except Exception:  # noqa: BLE001 - senza tabella il programma resta in inglese
    ORDER: Tuple[str, ...] = ()
    STRINGS: Dict[str, Tuple[str, ...]] = {}

LANGUAGES = {
    "en": "English", "it": "Italiano", "de": "Deutsch", "fr": "Français", "es": "Español",
    "nl": "Nederlands", "pl": "Polski", "el": "Ελληνικά", "sq": "Shqip",
}
_current = "en"
_cache: Dict[str, str] = {}
_templates: Optional[List[Tuple[str, "re.Pattern[str]", List[str]]]] = None

# simboli in testa a una riga (indentazione, avvisi, punti elenco, stato tipo [BAD]): restano com'erano
_LEAD = re.compile(r"^[\s⚠️•›‹✓·]*(?:\[[A-Z]{2,8}\]\s+)?")
# separatori usati per comporre i testi: se il testo intero non e' noto si traducono i pezzi
_SEPARATORS = ("  ·  ", " · ", "; ", ": ", " — ", " - ")
_MAX_DEPTH = 3
# parentesi in coda: punteggio "(+6, max +12)" o un dettaglio "(assets/x.png)"
_SCORE_TAIL = re.compile(r"^(.*?)(\s\([^()]*\))$", re.S)


def _register_bare_keys() -> None:
    """Le chiavi che iniziano con simboli (⚠️, rientri...) si cercano anche senza:
    tr_auto toglie quei simboli prima di cercare e li rimette dopo."""
    for key, row in list(STRINGS.items()):
        lead = _LEAD.match(key).group(0)
        bare = key[len(lead):]
        if lead and bare.strip() and bare not in STRINGS:
            STRINGS[bare] = tuple(t[len(_LEAD.match(t).group(0)):] for t in row)


_register_bare_keys()


def set_language(code: str) -> None:
    global _current
    _current = code if code in LANGUAGES else "en"
    _cache.clear()


def language() -> str:
    return _current


def system_language() -> str:
    """Lingua dell'interfaccia di Windows, se e' tra quelle disponibili (altrimenti inglese)."""
    try:
        import ctypes
        primary = ctypes.windll.kernel32.GetUserDefaultUILanguage() & 0x3FF  # type: ignore[attr-defined]
        code = {0x09: "en", 0x10: "it", 0x07: "de", 0x0C: "fr", 0x0A: "es", 0x13: "nl",
                0x15: "pl", 0x08: "el", 0x1C: "sq"}.get(primary)
        if code:
            return code
    except Exception:  # noqa: BLE001 - non Windows
        pass
    try:
        import locale
        loc = (locale.getlocale()[0] or "").lower()
        for code in LANGUAGES:
            if loc.startswith(code):
                return code
    except Exception:  # noqa: BLE001
        pass
    return "en"


def upper(text: str) -> str:
    """Maiuscolo per titoli ed etichette: in greco senza accenti (tonos), come si scrive."""
    up = (text or "").upper()
    if _current == "el":
        import unicodedata
        up = unicodedata.normalize("NFC", unicodedata.normalize("NFD", up).replace("́", ""))
    return up


def _row(text: str) -> Optional[str]:
    row = STRINGS.get(text)
    if not row or _current not in ORDER:
        return None
    t = row[ORDER.index(_current)]
    return t or None


def tr(text: str, **kw) -> str:
    """Traduzione di un testo scritto nel codice (con eventuali segnaposto)."""
    if _current != "en":
        t = _row(text)
        if t:
            text = t
    if kw:
        try:
            return text.format(**kw)
        except (KeyError, IndexError, ValueError):
            return text
    return text


# ------------------------------------------------------------ testi composti

def _build_templates() -> List[Tuple[str, "re.Pattern[str]", List[str]]]:
    """Modelli con segnaposto, dal piu' specifico (piu' testo fisso) al piu' generico."""
    out = []
    for key in STRINGS:
        if "{p" not in key:
            continue
        parts = re.split(r"(\{p\d+\})", key)
        rx, seen, literals = "", set(), []
        for part in parts:
            m = re.fullmatch(r"\{(p\d+)\}", part)
            if m:
                name = m.group(1)
                rx += f"(?P={name})" if name in seen else f"(?P<{name}>[^\\n]+?)"
                seen.add(name)
            elif part:
                lit = part.replace("{{", "{").replace("}}", "}")
                rx += re.escape(lit)
                literals.append(lit)
        fixed = "".join(literals)
        if len(re.findall(r"[^\W\d_]", fixed)) < 4:      # troppo generico: lo gestiscono i separatori
            continue
        try:
            out.append((key, re.compile(rx, re.S), [lit for lit in literals if len(lit.strip()) >= 2]))
        except re.error:
            continue
    out.sort(key=lambda t: -sum(len(lit) for lit in t[2]))
    return out


def _translate_core(core: str, depth: int) -> str:
    t = _row(core)
    if t is not None:
        return t
    global _templates
    if _templates is None:
        _templates = _build_templates()
    if len(core) <= 2000:
        for key, rx, literals in _templates:
            if not all(lit in core for lit in literals):    # filtro veloce prima del regex
                continue
            m = rx.fullmatch(core)
            if not m:
                continue
            translated = _row(key)
            if translated is None:
                break
            vals = {k: (_auto(v, depth + 1) if depth < _MAX_DEPTH else v) for k, v in m.groupdict().items()}
            try:
                return translated.format(**vals)
            except (KeyError, IndexError, ValueError):
                break
    if depth < _MAX_DEPTH:
        # parentesi in coda ("... (+6)", "... (assets/x.png)"): si traduce il resto e la si rimette
        m = _SCORE_TAIL.match(core)
        if m:
            head = _auto(m.group(1), depth + 1)
            tail = m.group(2)
            tail_tr = tail[: len(tail) - len(tail.lstrip())] + _auto(tail.lstrip(), depth + 1)
            if (head, tail_tr) != (m.group(1), tail):
                return head + tail_tr
        for sep in _SEPARATORS:
            if sep not in core:
                continue
            if sep == ": ":
                left, right = core.split(sep, 1)
                # etichette scritte con i due punti ("Hidden files in assets:", "No match for {p1} ...:")
                tl = _translate_core(left + ":", depth + 1)
                tl = tl[:-1].rstrip() if tl != left + ":" and tl.endswith(":") else _auto(left, depth + 1)
                tr_ = _auto(right, depth + 1)
                if (tl, tr_) != (left, right):
                    return tl + sep + tr_
                continue
            pieces = core.split(sep)
            done = [_auto(p, depth + 1) for p in pieces]
            if done != pieces:
                return sep.join(done)
    return core


def _auto(text: str, depth: int) -> str:
    lead = _LEAD.match(text).group(0)
    core = text[len(lead):]
    body = core.rstrip()
    if not body:
        return text
    return lead + _translate_core(body, depth) + core[len(body):]


def tr_auto(text):
    """Traduzione di un testo gia' composto (log, evidenze, etichette con valori)."""
    if _current == "en" or not isinstance(text, str) or not text.strip():
        return text
    hit = _cache.get(text)
    if hit is not None:
        return hit
    res = _auto(text, 0)
    if len(_cache) < 50000:
        _cache[text] = res
    return res
