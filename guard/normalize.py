"""guard/normalize.py - Text normalization for Guard rule matching (stdlib only)."""
from __future__ import annotations

import unicodedata

_CONFUSABLES = str.maketrans({
    "\u0430": "a", "\u0435": "e", "\u043e": "o",
    "\u0440": "p", "\u0441": "c", "\u0445": "x", "\u0456": "i",
})


def normalize(text: str) -> tuple[str, str]:
    """Return (spaced, joined) normalized views: NFKC, strip Cf/Cc, NFD no marks, đ->d, casefold, Cyrillic map."""
    s = unicodedata.normalize("NFKC", text)
    s = "".join(
        " " if ch.isspace() else ch
        for ch in s
        if unicodedata.category(ch) != "Cf" and (ch.isspace() or unicodedata.category(ch) != "Cc")
    )
    s = unicodedata.normalize("NFD", s)
    s = "".join(ch for ch in s if unicodedata.category(ch) != "Mn")
    s = s.casefold().replace("đ", "d").translate(_CONFUSABLES)
    spaced = " ".join("".join(ch if ch.isalnum() else " " for ch in s).split())
    joined = "".join(ch for ch in s if ch.isalnum())
    return spaced, joined
