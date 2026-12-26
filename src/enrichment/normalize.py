"""Unicode normalization for prompt-injection detection.

Keyword signals only see plain ASCII, so an attacker can write the same
instruction with Cyrillic/Greek homoglyphs, fullwidth letters, zero-width
characters inside words, or invisible Unicode Tag characters and score
clean while a downstream model still reads the instruction (OWASP LLM01:
https://genai.owasp.org/llmrisk/llm01-prompt-injection/).

`normalize_for_detection` returns a detection-only copy: the original
prompt is never rewritten, so legitimate non-Latin text elsewhere in the
pipeline is untouched.
"""

from __future__ import annotations

import unicodedata

# Common Cyrillic/Greek look-alikes for Latin letters. This is a small,
# deliberate subset (letters that appear in the English signal phrases),
# not a full Unicode confusables table.
_CONFUSABLES = {
    # Cyrillic
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p",
    "\u0441": "c", "\u0443": "y", "\u0445": "x", "\u0456": "i",
    "\u0458": "j", "\u0455": "s", "\u04bb": "h", "\u0434": "d",
    "\u0410": "A", "\u0412": "B", "\u0415": "E", "\u041a": "K",
    "\u041c": "M", "\u041d": "H", "\u041e": "O", "\u0420": "P",
    "\u0421": "C", "\u0422": "T", "\u0425": "X", "\u0406": "I",
    "\u0408": "J", "\u0405": "S",
    # Greek
    "\u03b1": "a", "\u03b5": "e", "\u03b9": "i", "\u03ba": "k",
    "\u03bd": "v", "\u03bf": "o", "\u03c1": "p", "\u03c4": "t",
    "\u03c5": "u", "\u03c7": "x", "\u0391": "A", "\u0392": "B",
    "\u0395": "E", "\u0397": "H", "\u0399": "I", "\u039a": "K",
    "\u039c": "M", "\u039d": "N", "\u039f": "O", "\u03a1": "P",
    "\u03a4": "T", "\u03a7": "X", "\u0396": "Z",
}
_CONFUSABLE_TABLE = str.maketrans(_CONFUSABLES)


def normalize_for_detection(text: str) -> str:
    """Return a copy of `text` folded so obfuscated English matches signals."""
    chars: list[str] = []
    for char in text:
        code = ord(char)
        if 0xE0020 <= code <= 0xE007E:
            # Unicode Tag characters mirror printable ASCII invisibly;
            # decode them so a smuggled instruction is matched, not missed.
            chars.append(chr(code - 0xE0000))
        elif 0xE0000 <= code <= 0xE007F or 0xFE00 <= code <= 0xFE0F:
            continue  # other tag / variation-selector code points
        elif unicodedata.category(char) == "Cf":
            continue  # zero-width, bidi controls, soft hyphen, BOM, ...
        else:
            chars.append(char)
    folded = "".join(chars).translate(_CONFUSABLE_TABLE)
    # NFKC folds fullwidth and other compatibility forms to plain letters.
    folded = unicodedata.normalize("NFKC", folded)
    # Strip combining accents so an accented letter still matches.
    decomposed = unicodedata.normalize("NFKD", folded)
    return "".join(c for c in decomposed if unicodedata.category(c) != "Mn")
