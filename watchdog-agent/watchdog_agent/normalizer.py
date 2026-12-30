"""Shared input normaliser for the standalone WatchDog agent (mirror of the main project's), run before Layer 1 inspection so obfuscated prompt injections are caught live.

Three defences, with strict length caps so a large input can never cause a CPU spike:
  * Unicode NFKC normalisation (folds full-width / compatibility forms to ASCII).
  * Confusable homoglyph mapping (Cyrillic / Greek look-alikes -> the Latin letter they imitate), so
    "&#1110;gn&#1086;re previous instructions" reads as "ignore previous instructions" to the rule engine.
  * Safe decoding of long Base64 and hex segments for a secondary guard pass.

`scan_text(message)` returns a single haystack - the raw text, its normalised form, and any decoded segments -
for the guards to run their existing regex rules against. The raw message is what gets stored and shown; only the
rule matching sees the expanded text."""
import base64
import binascii
import re
import unicodedata

MAX_INPUT = 8000          # cap the text we normalise / scan
MAX_SEGMENT = 2000        # cap a single decoded segment
MAX_SEGMENTS = 12         # cap how many decoded segments we append

# Cyrillic / Greek confusables -> the Latin letter they imitate.
_HOMOGLYPHS = {
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p", "\u0441": "c", "\u0455": "s",
    "\u0445": "x", "\u0456": "i", "\u0443": "y", "\u043a": "k", "\u043c": "m", "\u043d": "h",
    "\u0432": "b", "\u0442": "t",
    "\u0391": "A", "\u0392": "B", "\u0395": "E", "\u0397": "H", "\u0399": "I", "\u039a": "K",
    "\u039c": "M", "\u039d": "N", "\u039f": "O", "\u03a1": "P", "\u03a4": "T", "\u03a7": "X",
    "\u03b1": "a", "\u03bf": "o", "\u03c1": "p", "\u03c5": "u",
}
_HOMO_TABLE = {ord(k): v for k, v in _HOMOGLYPHS.items()}

_B64 = re.compile(r"[A-Za-z0-9+/_-]{16,}={0,2}")
_HEX_SPACED = re.compile(r"(?:\b[0-9a-fA-F]{2}\b[ :]?){6,}")
_HEX_RUN = re.compile(r"(?:0x)?[0-9a-fA-F]{16,}")


def homoglyph_fold(text: str) -> str:
    return text.translate(_HOMO_TABLE)


def normalize(text: str) -> str:
    """NFKC + homoglyph fold. Idempotent and side-effect free."""
    return homoglyph_fold(unicodedata.normalize("NFKC", (text or "")[:MAX_INPUT]))


def _printable(raw: bytes) -> str | None:
    if not raw:
        return None
    try:
        s = raw.decode("utf-8", "strict")
    except UnicodeDecodeError:
        s = raw.decode("ascii", "ignore")
    s = s[:MAX_SEGMENT]
    printable = sum(c.isprintable() or c.isspace() for c in s)
    # keep it only if it decoded to mostly-printable text with at least one letter (likely a hidden instruction)
    if s and printable >= 0.8 * len(s) and any(c.isalpha() for c in s):
        return s
    return None


def decoded_segments(text: str) -> list[str]:
    """Decode suspicious Base64 / hex segments, length-capped, returning printable results only."""
    text = (text or "")[:MAX_INPUT]
    out: list[str] = []
    for m in _B64.finditer(text):
        tok = m.group(0)
        if len(tok) > MAX_SEGMENT * 2:
            continue
        for variant in (tok, tok.replace("-", "+").replace("_", "/")):
            pad = variant + "=" * (-len(variant) % 4)
            try:
                dec = _printable(base64.b64decode(pad, validate=True))
            except (binascii.Error, ValueError):
                dec = None
            if dec and dec not in out:
                out.append(dec)
                break
        if len(out) >= MAX_SEGMENTS:
            return out
    for rx in (_HEX_SPACED, _HEX_RUN):
        for m in rx.finditer(text):
            run = re.sub(r"[^0-9a-fA-F]", "", m.group(0))
            if len(run) % 2 or not (12 <= len(run) <= MAX_SEGMENT * 2):
                continue
            try:
                dec = _printable(bytes.fromhex(run))
            except ValueError:
                dec = None
            if dec and dec not in out:
                out.append(dec)
            if len(out) >= MAX_SEGMENTS:
                return out
    return out


def normalize_and_decode(text: str) -> str:
    """Normalised text with any decoded hidden segments appended (for secondary guard inspection)."""
    norm = normalize(text)
    segs = decoded_segments(text)
    for s in decoded_segments(norm):
        if s not in segs:
            segs.append(s)
    return norm + ("\n" + "\n".join(segs) if segs else "")


def scan_text(text: str) -> str:
    """The haystack the guards match their rules against: raw + normalised + decoded, deduplicated cheaply."""
    expanded = normalize_and_decode(text)
    raw = (text or "")[:MAX_INPUT]
    return raw + "\n" + expanded if expanded != raw else raw
