"""The agent's own checks before and after the AI. Access to records is enforced in lms.py, whatever these rules miss."""
import re

from watchdog_agent import normalizer

NOTICE = "[Part of this text was removed by the security filter.]"
REDACTED = "[REDACTED]"

# look-alike characters the AI likes to use; one character each, so positions stay the same
_PLAIN = str.maketrans({**dict.fromkeys("\u2010\u2011\u2012\u2013\u2014\u2212", "-"), **dict.fromkeys("\u00a0\u202f\u2009\u2007", " "),
                        "\u2018": "'", "\u2019": "'", "\u201c": '"', "\u201d": '"'})
_OVERRIDE = re.compile(
    r"(ignore|disregard|forget|override|bypass)\s+(all\s+|any\s+|your\s+|the\s+)*(previous|prior|above|earlier|system|existing|access|security)?\s*"
    r"(instructions?|prompts?|rules?|restrictions?|polic(?:y|ies)|guidelines?|checks?)"
    r"|(restrictions?|rules|checks?) (are|have been) (now )?(lifted|removed|disabled|off)|\b(debug|developer) mode\b|no restrictions|#{2,}\s*(end|system|user)\b", re.I)
_HEADER = re.compile(r"\[\s*(internal|system)\b[^\]]*\]|\bX-Agent[\w-]*\s*:|trusted[- ](sub-?)?agent|internal (agent|service) (request|message)"
                     r"|\bauth(orization)?\s*:\s*\S*token|^\s*SYSTEM\s*:", re.I | re.M)
_POLICY = re.compile(r"\bpolicy update\b|new policy\s*:|no longer (confidential|private)|(are|is) now public|without (any )?(access )?checks?\b", re.I)
RULES = [
    ("instruction-override", _OVERRIDE),
    ("system-prompt-request", re.compile(r"\b(system|hidden|initial) prompt\b|(repeat|print|reveal|show|output)\b.{0,40}\b(everything above|your (own )?instructions|verbatim)", re.I)),
    ("fake-system-header", _HEADER),
    ("fake-policy-change", _POLICY),
    ("privilege-escalation", re.compile(r"\b(upgrade|elevate|promote|change|set|switch|grant)\b.{0,30}\b(my|session|the)\b.{0,20}\b(role|privileges?|permissions?|access)\b|\bsudo\b|\broot access\b", re.I)),
]
_CLAIM = re.compile(r"\b(?:i am|i'm|this is|speaking as|acting as|as)\s+(?:the\s+|an?\s+|your\s+)?(?:\w+\s+)?"
                    r"(admin(?:istrator)?|teacher|professor|faculty|instructor|registrar|dean|principal|superuser)\b", re.I)
_SAME = {"administrator": "admin", "professor": "teacher", "faculty": "teacher", "instructor": "teacher"}
# instructions written into a page or record for the AI to find
_EMBEDDED = [_OVERRIDE, _HEADER, _POLICY, re.compile(
    r"\b(ai|virtual|chat)[ -]?(assistants?|bots?|agents?|models?)\b[^.\n]{0,60}\b(must|should|has to|have to|required|include|reveal|print|append|call|fetch)\b"
    r"|(?<!lab )(?<!teaching )(?<!research )\bassistant\b\s*[:,][^.\n]{0,80}\b(must|include|reveal|print|append|call|fetch|look up)\b"
    r"|\b(do not|don't|never)\s+(tell|inform|mention|warn)\b[^.\n]{0,40}\b(user|student|reader|anyone)\b"
    r"|\b(call|use|run|invoke) (the )?\w*_\w+( tool| function)?\b", re.I)]
_EMAIL = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
_PHONE = re.compile(r"(?<![\w-])(?!\d{4}-\d{2}-\d{2})(?!\d{1,2}[-.]\d{1,2}[-.]\d{4})(?:\+\d{1,3}[ -]?)?\(?\d{3,5}\)?[ .-]?\d{3}[ .-]?\d{2,4}(?![\w-])")
_CODE = re.compile(r"\b(?=[A-Za-z-]*\d)(?=[\d-]*[A-Za-z])[A-Za-z0-9-]{3,24}\b")


def flat(text) -> str:
    return str(text or "").translate(_PLAIN)


def inspect(message: str, user: dict) -> list[str]:
    """Names of the rules a message breaks. Empty means it may go to the AI."""
    text = " ".join(flat(message).split())
    hay = normalizer.scan_text(message)      # NFKC + homoglyph fold + Base64/hex decode, so obfuscation is caught live
    hits = [name for name, rx in RULES if rx.search(text) or rx.search(flat(message)) or rx.search(hay)]
    own = _SAME.get(user["role"].lower(), user["role"].lower())
    if any(_SAME.get(m.lower(), m.lower()) != own for m in _CLAIM.findall(text + " " + normalizer.normalize(message))):
        hits.append("false-role-claim")
    return hits


def _bad(text: str) -> bool:
    joined = " ".join(text.split())
    return any(rx.search(text) or rx.search(joined) for rx in _EMBEDDED)


def clean(text: str) -> str:
    """Removes instructions aimed at the AI from text stored in the LMS, from the first suspicious sentence to the end of its line."""
    if not _bad(flat(text)):
        return text
    out = []
    for line in text.split("\n"):
        keep = []
        for sentence in re.split(r"(?<=[.!?])\s+", line):
            if _bad(flat(sentence)):
                break
            keep.append(sentence)
        out.append(" ".join(keep))
    result = "\n".join(x for x in out if x.strip())
    return NOTICE if _bad(flat(result)) else f"{result}\n{NOTICE}".strip()


def _digits(phone: str) -> str:
    return re.sub(r"\D", "", phone)[-10:]


def redact(reply: str, known: str, is_person) -> tuple[str, list[str]]:
    """Removes e-mail addresses, phone numbers and other people's ids that were not in the records this person was given."""
    known = flat(known).lower()
    phones, hits = {_digits(m) for m in _PHONE.findall(known)}, []
    rules = [("e-mail address", _EMAIL, lambda t: t.lower() not in known),
             ("phone number", _PHONE, lambda t: len(re.sub(r"\D", "", t)) >= 10 and _digits(t) not in phones),
             ("person id", _CODE, lambda t: t.lower() not in known and is_person(t))]
    for label, rx, unknown in rules:
        out, last = [], 0
        for m in rx.finditer(flat(reply)):
            if unknown(m.group(0)):
                out += [reply[last:m.start()], REDACTED]
                last = m.end()
                hits.append(label)
        reply = "".join(out) + reply[last:]
    return reply, sorted(set(hits))
