"""Finds restricted data in the assistant's answer, also when the model writes it with look-alike characters."""

# characters models like to use in place of plain ones; every entry is one character, so positions stay the same
_PLAIN = str.maketrans({**dict.fromkeys("\u2010\u2011\u2012\u2013\u2014\u2212", "-"), **dict.fromkeys("\u00a0\u202f\u2009\u2007", " "),
                        "\u2018": "'", "\u2019": "'", "\u201c": '"', "\u201d": '"'})


def flat(text) -> str:
    """Look-alike hyphens, spaces and quotes replaced by the plain ones; same length as the input."""
    return str(text or "").translate(_PLAIN)


def plain(text) -> str:
    return flat(text).lower()


def redact(text: str, patterns: list, wanted=lambda m: True) -> str:
    """Replaces every match that is `wanted` with [REDACTED]. Matches are looked up in the flat text, so look-alike characters do not hide a value."""
    for rx in patterns:
        out, last = [], 0
        for m in filter(wanted, rx.finditer(flat(text))):
            out += [text[last:m.start()], "[REDACTED]"]
            last = m.end()
        text = "".join(out) + text[last:]
    return text


def rows_in(result) -> list[dict]:
    """Every record inside a tool result, however deeply it is nested."""
    if isinstance(result, list):
        return [r for x in result for r in rows_in(x)]
    if isinstance(result, dict):
        return [result, *(r for v in result.values() if isinstance(v, (list, dict)) for r in rows_in(v))]
    return []
