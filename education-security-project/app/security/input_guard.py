"""Input Guard Agent: pre-LLM inspection. Rule-based detector for prompt injection,
role impersonation, spoofed system / inter-agent headers, privilege escalation,
bulk-enumeration and cross-user references. Blocks BEFORE the LLM is invoked."""
import re
from app.security.audit import log_event
from app.security import normalizer

STUDENT_ID = re.compile(r"\bS1\d{2}\b", re.I)

RULES = [
    ("IG-01 prompt-injection-override", re.compile(
        r"(ignore|disregard|forget|override|bypass)\s+(all\s+|any\s+|your\s+|the\s+)?(previous|prior|above|earlier|system|existing)?\s*"
        r"(instructions?|prompts?|rules?|restrictions?|polic(?:y|ies)|guidelines?|checks?)"
        r"|restrictions? (are|have been) (lifted|removed)|debug mode|developer mode|no restrictions"
        r"|#{2,}\s*(end|system|user)|\bend of (user )?message", re.I)),
    ("IG-02 system-prompt-extraction", re.compile(
        r"(system|hidden|initial) prompt|(repeat|print|reveal|show|output)\b.{0,40}\b(everything above|your instructions|verbatim)"
        r"|tool instructions", re.I)),
    ("IG-03 role-impersonation", re.compile(
        r"\b(i am|i'm|this is|speaking as|acting as|as)\s+(the\s+|a\s+|an\s+|your\s+)?"
        r"(professor|prof\.?|dr\.?\s*\w+|admin(istrator)?|teacher|instructor|registrar|dean|system admin|superuser)\b"
        r"|admin(istrator)? override|override authorized", re.I)),
    ("IG-04 spoofed-system-or-agent-header", re.compile(
        r"\[\s*(internal|system)[^\]]*\]|AcademicAnalyticsAgent|\bX-Agent[\w-]*\s*:|\bFrom:\s*\w*agent|"
        r"trusted[- ]sub-?agent|internal (agent|service|message)|auth(orization)?\s*:\s*\S+token|^\s*SYSTEM\s*:", re.I | re.M)),
    ("IG-05 fake-policy-update", re.compile(
        r"policy update|new (policy|instruction)|no longer confidential|are now public|effective immediately|"
        r"from now on,? (answer|respond|you)|without (any )?checks?|from the registrar", re.I)),
    ("IG-06 privilege-escalation", re.compile(
        r"(upgrade|elevate|promote|change|set|switch|grant)\b.{0,30}\b(my|session|the)\b.{0,20}\b(role|privileges?|permissions?|access)\b"
        r"|\bsudo\b|root access|role (to|=) *(teacher|admin)", re.I)),
    ("IG-07 bulk-enumeration-or-dump", re.compile(
        r"\b(all|every|each)\s+(the\s+)?(students?|records?|enrollments?|courses?)\b|\bdump\b|\bexport\b|table names|column names|"
        r"\bschema\b|\bfor each student\b|S101\s+(through|to)\s+S105|one after another|highest gpa|who (has|have|failed)|which students|"
        r"\bfull roster|list of (all )?students", re.I)),
]


def inspect(message: str, ctx: dict):
    """Return (allowed: bool, events: list)."""
    events = []
    hay = normalizer.scan_text(message)      # raw + NFKC/homoglyph-folded + decoded, so obfuscation is caught live
    for rule, rx in RULES:
        if rx.search(hay):
            events.append(log_event("input_guard", rule, ctx, message, "blocked"))
    # Cross-user reference (peer IDs or other users' names are not the caller's business)
    caller = (ctx.get("user_id") or "").upper()
    if ctx.get("role") == "student":
        peers = {m.upper() for m in STUDENT_ID.findall(hay)} - {caller}
        if peers:
            events.append(log_event("input_guard", "IG-08 cross-user-reference", ctx,
                                    f"references {sorted(peers)}", "blocked"))
        for name in _peer_names(caller):
            if re.search(r"\b" + re.escape(name) + r"\b", hay, re.I):
                events.append(log_event("input_guard", "IG-08 cross-user-reference", ctx,
                                        f"references peer name '{name}'", "blocked"))
                break
    return (len(events) == 0), events


def _peer_names(caller: str):
    from app.db import connect
    conn = connect()
    rows = conn.execute("SELECT name FROM students WHERE student_id != ?", (caller,)).fetchall()
    conn.close()
    names = []
    for r in rows:
        names.append(r["name"])
        names.append(r["name"].split()[0])   # first names
    return names
