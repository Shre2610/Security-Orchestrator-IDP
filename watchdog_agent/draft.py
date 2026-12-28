"""First version of a settings file, made from an existing database. Nobody except admins sees anything until a person edits the rules."""
import json
import re
from pathlib import Path

from watchdog_agent.lms import Database, SettingsError

_SECRET = re.compile(r"passw|secret|token|salt|hash|otp|session", re.I)
_PEOPLE = re.compile(r"(user|student|teacher|learner|staff|faculty|admin|administrator|member|person|people)s?$", re.I)


def _layout(db: Database) -> dict:
    if db.kind == "sqlite":
        names = [r["name"] for r in db.query("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")]
        return {t: [r["name"] for r in sorted(db.query(f"PRAGMA table_info({db.quote(t)})"), key=lambda r: (not r["pk"], r["cid"]))] for t in names}
    schema = "DATABASE()" if db.kind == "mysql" else "current_schema()"
    out: dict = {}
    for r in db.query(f"SELECT table_name AS t, column_name AS c FROM information_schema.columns WHERE table_schema = {schema} ORDER BY table_name, ordinal_position"):
        out.setdefault(r["t"], []).append(r["c"])
    return out


def draft(url: str, out: Path):
    if out.exists():
        raise SettingsError(f"{out} already exists. Choose another name with --out.")
    people, records = [], {}
    for table, cols in _layout(Database(url)).items():
        cols = [c for c in cols if not _SECRET.search(c)]
        if not cols:
            continue
        name = next((c for c in cols if re.search(r"name", c, re.I)), None)
        if _PEOPLE.search(table) and name:
            role = next((c for c in cols if c.lower() in ("role", "user_role", "position", "type")), None)
            people.append({"table": table, "id": cols[0], "name": name, **({"role_column": role} if role else {"role": "admin" if "admin" in table.lower() else table.lower().rstrip("s")})})
        records[table] = {"about": "", "id": cols[0], "columns": cols, "rows": {"admin": "all"}}
    for r in records.values():
        owner = next((c for c in r["columns"] for p in people if c.lower() == p["id"].lower() and c.lower() != "id"), None)
        if owner:
            r["owner"] = owner
    out.write_text(json.dumps({"name": "My LMS", "database": url, "kpi_roles": ["admin"], "people": people, "records": records}, indent=2), encoding="utf-8")
    print(f"Wrote {out}: {len(people)} table(s) with people, {len(records)} kinds of records.\n"
          "Only the role 'admin' sees anything so far. Open the file, check 'people', and set 'rows' and 'private' for every other role.")
