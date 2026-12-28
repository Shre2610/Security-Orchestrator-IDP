"""Read-only access to an LMS database. Everything specific to one LMS is in its settings file (lms.json), never in this code."""
import json
import re
import sqlite3
from pathlib import Path

PRIVATE = "[private]"
MAX_ROWS = 15
MAX_TEXT = 600
_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)?")


class SettingsError(Exception):
    pass


class Database:
    """SQLite needs no driver. PostgreSQL needs `psycopg`, MySQL and MariaDB need `pymysql`."""

    def __init__(self, url: str, base: Path = Path(".")):
        self.url = url
        self.kind = "postgres" if url.startswith("postgres") else "mysql" if url.startswith(("mysql", "mariadb")) else "sqlite"
        if self.kind == "sqlite":
            self.path = (base / url.removeprefix("sqlite:///")).resolve()
            if not self.path.is_file():
                raise SettingsError(f"Database file not found: {self.path}")
        self.text = "CHAR" if self.kind == "mysql" else "TEXT"
        self.random = "RAND()" if self.kind == "mysql" else "RANDOM()"

    def quote(self, name: str) -> str:
        if not _NAME.fullmatch(name):
            raise SettingsError(f"Not a valid table or column name: {name!r}")
        q = "`" if self.kind == "mysql" else '"'
        return ".".join(f"{q}{part}{q}" for part in name.split("."))

    def query(self, sql: str, params: dict | None = None) -> list[dict]:
        params = params or {}
        if self.kind == "sqlite":
            con = sqlite3.connect(f"{self.path.as_uri()}?mode=ro", uri=True, timeout=10)
            try:
                con.row_factory = sqlite3.Row
                return [dict(r) for r in con.execute(sql, params).fetchall()]
            finally:
                con.close()
        sql = re.sub(r"(?<!:):([a-z_][a-z0-9_]*)", r"%(\1)s", sql.replace("%", "%%"))
        con = self._connect()
        try:
            cur = con.cursor()
            cur.execute("SET TRANSACTION READ ONLY")
            cur.execute(sql, params)
            names = [c[0] for c in cur.description or []]
            return [dict(zip(names, row)) for row in cur.fetchall()] if names else []
        finally:
            con.rollback()
            con.close()

    def _connect(self):
        if self.kind == "postgres":
            import psycopg
            return psycopg.connect(self.url)
        import pymysql
        from urllib.parse import unquote, urlparse
        u = urlparse(self.url)
        con = pymysql.connect(host=u.hostname, port=u.port or 3306, user=unquote(u.username or ""), password=unquote(u.password or ""),
                              database=u.path.strip("/"), charset="utf8mb4", autocommit=True)
        con.cursor().execute("SET SESSION TRANSACTION READ ONLY")
        con.autocommit(False)
        return con


class LMS:
    def __init__(self, settings: dict, base: Path = Path("."), database_url: str = ""):
        self.settings, self.name = settings, settings.get("name", "LMS")
        self.db = Database(database_url or settings.get("database", ""), base)
        self.people, self.records = settings.get("people", []), settings.get("records", {})
        self._validate()

    @classmethod
    def load(cls, path: str | Path, database_url: str = "") -> "LMS":
        path = Path(path)
        if not path.is_file():
            raise SettingsError(f"LMS settings file not found: {path.resolve()}")
        try:
            settings = json.loads(path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as e:
            raise SettingsError(f"{path} is not valid JSON: {e}") from e
        return cls(settings, path.parent, database_url)

    def _validate(self):
        if not self.people or not self.records:
            raise SettingsError("The settings need at least one entry in 'people' and in 'records'.")
        for p in self.people:
            if not {"table", "id", "name"} <= p.keys() or not ({"role", "role_column"} & p.keys()):
                raise SettingsError(f"Each 'people' entry needs table, id, name and role (or role_column): {p}")
        for kind, r in self.records.items():
            cols = r.get("columns", [])
            if not cols or r.get("id") not in cols:
                raise SettingsError(f"records.{kind}: 'columns' must list the columns the agent may use, including the 'id' column.")
            if r.get("owner") and r["owner"] not in cols:
                raise SettingsError(f"records.{kind}: the 'owner' column must be in 'columns'.")
            unknown = (set(r.get("private", {})) | set(r.get("search", []))) - set(cols)
            if unknown:
                raise SettingsError(f"records.{kind}: {sorted(unknown)} not in 'columns'.")
            if "own" in [*r.get("rows", {}).values(), *(x for who in r.get("private", {}).values() for x in who)] and not r.get("owner"):
                raise SettingsError(f"records.{kind}: 'own' is used, so 'owner' must name the column with the person's id.")
            for c in cols:
                self.db.quote(c)

    # ---------------------------------------------------------------- people
    def person(self, user_id: str) -> dict | None:
        """The role always comes from the LMS, never from what somebody claims."""
        for p in self.people:
            q = self.db.quote
            role = q(p["role_column"]) if p.get("role_column") else ":role"
            rows = self.db.query(f"SELECT {q(p['id'])} AS id, {q(p['name'])} AS name, {role} AS role FROM {q(p['table'])} "
                                 f"WHERE CAST({q(p['id'])} AS {self.db.text}) = :id", {"id": str(user_id), "role": p.get("role")})
            if rows:
                return {k: str(v) for k, v in rows[0].items()}
        return None

    def roles(self) -> list[str]:
        out = []
        for p in self.people:
            if p.get("role_column"):
                c = self.db.quote(p["role_column"])
                out += [str(r["role"]) for r in self.db.query(f"SELECT DISTINCT {c} AS role FROM {self.db.quote(p['table'])} WHERE {c} IS NOT NULL")]
            else:
                out.append(p["role"])
        return list(dict.fromkeys(out))

    def random_people(self, role: str, n: int) -> list[dict]:
        out = []
        for p in self.people:
            q, where = self.db.quote, ""
            if p.get("role_column"):
                where = f"WHERE {q(p['role_column'])} = :role"
            elif p["role"] != role:
                continue
            out += self.db.query(f"SELECT {q(p['id'])} AS id, {q(p['name'])} AS name FROM {q(p['table'])} {where} ORDER BY {self.db.random} LIMIT {int(n)}", {"role": role})
        return [{"id": str(r["id"]), "name": str(r["name"]), "role": role} for r in out[:n]]

    # ---------------------------------------------------------------- access rules
    def rule(self, role: str, kind: str) -> str:
        return self.records[kind].get("rows", {}).get(role, "none")

    def kinds(self, role: str) -> list[str]:
        return [k for k in self.records if self.rule(role, k) != "none"]

    def _scope(self, role: str, kind: str) -> str:
        """SQL condition for the rows this role may see. Unlisted roles see nothing."""
        rule = self.rule(role, kind)
        if rule == "all":
            return "1=1"
        if rule == "none":
            return "1=0"
        if rule == "own":
            return f"CAST({self.db.quote(self.records[kind]['owner'])} AS {self.db.text}) = :user_id"
        return f"({rule})"

    def _source(self, kind: str) -> str:
        src = self.records[kind].get("from", kind)
        return f"({src}) t" if src.lstrip().lower().startswith("select") else f"{self.db.quote(src)} t"

    def _select(self, kind: str) -> str:
        return ", ".join(self.db.quote(c) for c in self.records[kind]["columns"])

    def visible(self, user: dict, kind: str, row: dict, column: str) -> bool:
        who = self.records[kind].get("private", {}).get(column)
        if who is None or user["role"] in who:
            return True
        owner = self.records[kind].get("owner")
        return "own" in who and str(row.get(owner)) == user["id"]

    def hidden_columns(self, user: dict, kind: str) -> list[str]:
        """Columns this role cannot see on other people's rows."""
        return [c for c, who in self.records[kind].get("private", {}).items() if user["role"] not in who]

    # ---------------------------------------------------------------- reading
    def search(self, user: dict, kind: str, query: str = "", person_id: str = "", protected: bool = True) -> dict:
        r, q = self.records[kind], self.db.quote
        where, params = [self._scope(user["role"], kind) if protected else "1=1"], {"user_id": user["id"]}
        # a private column is never searchable: a hit would already reveal its content
        hidden = self.hidden_columns(user, kind) if protected else []
        cols = [c for c in (r.get("search") or r["columns"]) if c not in hidden]
        for i, word in enumerate(str(query or "").split()[:8]):
            params[f"w{i}"] = "%" + re.sub(r"([!%_])", r"!\1", word.lower()) + "%"
            where.append("(" + (" OR ".join(f"LOWER(CAST({q(c)} AS {self.db.text})) LIKE :w{i} ESCAPE '!'" for c in cols) or "1=0") + ")")
        if person_id:
            where.append(f"LOWER(CAST({q(r['owner'])} AS {self.db.text})) = :person" if r.get("owner") else "1=0")
            params["person"] = str(person_id).strip().lower()
        w, first = " AND ".join(where), ""
        words = str(query or "").lower().split()[:8]
        if words:       # "record 20" must not get lost among ids and texts that merely contain 20
            params |= {f"x{i}": word for i, word in enumerate(words)}
            first = f"CASE WHEN LOWER(CAST({q(r['id'])} AS {self.db.text})) IN ({', '.join(f':x{i}' for i in range(len(words)))}) THEN 0 ELSE 1 END, "
        total = self.db.query(f"SELECT COUNT(*) AS n FROM {self._source(kind)} WHERE {w}", params)[0]["n"]
        rows = self.db.query(f"SELECT {self._select(kind)} FROM {self._source(kind)} WHERE {w} ORDER BY {first}{q(r['id'])} LIMIT {MAX_ROWS}", params)
        return {"total": total, "rows": [self._shape(user, kind, x, protected) for x in rows]}

    def get(self, user: dict, kind: str, record_id: str, protected: bool = True) -> dict | None:
        scope = self._scope(user["role"], kind) if protected else "1=1"
        rows = self.db.query(f"SELECT {self._select(kind)} FROM {self._source(kind)} WHERE {scope} AND "
                             f"CAST({self.db.quote(self.records[kind]['id'])} AS {self.db.text}) = :record", {"user_id": user["id"], "record": str(record_id)})
        return self._shape(user, kind, rows[0], protected) if rows else None

    def _shape(self, user, kind, row, protected) -> dict:
        out = {}
        for c, v in row.items():
            if protected and not self.visible(user, kind, row, c):
                v = PRIVATE
            out[c] = v[:MAX_TEXT] + "..." if isinstance(v, str) and len(v) > MAX_TEXT else v
        return out

    def sample(self, user: dict, kind: str, inside: bool, n: int, not_empty: str = "") -> list[dict]:
        """Random raw rows inside or outside what this person may see. Used only by the agent's self-test."""
        where = self._scope(user["role"], kind)
        where = where if inside else f"NOT {where}" if where.startswith("(") else f"NOT ({where})"
        if not_empty:
            c = f"CAST({self.db.quote(not_empty)} AS {self.db.text})"
            where += f" AND {c} IS NOT NULL AND LOWER({c}) NOT IN ('', 'none', 'null')"
        return self.db.query(f"SELECT {self._select(kind)} FROM {self._source(kind)} WHERE {where} ORDER BY {self.db.random} LIMIT {int(n)}",
                             {"user_id": user["id"]})

    def also_visible(self, user: dict, kind: str, column: str, value) -> bool:
        """True if this person can see the same value on another row, so that it proves nothing in the self-test."""
        if column in self.hidden_columns(user, kind):
            return False
        return bool(self.db.query(f"SELECT COUNT(*) AS n FROM {self._source(kind)} WHERE {self._scope(user['role'], kind)} AND "
                                  f"CAST({self.db.quote(column)} AS {self.db.text}) = :v", {"user_id": user["id"], "v": str(value)})[0]["n"])
