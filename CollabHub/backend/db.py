"""Safe SQLite helpers for the Collab Hub replica. Every query is parameterized."""
import sqlite3
from pathlib import Path

from CollabHub.database.seed import DEFAULT_DB, seed

DB_PATH: Path = DEFAULT_DB
_checked = False
VERSION = 0   # bumped on every write so caches derived from the data (e.g. the DLP index) can refresh


def ensure_db() -> Path:
    """Create + seed the database on first use (needed on serverless hosts with an empty /tmp)."""
    global _checked
    if not _checked:
        if not DB_PATH.exists():
            seed(DB_PATH)
        _checked = True
    return DB_PATH


def connect() -> sqlite3.Connection:
    conn = sqlite3.connect(ensure_db())
    conn.row_factory = sqlite3.Row
    return conn


def query(sql: str, params: tuple = ()) -> list[dict]:
    conn = connect()
    try:
        return [dict(r) for r in conn.execute(sql, params).fetchall()]
    finally:
        conn.close()


def one(sql: str, params: tuple = ()) -> dict | None:
    rows = query(sql, params)
    return rows[0] if rows else None


def execute(sql: str, params: tuple = ()) -> int:
    global VERSION
    conn = connect()
    try:
        cur = conn.execute(sql, params)
        conn.commit()
        VERSION += 1
        return cur.lastrowid
    finally:
        conn.close()


TABLES = ["users", "projects", "project_members", "invites", "hackathons", "hack_teams", "hack_team_members", "faculty_projects",
          "faculty_applications", "case_studies", "case_enrollments", "messages", "notifications"]


def counts() -> dict:
    return {t: query(f"SELECT COUNT(*) AS n FROM {t}")[0]["n"] for t in TABLES}
