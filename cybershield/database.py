"""Database layer — SQLite by default, PostgreSQL via DATABASE_URL."""

import sqlite3
import threading
from contextlib import contextmanager
from typing import Optional, Any, Dict, List

from .config import Config


class Database:
    """Thread-safe SQLite wrapper with optional PostgreSQL support."""

    def __init__(self, database_url: str = "sqlite:///bastion.db"):
        self.database_url = database_url
        self._local = threading.local()
        if database_url.startswith("sqlite:///"):
            self._path = database_url.replace("sqlite:///", "")
            self._postgres = False
        else:
            self._postgres = True
            try:
                import psycopg2  # type: ignore
                self._pg = psycopg2
            except ImportError:  # pragma: no cover
                self._pg = None
                self._postgres = False
        self._initialized = False

    def _conn(self):
        if self._postgres and self._pg:
            return self._pg.connect(self.database_url)
        if not hasattr(self._local, "conn") or self._local.conn is None:
            self._local.conn = sqlite3.connect(self._path, check_same_thread=False)
            self._local.conn.row_factory = sqlite3.Row
        return self._local.conn

    def _execute(self, sql: str, params: tuple = ()) -> Any:
        conn = self._conn()
        cur = conn.cursor()
        if self._postgres:
            sql = sql.replace("?", "%s")
        cur.execute(sql, params)
        return cur

    def init(self) -> None:
        """Create tables if they don't exist."""
        if self._initialized:
            return
        self._execute(
            """
            CREATE TABLE IF NOT EXISTS audit_runs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                target TEXT NOT NULL,
                composite_score INTEGER NOT NULL,
                grade TEXT NOT NULL,
                sections_completed INTEGER NOT NULL,
                recommendations TEXT NOT NULL DEFAULT '[]',
                timestamp TEXT NOT NULL
            )
            """
        )
        self._execute(
            """
            CREATE TABLE IF NOT EXISTS audit_sections (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                run_id INTEGER NOT NULL,
                name TEXT NOT NULL,
                score INTEGER NOT NULL,
                weight INTEGER NOT NULL,
                status TEXT NOT NULL DEFAULT 'ok',
                error TEXT,
                FOREIGN KEY (run_id) REFERENCES audit_runs(id) ON DELETE CASCADE
            )
            """
        )
        self._execute(
            """
            CREATE TABLE IF NOT EXISTS recent_audits (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                target TEXT NOT NULL,
                composite_score INTEGER NOT NULL,
                grade TEXT NOT NULL,
                sections_completed INTEGER NOT NULL,
                timestamp TEXT NOT NULL
            )
            """
        )
        conn = self._conn()
        conn.commit()
        self._initialized = True

    @contextmanager
    def transaction(self):
        conn = self._conn()
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise

    def insert_audit_run(self, target: str, score: int, grade: str,
                         sections: int, recommendations: list,
                         timestamp: str, section_details: list) -> int:
        with self.transaction() as conn:
            cur = conn.cursor()
            cur.execute(
                "INSERT INTO audit_runs (target, composite_score, grade, sections_completed, recommendations, timestamp) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (target, score, grade, sections, __import__("json").dumps(recommendations), timestamp),
            )
            run_id = cur.lastrowid
            for s in section_details:
                cur.execute(
                    "INSERT INTO audit_sections (run_id, name, score, weight, status, error) VALUES (?, ?, ?, ?, ?, ?)",
                    (run_id, s["name"], s["score"], s["weight"], s["status"], s.get("error")),
                )
            self._recent_audit_insert(cur, target, score, grade, sections, timestamp)
            return run_id

    def _recent_audit_insert(self, cur, target: str, score: int, grade: str,
                             sections: int, timestamp: str) -> None:
        cur.execute(
            "INSERT INTO recent_audits (target, composite_score, grade, sections_completed, timestamp) "
            "VALUES (?, ?, ?, ?, ?)",
            (target, score, grade, sections, timestamp),
        )
        # Keep ring buffer
        cur.execute(
            "DELETE FROM recent_audits WHERE id NOT IN ("
            "SELECT id FROM recent_audits ORDER BY timestamp DESC LIMIT ?)",
            (Config.AUDIT_BUFFER_SIZE,),
        )

    def get_recent_audits(self, limit: int = 20) -> List[Dict[str, Any]]:
        cur = self._execute(
            "SELECT * FROM recent_audits ORDER BY timestamp DESC LIMIT ?",
            (limit,),
        )
        return [dict(r) for r in cur.fetchall()]

    def close(self) -> None:
        if self._postgres and self._pg:
            return
        conn = getattr(self._local, "conn", None)
        if conn is not None:
            conn.close()
            self._local.conn = None


db = Database()
