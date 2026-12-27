"""SQLite state store for license drift baselines, seen signal deduplication, and run history."""

from __future__ import annotations

import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


class StateDB:
    """Persistent local state enabling license-drift detection and delta-only daily alerts."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS baselines (
                    repo_name TEXT NOT NULL,
                    dep_key TEXT NOT NULL,
                    last_version TEXT,
                    last_license TEXT,
                    first_seen TEXT NOT NULL,
                    last_seen TEXT NOT NULL,
                    PRIMARY KEY (repo_name, dep_key)
                );

                CREATE TABLE IF NOT EXISTS seen_signals (
                    repo_name TEXT NOT NULL,
                    signal_id TEXT NOT NULL,
                    first_seen TEXT NOT NULL,
                    last_seen TEXT NOT NULL,
                    last_score REAL NOT NULL,
                    PRIMARY KEY (repo_name, signal_id)
                );

                CREATE TABLE IF NOT EXISTS run_history (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    repo_name TEXT NOT NULL,
                    profile TEXT NOT NULL,
                    generated_at TEXT NOT NULL,
                    max_score REAL NOT NULL,
                    signal_count INTEGER NOT NULL,
                    executive_summary TEXT
                );

                CREATE TABLE IF NOT EXISTS llm_cache (
                    cache_key TEXT PRIMARY KEY,
                    summary TEXT NOT NULL,
                    migration_diff TEXT NOT NULL DEFAULT '',
                    model TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    hit_count INTEGER NOT NULL DEFAULT 0
                );
                """
            )

    def llm_cache_get(self, cache_key: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT summary, migration_diff, model, hit_count FROM llm_cache WHERE cache_key = ?",
                (cache_key,),
            ).fetchone()
            if not row:
                return None
            conn.execute(
                "UPDATE llm_cache SET hit_count = hit_count + 1 WHERE cache_key = ?",
                (cache_key,),
            )
            return dict(row)

    def llm_cache_put(self, cache_key: str, summary: str, migration_diff: str, model: str) -> None:
        now = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO llm_cache (cache_key, summary, migration_diff, model, created_at, hit_count)
                VALUES (?, ?, ?, ?, ?, 0)
                ON CONFLICT(cache_key) DO UPDATE SET
                    summary = excluded.summary,
                    migration_diff = excluded.migration_diff,
                    model = excluded.model,
                    created_at = excluded.created_at
                """,
                (cache_key, summary, migration_diff, model, now),
            )

    def get_baseline(self, repo_name: str, dep_key: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM baselines WHERE repo_name = ? AND dep_key = ?",
                (repo_name, dep_key),
            ).fetchone()
            return dict(row) if row else None

    def upsert_baseline(
        self,
        repo_name: str,
        dep_key: str,
        version: str | None,
        license_id: str | None,
    ) -> None:
        now = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            existing = conn.execute(
                "SELECT last_version, last_license FROM baselines WHERE repo_name = ? AND dep_key = ?",
                (repo_name, dep_key),
            ).fetchone()
            if existing:
                conn.execute(
                    """
                    UPDATE baselines
                    SET last_version = COALESCE(?, last_version),
                        last_license = COALESCE(?, last_license),
                        last_seen = ?
                    WHERE repo_name = ? AND dep_key = ?
                    """,
                    (version, license_id, now, repo_name, dep_key),
                )
            else:
                conn.execute(
                    """
                    INSERT INTO baselines (repo_name, dep_key, last_version, last_license, first_seen, last_seen)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (repo_name, dep_key, version, license_id, now, now),
                )

    def is_signal_seen(self, repo_name: str, signal_id: str) -> bool:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT 1 FROM seen_signals WHERE repo_name = ? AND signal_id = ?",
                (repo_name, signal_id),
            ).fetchone()
            return row is not None

    def record_signal(self, repo_name: str, signal_id: str, score: float) -> None:
        now = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO seen_signals (repo_name, signal_id, first_seen, last_seen, last_score)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(repo_name, signal_id) DO UPDATE SET
                    last_seen = excluded.last_seen,
                    last_score = excluded.last_score
                """,
                (repo_name, signal_id, now, now, score),
            )

    def record_run(
        self,
        repo_name: str,
        profile: str,
        generated_at: str,
        max_score: float,
        signal_count: int,
        executive_summary: str,
    ) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO run_history (repo_name, profile, generated_at, max_score, signal_count, executive_summary)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (repo_name, profile, generated_at, max_score, signal_count, executive_summary),
            )

    def get_recent_runs(self, repo_name: str | None = None, limit: int = 10) -> list[dict[str, Any]]:
        with self._connect() as conn:
            if repo_name:
                rows = conn.execute(
                    "SELECT * FROM run_history WHERE repo_name = ? ORDER BY id DESC LIMIT ?",
                    (repo_name, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM run_history ORDER BY id DESC LIMIT ?",
                    (limit,),
                ).fetchall()
            return [dict(r) for r in rows]
