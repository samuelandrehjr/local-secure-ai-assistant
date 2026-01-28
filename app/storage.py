from __future__ import annotations

import sqlite3
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Optional

from app.crypto import CryptoBox, CryptoError


@dataclass(frozen=True)
class StorageConfig:
    db_path: Path


class EncryptedSQLiteStore:
    """
    SQLite store that only writes encrypted blobs.
    Plaintext never touches disk; encryption happens before insert.
    """

    def __init__(self, cfg: StorageConfig, box: Optional[CryptoBox] = None):
        self.cfg = cfg
        self.box = box or CryptoBox.from_env()
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.cfg.db_path)
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        return conn

    def _init_db(self) -> None:
        self.cfg.db_path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts INTEGER NOT NULL,
                    kind TEXT NOT NULL,
                    aad TEXT,
                    ciphertext TEXT NOT NULL
                );
                """
            )
            conn.execute("CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts);")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_events_kind ON events(kind);")

    def add_event(self, kind: str, payload: Dict[str, Any], aad: Optional[Dict[str, Any]] = None) -> int:
        """
        Store an encrypted event.
        - kind: e.g. 'chat_request', 'chat_response', 'code_assist_request'
        - payload: plaintext dict (encrypted before storing)
        - aad: context binding metadata (not secret; helps prevent misuse)
        """
        token = self.box.encrypt_json(payload, aad=aad)
        ts = int(time.time())

        with self._connect() as conn:
            cur = conn.execute(
                "INSERT INTO events(ts, kind, aad, ciphertext) VALUES (?, ?, ?, ?)",
                (ts, kind, (None if aad is None else str(aad)), token),
            )
            return int(cur.lastrowid)

    def get_event(self, event_id: int, aad: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """
        Retrieve and decrypt an event.
        Caller provides AAD to enforce the same binding used at encryption time.
        """
        with self._connect() as conn:
            row = conn.execute(
                "SELECT ciphertext FROM events WHERE id = ?",
                (event_id,),
            ).fetchone()

        if not row:
            raise KeyError(f"Event not found: {event_id}")

        token = row[0]
        try:
            return self.box.decrypt_json(token, aad=aad)
        except CryptoError as e:
            raise CryptoError("Failed to decrypt event (AAD mismatch or tamper detected).") from e
