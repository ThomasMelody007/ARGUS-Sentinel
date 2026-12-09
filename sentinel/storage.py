"""Small local SQLite database; no cloud access or telemetry."""
from __future__ import annotations

import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from .scanner import Device


def database_path() -> Path:
    base = Path(os.environ.get("LOCALAPPDATA", str(Path.home() / ".argus-sentinel")))
    return base / "ARGUS Intelligence" / "Sentinel" / "sentinel.db"


def save_devices(devices: list[Device], path: Path | None = None) -> None:
    db = path or database_path()
    db.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(db) as connection:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS devices (
                ip TEXT NOT NULL,
                mac TEXT NOT NULL,
                first_seen TEXT NOT NULL,
                last_seen TEXT NOT NULL,
                PRIMARY KEY (ip, mac)
            )
        """)
        now = datetime.now(timezone.utc).isoformat()
        connection.executemany("""
            INSERT INTO devices (ip, mac, first_seen, last_seen)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(ip, mac) DO UPDATE SET last_seen = excluded.last_seen
        """, [(device.ip, device.mac, now, now) for device in devices])


def read_history(ip: str, mac: str, path: Path | None = None):
    db = path or database_path()
    if not db.exists():
        return None
    with sqlite3.connect(db) as connection:
        return connection.execute("SELECT first_seen, last_seen FROM devices WHERE ip = ? AND mac = ?", (ip, mac)).fetchone()


def _events(connection):
    connection.execute("CREATE TABLE IF NOT EXISTS cache_events (id INTEGER PRIMARY KEY, observed TEXT, event TEXT, ip TEXT, mac TEXT, scope TEXT)")

def record_changes(appeared, absent, scope, path=None):
    db = path or database_path()
    db.parent.mkdir(parents=True, exist_ok=True)
    now = datetime.now(timezone.utc).isoformat()
    with sqlite3.connect(db) as connection:
        _events(connection)
        connection.executemany("INSERT INTO cache_events (observed,event,ip,mac,scope) VALUES (?,?,?,?,?)", [(now, event, ip, mac, scope) for event, pairs in [('Appeared', appeared), ('Absent', absent)] for ip, mac in sorted(pairs)])
        connection.execute("DELETE FROM cache_events WHERE id NOT IN (SELECT id FROM cache_events ORDER BY id DESC LIMIT 10000)")

def recent_changes(path=None):
    db = path or database_path()
    if not db.exists():
        return []
    with sqlite3.connect(db) as connection:
        _events(connection)
        return connection.execute("SELECT observed,event,ip,mac,scope FROM cache_events ORDER BY id DESC LIMIT 500").fetchall()


def device_history(mac, path=None):
    db = path or database_path()
    if not db.exists():
        return [], []
    with sqlite3.connect(db) as connection:
        _events(connection)
        exists = connection.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='devices'").fetchone()
        observations = connection.execute("SELECT ip, first_seen, last_seen FROM devices WHERE mac=? ORDER BY last_seen DESC LIMIT 100", (mac,)).fetchall() if exists else []
        events = connection.execute("SELECT observed,event,ip,scope FROM cache_events WHERE mac=? ORDER BY id DESC LIMIT 100", (mac,)).fetchall()
        return observations, events
