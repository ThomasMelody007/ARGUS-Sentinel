"""Bounded local security review history."""
import sqlite3
import json
from datetime import datetime, timezone
from .storage import database_path

def connect(path=None):
    db = path or database_path()
    db.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(db)
    connection.execute("CREATE TABLE IF NOT EXISTS security_events (id INTEGER PRIMARY KEY, utc TEXT, kind TEXT, ip TEXT, mac TEXT, details TEXT)")
    return connection

def record(kind, ip, mac, details, path=None):
    with connect(path) as db:
        db.execute("INSERT INTO security_events(utc,kind,ip,mac,details) VALUES(?,?,?,?,?)",(datetime.now(timezone.utc).isoformat(),kind,ip,mac,json.dumps(details)))
        db.execute("DELETE FROM security_events WHERE id NOT IN (SELECT id FROM security_events ORDER BY id DESC LIMIT 5000)")

def recent(path=None):
    with connect(path) as db:
        return db.execute("SELECT utc,kind,ip,mac,details FROM security_events ORDER BY id DESC LIMIT 500").fetchall()

def latest_check(ip,mac,path=None):
    with connect(path) as db:
        row = db.execute("SELECT utc,details FROM security_events WHERE kind='Service check' AND ip=? AND mac=? ORDER BY id DESC LIMIT 1",(ip,mac)).fetchone()
    return (row[0],json.loads(row[1])) if row else None
