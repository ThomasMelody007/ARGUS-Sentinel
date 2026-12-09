import sqlite3
from sentinel.scanner import Device
from sentinel.storage import save_devices

def test_repeated_observation_preserves_first_seen(tmp_path):
    path = tmp_path / "nested" / "sentinel.db"
    device = Device("192.168.1.1", "02:00:00:00:00:01")
    save_devices([device], path)
    with sqlite3.connect(path) as conn:
        first = conn.execute("SELECT first_seen FROM devices").fetchone()[0]
    save_devices([device], path)
    with sqlite3.connect(path) as conn:
        rows = conn.execute("SELECT first_seen, last_seen FROM devices").fetchall()
    assert len(rows) == 1
    assert rows[0][0] == first
    assert rows[0][1] >= first
