from sentinel.storage import record_changes, recent_changes

def test_activity(tmp_path):
    db = tmp_path / 'events.db'
    assert recent_changes(db) == []
    record_changes({('192.168.1.2','02:00:00:00:00:01')}, set(), '192.168.1.0/24', db)
    assert recent_changes(db)[0][1:] == ('Appeared','192.168.1.2','02:00:00:00:00:01','192.168.1.0/24')
