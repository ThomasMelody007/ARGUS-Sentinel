from sentinel.storage import device_history, record_changes

def test_device_history_filters_mac(tmp_path):
    db = tmp_path / 'history.db'
    assert device_history('a', db) == ([], [])
    record_changes({('192.168.1.2','a'), ('192.168.1.3','b')}, set(), 'local', db)
    observations, events = device_history('a', db)
    assert observations == []
    assert len(events) == 1
    assert events[0][1:] == ('Appeared','192.168.1.2','local')
