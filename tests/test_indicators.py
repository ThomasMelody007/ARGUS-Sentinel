from sentinel.indicators import review_observations

def row(ip, mac):
    return (ip, mac)

def test_duplicate_ip():
    assert review_observations([row('192.168.1.2','aa'),row('192.168.1.2','bb')])[0][0] == 'Multiple MACs for IP'

def test_change():
    assert review_observations([row('192.168.1.2','bb')],[row('192.168.1.2','aa')])[0][0] == 'IP/MAC association changed'

def test_unchanged():
    rows = [row('192.168.1.2','aa')]
    assert review_observations(rows,rows) == []
