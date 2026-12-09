from sentinel.scanner import parse_arp


def test_parses_windows_arp_cache():
    content = """
Interface: 192.168.1.10 --- 0x12
  Internet Address      Physical Address      Type
  192.168.1.1           01-23-45-67-89-ab     dynamic
  224.0.0.22            01-00-5e-00-00-16     static
  192.168.1.255         ff-ff-ff-ff-ff-ff     static
"""
    devices = parse_arp(content)
    assert len(devices) == 1
    assert devices[0].ip == "192.168.1.1"
    assert devices[0].mac == "01:23:45:67:89:ab"


def test_ignores_invalid_entries():
    assert parse_arp("999.999.999.999  01-23-45-67-89-ab dynamic") == []
