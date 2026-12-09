import ipaddress
from sentinel.network import subnet_status, ip_sort_key, identity_hint

def test_subnet():
    entries = [("WiFi", ipaddress.IPv4Interface("192.168.1.5/24"))]
    assert subnet_status("192.168.1.5", entries) == "This computer"
    assert subnet_status("192.168.1.20", entries) == "Current subnet"
    assert subnet_status("192.168.2.20", entries) == "Outside current subnets"

def test_numeric_sort():
    assert ip_sort_key("192.168.1.2") < ip_sort_key("192.168.1.10")

def test_identity_hint():
    assert identity_hint("00:00:5e:00:01:01") == "VRRP virtual router"
    assert identity_hint("02:00:00:00:00:01").startswith("Private")
