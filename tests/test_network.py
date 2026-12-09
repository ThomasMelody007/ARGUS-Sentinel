from sentinel.network import mac_type

def test_mac_type():
    assert mac_type("02:00:00:00:00:01") == "Locally administered"
    assert mac_type("00:11:22:33:44:55") == "Globally administered"
    assert mac_type("01:00:00:00:00:01") == "Group address"
