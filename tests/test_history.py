from sentinel.storage import save_devices, read_history
from sentinel.scanner import Device

def test_history(tmp_path):
    path = tmp_path / 'history.db'
    assert read_history('192.168.1.2', '02:00:00:00:00:01', path) is None
    device = Device('192.168.1.2', '02:00:00:00:00:01')
    save_devices([device], path)
    first, last = read_history(device.ip, device.mac, path)
    save_devices([device], path)
    assert read_history(device.ip, device.mac, path)[0] == first
