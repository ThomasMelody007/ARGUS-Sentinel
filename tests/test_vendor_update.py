import io
from sentinel.vendor_update import update_registry
from sentinel.vendors import VendorRegistry

def test_partial_download(tmp_path):
    registry = VendorRegistry(tmp_path / "vendors.json")
    def opener(url, timeout):
        if "oui28" in url or "wireshark" in url:
            raise OSError("offline")
        return io.BytesIO(b"Assignment,Organization Name\n001122,Example\n")
    count, completed, errors = update_registry(registry, opener)
    assert (count, completed, len(errors)) == (1, 2, 2)
    assert registry.lookup("00:11:22:33:44:55") == "Example"


def test_fallback(tmp_path):
    import gzip
    registry = VendorRegistry(tmp_path / 'vendors.json')
    data = '\n'.join(f'{i:06X}\tVendor\tExample {i}' for i in range(1000))
    def opener(url, timeout):
        if 'wireshark' not in url:
            raise OSError('blocked')
        return io.BytesIO(gzip.compress(data.encode()))
    assert update_registry(registry, opener) == (1000, 3, [])
