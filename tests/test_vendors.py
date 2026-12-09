from sentinel.vendors import VendorRegistry, category_hint

def test_import_and_lookup(tmp_path):
    source = tmp_path / "registry.csv"
    source.write_text("Assignment,Organization Name\n001122,Example\n001122334,Specific\n", encoding="utf-8")
    path = tmp_path / "vendors.json"
    registry = VendorRegistry(path)
    assert registry.import_csv(source) == 2
    assert VendorRegistry(path).lookup("00:11:22:33:44:55") == "Specific"
    assert registry.lookup("00:11:22:aa:bb:cc") == "Example"
    assert registry.lookup("02:11:22:33:44:55") == "Not attributable"
    assert category_hint("00:00:5e:00:01:01", "Current subnet") == "Virtual router"
