"""Offline IEEE registry lookup. No network requests."""
import csv
import json
import re
from pathlib import Path
from .storage import database_path
from .network import mac_type, identity_hint

class VendorRegistry:
    def __init__(self, path=None):
        self.path = Path(path) if path else database_path().with_name("vendors.json")
        self.entries = {}
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                self.entries = {k:v for k,v in data.items() if isinstance(k,str) and isinstance(v,str)}
        except (OSError, ValueError):
            pass

    def import_csv(self, path):
        entries = {}
        with open(path, encoding="utf-8-sig", newline="") as handle:
            reader = csv.DictReader(handle)
            if not {"Assignment", "Organization Name"}.issubset(reader.fieldnames or []):
                raise ValueError("Expected IEEE CSV with Assignment and Organization Name columns.")
            for row in reader:
                prefix = re.sub(r"[-:]", "", row["Assignment"] or "").strip().upper()
                name = (row["Organization Name"] or "").strip()
                if len(prefix) in (6,7,9) and re.fullmatch(r"[0-9A-F]+", prefix) and name:
                    entries[prefix] = name
        if not entries:
            raise ValueError("No valid registry prefixes found.")
        merged = {**self.entries, **entries}
        self.path.parent.mkdir(parents=True, exist_ok=True)
        temp = self.path.with_suffix(".tmp")
        temp.write_text(json.dumps(merged, ensure_ascii=False), encoding="utf-8")
        temp.replace(self.path)
        self.entries = merged
        return len(entries)

    def lookup(self, mac):
        key = mac.replace(":", "").replace("-", "").upper()
        if not re.fullmatch(r"[0-9A-F]{12}", key):
            return "Unknown"
        if mac_type(mac) != "Globally administered":
            return "Not attributable"
        for size in (9,7,6):
            if key[:size] in self.entries:
                return self.entries[key[:size]]
        return "Unknown" if self.entries else "Import registry"

def category_hint(mac, subnet):
    if subnet == "This computer":
        return "Local computer"
    if identity_hint(mac) == "VRRP virtual router":
        return "Virtual router"
    return "Unknown"
