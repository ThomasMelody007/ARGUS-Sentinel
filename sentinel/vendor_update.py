"""Download public IEEE registries without sending device information."""
import argparse
import csv
import re
import gzip
import io
import tempfile
from pathlib import Path
from urllib.request import urlopen
from .vendors import VendorRegistry

URLS = (
    "https://standards-oui.ieee.org/oui/oui.csv",
    "https://standards-oui.ieee.org/oui28/mam.csv",
    "https://standards-oui.ieee.org/oui36/oui36.csv",
)

FALLBACK = 'https://www.wireshark.org/download/automated/data/manuf.gz'

def fallback_csv(data, path):
    with gzip.GzipFile(fileobj=io.BytesIO(data)) as stream:
        raw = stream.read(32 * 1024 * 1024 + 1)
    if len(raw) > 32 * 1024 * 1024:
        raise ValueError('Expanded registry too large')
    rows = {}
    for line in raw.decode('utf-8').splitlines():
        parts = line.split('\t')
        if line.startswith('#') or len(parts) < 2:
            continue
        prefix, _, mask = parts[0].partition('/')
        size = int(mask) if mask else 24
        key = prefix.replace(':', '').replace('-', '').upper()[:size // 4]
        if size in (24, 28, 36) and len(key) == size // 4 and re.fullmatch(r'[0-9A-F]+', key):
            rows[key] = (parts[2] if len(parts) > 2 else parts[1]).strip()
    if len(rows) < 1000:
        raise ValueError('Fallback registry incomplete')
    with path.open('w', encoding='utf-8', newline='') as handle:
        writer = csv.writer(handle)
        writer.writerow(['Assignment', 'Organization Name'])
        writer.writerows(rows.items())

def update_registry(registry=None, opener=urlopen):
    registry = registry if registry is not None else VendorRegistry()
    successes, errors = [], []
    with tempfile.TemporaryDirectory() as directory:
        for index, url in enumerate(URLS):
            try:
                with opener(url, timeout=20) as response:
                    data = response.read(32 * 1024 * 1024 + 1)
                if len(data) > 32 * 1024 * 1024:
                    raise ValueError("Registry exceeds download limit")
                path = Path(directory) / f"{index}.csv"
                path.write_bytes(data)
                successes.append(registry.import_csv(path))
            except (OSError, ValueError) as error:
                errors.append(f"{url}: {error}")
        if errors:
            try:
                with opener(FALLBACK, timeout=20) as response:
                    data = response.read(32 * 1024 * 1024 + 1)
                if len(data) > 32 * 1024 * 1024:
                    raise ValueError('Fallback registry too large')
                path = Path(directory) / 'fallback.csv'
                fallback_csv(data, path)
                registry.import_csv(path)
                return len(registry.entries), 3, []
            except (OSError, ValueError, EOFError) as error:
                errors.append(f'Wireshark fallback: {error}')
    return len(registry.entries), len(successes), errors

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--if-missing", action="store_true")
    args = parser.parse_args()
    registry = VendorRegistry()
    if args.if_missing and registry.entries:
        print("Existing vendor database retained.")
        return 0
    count, completed, errors = update_registry(registry)
    print(f"Vendor database: {count} prefixes; {completed}/3 registries downloaded.")
    for error in errors:
        print(error)
    return 0 if completed == 3 else 1

if __name__ == "__main__":
    raise SystemExit(main())
