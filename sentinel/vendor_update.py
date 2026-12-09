"""Download public IEEE registries without sending device information."""
import argparse
import tempfile
from pathlib import Path
from urllib.request import urlopen
from .vendors import VendorRegistry

URLS = (
    "https://standards-oui.ieee.org/oui/oui.csv",
    "https://standards-oui.ieee.org/oui28/mam.csv",
    "https://standards-oui.ieee.org/oui36/oui36.csv",
)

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
