# ARGUS Sentinel

**Intelligence through observation.**

ARGUS Sentinel is an early-stage, Windows-first network intelligence desktop application developed by **ARGUS Intelligence**.

> **Status: v0.2.5 prototype.** The current build reads the local Windows ARP cache and records observed devices in SQLite. It does **not** yet perform active subnet discovery, continuous monitoring, packet capture, bandwidth analysis, threat detection or AI analysis.

## Features available now
- Double-click device details and persistent local custom names (keyed by MAC address)
- Adjustable table columns, full-text tooltips, current-subnet filter and separate cached-device counts
- Numerical IP sorting, current-subnet labels, conservative MAC identity hints and refresh activity indicator
- Local IPv4 interface and subnet inventory
- Searchable, sortable device table with MAC address type classification
- Active Nmap scanning and hostname resolution remain planned
- Dark-themed native Windows dashboard (PySide6)
- Read-only local Windows ARP cache listing with IP and MAC addresses
- Local SQLite device history (first/last observation)
- Background worker to keep the interface responsive
- Automated scanner parser tests and Windows CI checks

## Run on Windows

Install Python 3.12+, download and extract the [ZIP](https://github.com/ThomasMelody007/ARGUS-Sentinel/archive/refs/heads/main.zip), then double-click `install.bat` followed by `run.bat`. Alternatively, use PowerShell:

```powershell
git clone https://github.com/ThomasMelody007/ARGUS-Sentinel.git
cd ARGUS-Sentinel
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe run.py
```

Use **Refresh devices** to read Windows' currently cached network neighbours. Results can be incomplete or stale; an ARP-cache entry is not proof a device is currently online.

## Project direction

Inspired by the capabilities of [NetAlertX](https://github.com/netalertx/NetAlertX), [WatchYourLAN](https://github.com/aceberg/WatchYourLAN) and [ntopng](https://github.com/ntop/ntopng).

Planned functionality includes network topology, device history and alerts, optional Nmap-based discovery, opt-in packet capture, traffic intelligence and an explainable AI assistant. See [roadmap](docs/ROADMAP.md).

**Attribution:** The prototype is original code. No third-party code from those repositories has been copied. Third-party integrations and redistributions will require licence review and appropriate notices.

## Privacy and safety

Only inspect networks you own or are explicitly authorised to assess. The initial version uses a read-only local operating-system cache, does not probe remote devices and stores observations locally. No telemetry or cloud service is included.

## Development

```powershell
py -m pip install pytest
py -m pytest -q
```

© 2026 ARGUS Intelligence. All rights reserved for original code unless a licence is added. Dependencies retain their own licences.

## Offline vendor lookup
Download IEEE registry CSV files from https://standards-oui.ieee.org/oui/oui.csv (MA-L), https://standards-oui.ieee.org/oui28/mam.csv (MA-M), or https://standards-oui.ieee.org/oui36/oui36.csv (MA-S). Use Import vendor CSV in the app. Imports merge and persist locally. No registry is bundled. Registered organization is not necessarily the device manufacturer; private MACs are not attributed. Category hints are limited to local computer and VRRP router. Hostnames and active scanning remain pending.

Installation now automatically downloads IEEE registries if no local vendor database exists. Use Update vendor database to refresh all three registries. Downloads are optional for app operation; existing data is retained on failed downloads. Manual CSV import remains available. Only public registry files are requested; device addresses are not sent.

Vendor updates fall back to the public Wireshark manufacturer registry (https://www.wireshark.org/download/automated/data/manuf.gz) if IEEE downloads fail. No device addresses are transmitted. A successful fallback is displayed as 3/3 coverage; it is not three separate IEEE downloads. Avoid repeated updates within a week.

## Live cache monitoring
Click Start monitoring on a network you are authorised to monitor. Choose a 5–300 second refresh interval. Changes refer only to cached IP/MAC pairs on current subnets, not actual connectivity. Stop monitoring to disable automatic refresh. Device details show stored UTC observation timestamps. Monitoring starts disabled.

## Trust and activity
Select a device and click Set device trust to assign a local MAC label. Labels are not authentication and can carry across networks. Activity history displays up to 500 recent cache changes; the local database retains up to 10,000 events. Changes are recorded only during monitoring, with a new baseline when subnet scope changes. Identical subnets on different networks cannot be distinguished reliably.

## Desktop alerts
Enable desktop alerts explicitly and start monitoring. Newly appearing untrusted MAC addresses are grouped into one alert per refresh, with repeat MAC alerts suppressed until monitoring restarts or subnet scope changes. Initial baselines do not generate alerts. Windows notification settings may suppress delivery. These are cache observations, not intrusion detections. Refresh interval is saved locally.

## Workspace
The sidebar separates dashboard, inventory, activity, network overview and settings. Shared refresh and monitoring controls remain visible. Network groups represent cached observations, not physical links. Interactive topology is planned.

## Observation map
Open Network overview to inspect cached device nodes grouped by local IPv4 subnet membership. Click nodes for details, drag to pan, use Ctrl+wheel or zoom buttons, and Fit map to reset framing. Colours indicate manual trust labels. No physical links or connectivity are inferred.
