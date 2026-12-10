# Changelog

## v0.9.5 — Offline packet inspection and export
- Double-click to inspect supported packet header fields.
- Export filtered imported packets to PCAP with explicit payload disclosure confirmation.
- Original capture protected against accidental overwrite; mixed link types rejected.
- Live capture remains metadata-only; offline review retains at most 500 packets.

## v0.9.4 — Network report intelligence
- Import Nmap XML host, address, hostname and service observations.
- Filter offline capture headers and show local connection counts.
- Active Nmap execution, per-process bandwidth and topology changes remain outstanding.

## v0.9.1 — Local connection and capture review
- Local socket inventory with process names, endpoints, status and search.
- Offline PCAP/PCAPNG header review, limited to 500 packets.
- No per-process byte accounting or full packet decoding.

## v0.9.0 — Branding and release preparation
- Runtime vector eye emblem and application window icon.
- About and credits page with repository and changelog links.
- Manual/tag-triggered Windows portable build workflow with tests and compilation checks.
- Npcap remains an external prerequisite for packet capture; installer not yet included.

## v0.8.0 — Advanced intelligence workspace
- Dedicated ARGUS AI sidebar workspace with interactive offline topic queries.
- Heuristic review ordering, device/trust summaries and capture-session protocol statistics.
- Recent sample source frequency analysis; no payload retention or threat attribution.
- Existing security history and device profiles retained.

## v0.7.0 — Security history and ARGUS AI foundation
- Local SQLite security history, bounded to 5,000 records; view/export latest 500.
- Persist matching device service checks across restarts.
- Offline rule-based explanation of current findings and latest service check.
- No external AI API or confirmed threat attribution.

## v0.6.3 — Device security profiles
- Dedicated selectable device profile with identity, trust, review indicators and service observations.
- Retain latest service check per unambiguous IP/MAC association in memory (up to 500).
- Show timestamps and limitations; no vulnerability score or persistent history.

## v0.6.2 — Observation change indicators
- Review multiple MACs per IP, multiple IPs per MAC and changed IP/MAC associations across comparable cached snapshots.
- Findings included in existing security CSV export; no attack attribution.
- Reset scan permission when target selection changes.
- Add indicator rule tests.

## v0.6.1 — Authorised service checks
- Explicit opt-in single-device TCP checks for six common ports on cached private local addresses.
- Background worker, port-based service hints and CSV security review export.
- No vulnerability verification or automated attack detection.

## v0.6.0 — Cybersecurity centre
- Observation-based trust and scope review dashboard.
- Device review indicators and recommended manual checks.
- No vulnerability or attack detection claims.

## v0.5.2 — Protocol analysis
- Optional authorised interface capture with Scapy, non-promiscuous mode and bounded metadata history.
- Protocol counts, percentages, addresses, ports and packet lengths.
- Windows requires separately installed Npcap; no payload retention.

## v0.5.1 — Advanced traffic statistics
- Session byte and packet totals, time-weighted average rates and peak sampled rates.
- Export latest 3,600 interval samples to CSV.
- Skip counter resets and preserve accumulated statistics across sampling failures.
- Session resets on start, interface change or interface refresh; no persistent automatic history.

## v0.5.0 — Traffic intelligence
- Dedicated local interface traffic page with opt-in one-second sampling.
- Download/upload rates, OS byte totals and rolling 120-sample graph.
- Interface selection and refresh controls; no packet capture or per-device attribution.

## v0.4.4 — Device intelligence styling
- Replace boxed detail table with aligned, selectable text fields.
- Larger device heading, readable UTC timestamps, trust and event colours.
- Scrollable details and separated activity history; preserve existing name editing and map access.

## v0.4.3 — Device intelligence
- Dedicated device detail dialog with observation timestamps, historical IPs and per-MAC activity.
- Inspect selected devices from either map layout; preserve custom name editing.
- History is local and MAC-based, not verified identity. Hostname resolution remains planned.

## v0.4.2 — Spider map view
- Toggle between original grid and radial subnet grouping.
- Preserve device selection, trust colours, monitoring and zoom controls.
- Radial lines indicate grouping only, not physical connectivity.

## v0.4.1 — Interactive observation map
- Clickable device nodes grouped by actual local IPv4 subnet membership.
- Trust colours, device details, pan and zoom controls.
- Preserve original workspace and transparent label fix; no inferred physical topology.

## v0.4.0 — Workspace redesign
- Five-page sidebar workspace and shared monitoring controls.
- Dashboard counters, compact inventory and embedded activity history.
- Network observation groups and dedicated settings page.
- Interactive topology remains planned.

## v0.3.2 — Optional desktop alerts
- Opt-in Windows tray alerts for newly observed untrusted MAC addresses during monitoring.
- Aggregate alerts per refresh and suppress repeat MAC alerts within the monitoring session and subnet scope.
- Save refresh interval locally; monitoring and alerts remain disabled on startup.
- Display alert status in the app even when desktop messages are unavailable.

## v0.3.1 — Trust labels and activity history
- Manual persistent MAC trust labels: Unknown, Trusted, Review.
- Local cache change history with subnet scope and UTC timestamps.
- Reset comparison baseline when subnet scope changes; retain latest 10,000 events.
- Activity dialog displays latest 500 events.

## v0.3.0 — Live cache monitoring
- Optional periodic local ARP cache refresh with adjustable interval and start/stop controls.
- Display current-subnet cache appearance and absence counts relative to previous refresh.
- Show persisted first and last cached observation timestamps in device details.
- No active probing or online/offline inference.

## v0.2.6 — Vendor download fallback
- Use Wireshark public manufacturer registry when IEEE downloads fail.
- Validate fallback size and minimum entry count before merging into existing offline database.
- Preserve existing data if both sources fail.

## v0.2.5 — Automatic vendor database setup
- Download IEEE registries during installation when no local database exists.
- Add background vendor update button with partial failure reporting.
- Retain offline lookup and manual imports; failed downloads do not block installation.

## v0.2.4 — Offline vendor lookup
- Import and persist IEEE registry CSV files with longest-prefix lookup.
- Add registered vendor and conservative category columns.
- Hide redundant source and MAC type columns from the main table; retain them in details.
- No bundled registry, hostname resolution or active scanning.

## v0.2.3 — Device profiles
- Double-click a cached device to inspect its details and assign a persistent local custom name.
- Custom names are searchable and keyed by MAC address; randomized addresses may change.
- Vendor lookup, hostname resolution and active scanning remain pending.

## v0.2.2 — Inventory usability
- Add adjustable column widths and full-text tooltips.
- Add current-subnet-only filtering and separate cached-device counts.
- Manufacturer lookup, hostname resolution and active scanning remain pending.

## v0.2.1 — Device inventory refinement
- Sort IP addresses numerically.
- Distinguish current-subnet and outside-subnet cached addresses.
- Add conservative MAC identity hints and refresh activity indicator.
- Active scanning, hostname and full vendor lookup remain pending.

## v0.2.0 — Local discovery improvements
- Display local IPv4 interfaces and subnets.
- Add searchable, sortable device table and MAC address type classification.
- Keep discovery read-only; active scanning and vendor/hostname identification remain pending.

## v0.1.1 — Stability
- Report ARP command failures instead of displaying misleading empty results.
- Defer window closure until background discovery finishes.
- Filter broadcast and zero MAC addresses.
- Check Python version during installation and preserve launcher exit codes.
- Add database and discovery error tests.

## v0.1.0 — Foundation
- Windows dashboard, ARP cache discovery, SQLite storage and batch launchers.
