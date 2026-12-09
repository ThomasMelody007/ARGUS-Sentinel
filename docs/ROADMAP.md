# ARGUS Sentinel roadmap

## v0.1 — Desktop foundation
- [x] Windows desktop UI (PySide6)
- [x] Read-only Windows ARP cache discovery
- [x] SQLite device history
- [x] Parser tests and Windows CI
- [ ] Check behaviour on a real Windows network
- [ ] Add safe, explicitly configured subnet discovery
- [ ] Add MAC/vendor lookups and device naming

## v0.2 — Monitoring
- [ ] Scheduled refresh and online/offline transitions
- [ ] New device notifications and device history timeline
- [ ] Network topology map
- [ ] Optional WatchYourLAN or NetAlertX interoperability

## v0.3 — Traffic intelligence
- [ ] Npcap/TShark integration (opt-in with permissions)
- [ ] Live network flow and protocol charts
- [ ] Optional ntopng interoperability for supported deployments

## v0.4 — Security
- [ ] Optional authorised Nmap integration
- [ ] Auditable security alerts and report exports

## v0.5 — Intelligence
- [ ] Explainable AI-assisted network analysis; opt-in and privacy first

## v1.0 — Distribution
- [ ] Installer and portable ZIP
- [ ] Automatic update checks
- [ ] Documentation, signed build considerations, release checklist

## Upstream compatibility
We are **not** copying or merging NetAlertX, WatchYourLAN or ntopng code into this starter. Assess architectures, platform support, dependency licensing, and distribution duties before integration. Retain original notices and comply with copyleft requirements where relevant.
