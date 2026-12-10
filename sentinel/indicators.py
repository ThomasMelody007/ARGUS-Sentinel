"""Conservative cached-observation review rules, not attack detection."""
from collections import defaultdict

def review_observations(current, previous=None):
    findings = []
    by_ip = defaultdict(set)
    by_mac = defaultdict(set)
    for d in current:
        ip, mac = d[:2]
        if mac:
            by_ip[ip].add(mac.lower())
            by_mac[mac.lower()].add(ip)
    for ip, macs in sorted(by_ip.items()):
        if len(macs) > 1:
            findings.append(('Multiple MACs for IP',ip,' / '.join(sorted(macs)),'Unverified','Check cache age, DHCP and address conflicts'))
    for mac, ips in sorted(by_mac.items()):
        if len(ips) > 1:
            findings.append(('Multiple IPs for MAC',', '.join(sorted(ips)),mac,'Unverified','Check aliases, adapters or stale entries'))
    if previous is not None:
        old = defaultdict(set)
        for d in previous:
            if d[1]:
                old[d[0]].add(d[1].lower())
        for ip, macs in sorted(by_ip.items()):
            if ip in old and macs != old[ip]:
                findings.append(('IP/MAC association changed',ip,' / '.join(sorted(macs)),'Unverified','Compare DHCP leases and previous observations'))
    return findings
