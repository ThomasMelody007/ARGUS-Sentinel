"""Local interface inventory; no remote network probes."""
import ipaddress
import socket
import psutil

def interfaces() -> str:
    labels = []
    stats = psutil.net_if_stats()
    for name, addresses in psutil.net_if_addrs().items():
        if name not in stats or not stats[name].isup:
            continue
        for address in addresses:
            if address.family != socket.AF_INET or not address.netmask:
                continue
            try:
                iface = ipaddress.IPv4Interface(f"{address.address}/{address.netmask}")
            except ValueError:
                continue
            if not iface.ip.is_loopback:
                labels.append(f"{name}: {iface.ip} ({iface.network})")
    return "Local interfaces: " + (" | ".join(labels) or "None detected")

def mac_type(mac: str) -> str:
    try:
        first = int(mac.replace("-", ":").split(":")[0], 16)
    except ValueError:
        return "Unknown"
    if first & 1:
        return "Group address"
    if first & 2:
        return "Locally administered"
    return "Globally administered"
