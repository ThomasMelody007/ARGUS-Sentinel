"""Local interface inventory; no remote network probes."""
import ipaddress
import socket
import psutil

def local_interfaces():
    entries = []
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
                entries.append((name, iface))
    return entries

def interfaces() -> str:
    labels = [f"{name}: {iface.ip} ({iface.network})" for name, iface in local_interfaces()]
    return "Local interfaces: " + (" | ".join(labels) or "None detected")

def subnet_status(ip, entries):
    address = ipaddress.IPv4Address(ip)
    if any(address == iface.ip for _, iface in entries):
        return "This computer"
    if any(address in iface.network for _, iface in entries):
        return "Current subnet"
    return "Outside current subnets"

def ip_sort_key(ip):
    return int(ipaddress.IPv4Address(ip))

def identity_hint(mac):
    normalized = mac.lower().replace("-", ":")
    if normalized.startswith("00:00:5e:00:01:"):
        return "VRRP virtual router"
    if mac_type(mac) == "Locally administered":
        return "Private / virtual MAC; vendor uncertain"
    return "Unidentified"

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
