"""Read-only ARP cache based local network discovery.

Uses Windows' built-in 'arp -a' command, rather than scanning remote hosts.
Only run on networks you own or are authorised to assess.
"""
from __future__ import annotations

import ipaddress
import platform
import re
import subprocess
from dataclasses import dataclass

ARP_LINE = re.compile(r"^\s*(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9a-fA-F:-]{17})\s+(dynamic|static)\s*$", re.I)


@dataclass(frozen=True)
class Device:
    ip: str
    mac: str
    source: str = "Windows ARP cache"


def parse_arp(text: str) -> list[Device]:
    devices: dict[str, Device] = {}
    for line in text.splitlines():
        match = ARP_LINE.match(line)
        if not match:
            continue
        ip, mac, kind = match.groups()
        try:
            address = ipaddress.ip_address(ip)
            if not address.is_private or address.is_multicast or address.is_loopback:
                continue
        except ValueError:
            continue
        if mac.lower().replace("-", ":") in {"ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00"}:
            continue
        devices[ip] = Device(ip=ip, mac=mac.lower().replace("-", ":"))
    return sorted(devices.values(), key=lambda item: ipaddress.ip_address(item.ip))


def discover() -> list[Device]:
    if platform.system() != "Windows":
        raise RuntimeError("ARP discovery requires Windows.")
    try:
        completed = subprocess.run(
            ["arp", "-a"], capture_output=True, text=True, timeout=10,
            check=False, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise RuntimeError(f"Unable to read ARP cache: {error}") from error
    if completed.returncode != 0:
        raise RuntimeError(f"ARP command failed (exit {completed.returncode}).")
    return parse_arp(completed.stdout)
