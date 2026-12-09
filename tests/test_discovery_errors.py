import subprocess
import pytest
from sentinel import scanner

def test_arp_timeout_is_reported(monkeypatch):
    monkeypatch.setattr(scanner.platform, "system", lambda: "Windows")
    def timeout(*args, **kwargs):
        raise subprocess.TimeoutExpired("arp", 10)
    monkeypatch.setattr(scanner.subprocess, "run", timeout)
    with pytest.raises(RuntimeError, match="Unable to read ARP"):
        scanner.discover()

def test_arp_nonzero_exit_is_reported(monkeypatch):
    monkeypatch.setattr(scanner.platform, "system", lambda: "Windows")
    monkeypatch.setattr(scanner.subprocess, "run", lambda *a, **k: subprocess.CompletedProcess([], 1, "", "error"))
    with pytest.raises(RuntimeError, match="exit 1"):
        scanner.discover()
