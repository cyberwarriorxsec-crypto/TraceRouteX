# app/services/tor_check.py
import requests

_tor_ip_cache = None

def is_tor_exit_node(ip: str) -> bool:
    global _tor_ip_cache
    if _tor_ip_cache is None:
        try:
            resp = requests.get("https://check.torproject.org/torbulkexitlist", timeout=5)
            _tor_ip_cache = set(resp.text.strip().split("\n"))
        except requests.RequestException:
            _tor_ip_cache = set()
    return ip in _tor_ip_cache