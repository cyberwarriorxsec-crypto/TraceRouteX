# app/services/origin_tracer.py
import re

KNOWN_WEBMAIL_RELAYS = [
    "outbound.protection.outlook.com", "protection.outlook.com",
    "google.com", "gmail.com", "yahoo.com", "mail.yahoo.com"
]

def extract_ips(received_chain: list) -> list:
    ip_pattern = r'\[?(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\]?'
    ips = []
    for hop in received_chain:
        found = re.findall(ip_pattern, hop)
        ips.extend(found)
    return ips

def trace_origin(received_chain: list) -> dict:
    for hop in received_chain:
        if any(relay in hop for relay in KNOWN_WEBMAIL_RELAYS):
            return {
                "ip": None,
                "confidence": "not_obtainable",
                "reason": "Routed through major webmail provider infrastructure",
                "flags": ["webmail_provider_relay"]
            }
    
    ips = extract_ips(received_chain)
    if ips:
        earliest_ip = ips[-1]  # last one found = oldest hop = closest to true origin
        return {"ip": earliest_ip, "confidence": "medium", "flags": []}
    
    return {"ip": None, "confidence": "unknown", "flags": ["no_ip_found"]}