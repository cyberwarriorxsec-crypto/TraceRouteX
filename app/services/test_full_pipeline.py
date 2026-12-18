# test_full_pipeline.py
from app.services.geoip_lookup import full_ip_forensics
import json

# Test the VPN IP
result1 = full_ip_forensics("185.177.125.112")
print("=== VPN/Datacenter IP ===")
print(json.dumps(result1, indent=2))

print("\n\n")

# Test the Tor IP
result2 = full_ip_forensics("185.220.101.34")
print("=== Tor Exit Node ===")
print(json.dumps(result2, indent=2))  