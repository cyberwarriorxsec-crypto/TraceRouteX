# test_full_forensics.py
from app.services.geoip_lookup import full_ip_forensics
import json

result = full_ip_forensics("185.177.125.112")
result2 = full_ip_forensics("8.8.8.8")  # Google DNS - not a hosting/VPN provider in the typical sense
print(json.dumps(result2, indent=2))
print(json.dumps(result, indent=2))