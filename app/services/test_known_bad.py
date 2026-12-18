# test_known_bad.py
from app.services.geoip_lookup import full_ip_forensics
import json

# A known spam/malware IP (pick any from AbuseIPDB's top reported list)
result = full_ip_forensics("185.220.101.34")  # Example — this is a Tor exit node
print(json.dumps(result, indent=2))