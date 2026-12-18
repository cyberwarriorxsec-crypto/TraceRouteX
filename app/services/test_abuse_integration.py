# test_abuse_integration.py
from app.services.geoip_lookup import full_ip_forensics
import json

result = full_ip_forensics("185.177.125.112")
print(json.dumps(result, indent=2))