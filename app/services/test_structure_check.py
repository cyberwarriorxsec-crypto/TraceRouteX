# test_structure_check.py
from app.services.geoip_lookup import get_geo_info
import json

result = get_geo_info("185.177.125.112")
print(json.dumps(result, indent=2))