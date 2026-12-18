# test_geo2.py
import json
from app.services.geoip_lookup import get_geo_info
from app.services.pipeline import score_origin_risk  # or wherever you put it

result = get_geo_info("185.177.125.112")
print(result)
print("Risk score:", score_origin_risk(result))
print(json.dumps(result, indent=2))