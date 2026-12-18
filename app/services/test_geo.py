# test_geo.py
from pathlib import Path
import json

from app.services.pipeline import run_full_pipeline

sample = Path(r"E:\email-forensic-platform\Other's\test message for you.eml").read_text(encoding="utf-8", errors="ignore")

result = run_full_pipeline(sample)
print(json.dumps(result["origin"], indent=2))