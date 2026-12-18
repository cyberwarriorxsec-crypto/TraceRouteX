# test_parser.py
# from app.services.email_parser import parse_email
# test_parser.py
import json
from pathlib import Path
from email_parser import parse_email
 
# 1. Read the .eml file content
sample = Path(r"E:\email-forensic-platform\Other's\test message for you.eml").read_text(encoding="utf-8", errors="ignore")

# 2. Parse the email first
result = parse_email(sample)
print(result)

# 3. Save the dictionary result into the JSON file
result_path = Path(r"E:\email-forensic-platform\Other's\result1.json")
with open(result_path, "w", encoding="utf-8") as fp:
    json.dump(result, fp, indent=4)
