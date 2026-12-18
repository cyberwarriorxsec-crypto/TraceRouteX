# test_ipapi_direct.py
import requests
import json

ip = "212.8.253.37 "

# Try with headers
response = requests.get(
    f"https://ipapi.co/{ip}/json/",
    headers={"User-Agent": "Mozilla/5.0 (Email Forensics Tool)"},
    timeout=5
)

print("Status Code:", response.status_code)
print("Response Body:")
print(json.dumps(response.json(), indent=2))