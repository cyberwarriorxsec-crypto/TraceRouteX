# app/services/abuseipdb_lookup.py
import os
from pathlib import Path
import requests


def _load_dotenv_key(var_name: str) -> str:
    val = os.getenv(var_name, "").strip()
    if val:
        return val
    env_path = Path(__file__).resolve().parents[2] / ".env"
    if env_path.is_file():
        for line in env_path.read_text(encoding="utf-8", errors="ignore").splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            if k.strip() == var_name:
                return v.strip().strip('"').strip("'")
    return ""


def check_abuse_reputation(ip: str) -> dict:
    if not ip:
        return {"error": "no_ip_provided"}

    api_key = _load_dotenv_key("ABUSEIPDB_API_KEY")
    if not api_key:
        return {"error": "missing_abuseipdb_api_key"}

    try:
        response = requests.get(
            "https://api.abuseipdb.com/api/v2/check",
            headers={"Key": api_key, "Accept": "application/json"},
            params={"ipAddress": ip, "maxAgeInDays": 90},
            timeout=5,
        )
        data = response.json().get("data", {})

        return {
            "abuse_confidence_score": data.get("abuseConfidenceScore"),  # 0-100
            "total_reports": data.get("totalReports"),
            "is_whitelisted": data.get("isWhitelisted"),
            "is_tor": data.get("isTor"),  # they DO give Tor detection free
            "usage_type": data.get("usageType"),  # e.g. "Data Center/Web Hosting/Transit"
            "domain": data.get("domain"),
            "country_code": data.get("countryCode"),
        }
    except requests.RequestException as e:
        return {"error": f"request_failed: {str(e)}"}
