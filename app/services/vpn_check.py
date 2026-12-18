# app/services/vpn_check.py
import requests

def check_vpn_proxy(ip: str) -> dict:
    """Uses ipapi.co's free VPN/proxy detection."""
    if not ip:
        return {"error": "no_ip_provided"}
    
    try:
        response = requests.get(f"https://ipapi.co/{ip}/json/", timeout=5)
        data = response.json()
        
        return {
            "is_vpn": data.get("vpn", False),
            "is_proxy": data.get("proxy", False),
            "is_hosting": data.get("hosting", False),
            "org": data.get("org", ""),
            "isp": data.get("isp", ""),
            "country_code": data.get("country_code", ""),
        }
    except requests.RequestException as e:
        return {"error": f"request_failed: {str(e)}"}