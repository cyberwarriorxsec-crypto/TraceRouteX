    # app/services/geoip_lookup.py
import requests
from app.services.abuseipdb_lookup import check_abuse_reputation
from app.services.vpn_check import check_vpn_proxy



def get_geo_info(ip: str) -> dict:
    if not ip:
        return {"error": "no_ip_provided"}
    try:
        response = requests.get(f"https://ipwho.is/{ip}", timeout=5)
        data = response.json()
        if not data.get("success", False):
            return {"error": data.get("message", "lookup_failed"), "raw": data}
        security = data.get("security", {})
        return {
            "raw_response": data,
            "risk_flags": build_risk_flags(security),
            "origin_risk_score": score_origin_risk(security),
            "rate_limit_remaining": data.get("rate", {}).get("remaining"),
        }
    except requests.RequestException as e:
        return {"error": f"request_failed: {str(e)}"}


def build_risk_flags(security: dict) -> list:
    flags = []
    if security.get("tor"): flags.append("tor_exit_node")
    if security.get("vpn"): flags.append("vpn_service")
    if security.get("proxy"): flags.append("proxy_detected")
    if security.get("hosting"): flags.append("datacenter_hosting")
    if security.get("anonymous"): flags.append("anonymized_connection")
    if security.get("relay"): flags.append("relay_service")
    return flags


def score_origin_risk(security: dict) -> float:
    risk = 0.0
    if security.get("tor"): risk += 0.4
    if security.get("vpn"): risk += 0.25
    if security.get("proxy"): risk += 0.25
    if security.get("hosting"): risk += 0.3
    if security.get("anonymous"): risk += 0.2
    if security.get("relay"): risk += 0.15
    return min(risk, 1.0)


KNOWN_HOSTING_KEYWORDS = [
    "hosting", "server", "cloud", "vps", "datacenter", "data center",
    "digitalocean", "ovh", "linode", "vultr", "aws", "amazon",
    "google cloud", "azure", "hetzner", "worldstream", "leaseweb",
    "contabo", "scaleway",
    # Tor relay operators
    "relayon", "for-privacy", "tor exit", "tor relay", "cia triad"
]


def guess_is_hosting_from_org(org: str, isp: str) -> bool:
    text = f"{org or ''} {isp or ''}".lower()
    return any(keyword in text for keyword in KNOWN_HOSTING_KEYWORDS)


def full_ip_forensics(ip: str) -> dict:
    geo = get_geo_info(ip)
    vpn = check_vpn_proxy(ip)  # ← NEW


    if geo.get("error"):
        return {"ip": ip, "error": geo["error"]}

    # Walk the nested structure correctly
    connection = geo.get("raw_response", {}).get("connection", {})
    org = connection.get("org", "")
    isp = connection.get("isp", "")
    hosting_heuristic = guess_is_hosting_from_org(org, isp)

    # 🔥 CALL ABUSEIPDB HERE — this is what you were missing
    abuse = check_abuse_reputation(ip)

    # Build combined flags from BOTH sources
    combined_flags = list(geo.get("risk_flags", []))  # ipwho.is flags (empty on free tier)
    
    if hosting_heuristic:
        combined_flags.append("datacenter_hosting_heuristic")
    
    if abuse.get("is_tor"):
        combined_flags.append("tor_exit_node_confirmed")
    
    if abuse.get("abuse_confidence_score", 0) >= 75:
        combined_flags.append(f"high_abuse_confidence_{abuse['abuse_confidence_score']}pct")
    elif abuse.get("abuse_confidence_score", 0) >= 50:
        combined_flags.append(f"moderate_abuse_confidence_{abuse['abuse_confidence_score']}pct")
    elif abuse.get("abuse_confidence_score", 0) >= 25:
        combined_flags.append(f"low_abuse_confidence_{abuse['abuse_confidence_score']}pct")
    
    if abuse.get("total_reports", 0) > 100:
        combined_flags.append(f"massive_report_volume_{abuse['total_reports']}_reports")
    elif abuse.get("total_reports", 0) > 10:
        combined_flags.append(f"notable_report_volume_{abuse['total_reports']}_reports")

    # Final risk score: take the higher of ipwho.is heuristic or AbuseIPDB confidence
    abuse_score = abuse.get("abuse_confidence_score", 0) / 100.0 if abuse.get("abuse_confidence_score") else 0.0
    final_score = max(geo.get("origin_risk_score", 0.0), abuse_score)

    # Add VPN/proxy flags from ipapi.co
    if vpn.get("is_vpn"):
        combined_flags.append("vpn_service_detected")
    if vpn.get("is_proxy"):
        combined_flags.append("proxy_detected")
    if vpn.get("is_hosting"):
        combined_flags.append("hosting_provider_detected")
    
    return {
        "ip": ip,
        "org": org,
        "isp": isp,
        "geo": geo,
        "abuse": abuse,  # ← now included in output
        "hosting_heuristic_match": hosting_heuristic,
        "combined_risk_flags": combined_flags,
        "origin_risk_score": final_score,  # now reflects AbuseIPDB data
        "vpn_check": vpn,  # ← new field

    }
    
    
        

    