# app/services/geoip_lookup.py (full corrected version)
import requests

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
    "contabo", "scaleway"
]

def guess_is_hosting_from_org(org: str, isp: str) -> bool:
    text = f"{org or ''} {isp or ''}".lower()
    return any(keyword in text for keyword in KNOWN_HOSTING_KEYWORDS)


def full_ip_forensics(ip: str) -> dict:
    geo = get_geo_info(ip)

    if geo.get("error"):
        return {"ip": ip, "error": geo["error"]}

    # ✅ FIXED: correctly walk the nested structure
    connection = geo.get("raw_response", {}).get("connection", {})
    org = connection.get("org", "")
    isp = connection.get("isp", "")
    hosting_heuristic = guess_is_hosting_from_org(org, isp)

    combined_flags = list(geo.get("risk_flags", []))  # start with API's own flags
    if hosting_heuristic and "datacenter_hosting" not in combined_flags:
        combined_flags.append("datacenter_hosting_heuristic")

    return {
        "ip": ip,
        "org": org,
        "isp": isp,
        "geo": geo,
        "hosting_heuristic_match": hosting_heuristic,
        "combined_risk_flags": combined_flags,
        "origin_risk_score": geo.get("origin_risk_score", 0.0),
    }