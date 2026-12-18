# app/services/pipeline.py

from concurrent.futures import ThreadPoolExecutor
from app.services.auth_checker import check_spf_dkim_dmarc
from app.services.domain_checker import check_domain
from app.services.email_parser import parse_email
from app.services.geoip_lookup import full_ip_forensics
from app.services.origin_trace import trace_origin
from app.services.tor_check import is_tor_exit_node


def _extract_domain(address: str) -> str:
    if "@" not in (address or ""):
        return ""
    return address.split("@")[-1].strip().strip(">").lower()


def _compute_header_signals(parsed: dict, auth_result: dict) -> tuple[float, list[str]]:
    risk = 0.0
    correlations: list[str] = []

    spf = auth_result.get("spf")
    dmarc = auth_result.get("dmarc")
    dkim = auth_result.get("dkim")

    if spf in ("missing", "domain_not_found"):
        risk += 0.25
        correlations.append(f"SPF record issue ({spf})")
    if dmarc in ("missing", "domain_not_found", "present_weak"):
        risk += 0.2
        correlations.append(f"DMARC policy weakness ({dmarc})")
    if dkim == "not_found_or_unknown_selector":
        risk += 0.1

    sender_domain = (parsed.get("sender_domain") or "").lower()
    reply_domain = _extract_domain(parsed.get("reply_to", ""))
    return_domain = _extract_domain(parsed.get("return_path", ""))

    if reply_domain and sender_domain and reply_domain != sender_domain:
        risk += 0.25
        correlations.append(
            f"Reply-To domain ({reply_domain}) differs from From domain ({sender_domain})"
        )
    if return_domain and sender_domain and return_domain != sender_domain:
        risk += 0.15
        correlations.append(
            f"Return-Path domain ({return_domain}) differs from From domain ({sender_domain})"
        )

    return round(min(risk, 1.0), 3), correlations


def run_full_pipeline(raw_eml: str) -> dict:
    parsed = parse_email(raw_eml)
    sender_domain = (parsed.get("sender_domain") or "").strip()

    if sender_domain:
        with ThreadPoolExecutor(max_workers=2) as pool:
            auth_fut = pool.submit(check_spf_dkim_dmarc, sender_domain)
            domain_fut = pool.submit(check_domain, sender_domain)
            auth_result = auth_fut.result()
            domain_intel = domain_fut.result()
    else:
        auth_result = {"spf": "missing", "dmarc": "missing", "dkim": "missing"}
        domain_intel = {"domain": "", "error": "no_sender_domain"}

    origin = trace_origin(parsed.get("received_chain", []))

    ip = origin.get("ip")
    if ip:
        forensics = full_ip_forensics(ip)
        tor_listed = is_tor_exit_node(ip)
        if forensics.get("error"):
            origin["geo"] = None
            origin["forensics"] = forensics
            origin["origin_risk_score"] = 0.4 if tor_listed else 0.0
        else:
            origin["geo"] = forensics.get("geo")
            origin["forensics"] = forensics
            origin["origin_risk_score"] = forensics.get("origin_risk_score", 0.0)
        origin["is_tor_exit_node"] = tor_listed
    else:
        origin["geo"] = None
        origin["forensics"] = None
        origin["origin_risk_score"] = 0.0
        origin["is_tor_exit_node"] = False

    header_score, correlations = _compute_header_signals(parsed, auth_result)

    if domain_intel.get("suspicious_new_domain"):
        correlations.append(
            f"Newly registered sender domain ({domain_intel.get('whois_age_days')} days old)"
        )

    origin_risk = float(origin.get("origin_risk_score") or 0.0)
    if origin_risk >= 0.5:
        correlations.append(f"Elevated origin IP risk score ({origin_risk:.2f})")
    if origin.get("is_tor_exit_node"):
        correlations.append("Origin IP matches Tor bulk exit node list")

    domain_risk = 0.35 if domain_intel.get("suspicious_new_domain") else 0.0
    fused_score = round(min(1.0, 0.45 * header_score + 0.40 * origin_risk + 0.15 * domain_risk), 3)

    if correlations:
        explanation = "Risk indicators detected: " + "; ".join(correlations) + "."
    else:
        explanation = "No significant header, domain, or origin IP anomalies detected."

    return {
        "parsed": parsed,
        "auth_result": auth_result,
        "header_score": header_score,
        "origin": origin,
        "domain_intel": domain_intel,
        "correlations": correlations,
        "fused_score": fused_score,
        "explanation": explanation,
    }
