# app/services/domain_checker.py
import whois
from datetime import datetime, timezone

def check_domain(domain: str) -> dict:
    try:
        w = whois.whois(domain)
        created = w.creation_date
        if isinstance(created, list):
            created = created[0]
        if created is not None:
            now = datetime.now(timezone.utc) if created.tzinfo is not None else datetime.now()
            age_days = (now - created).days
        else:
            age_days = None
        return {
            "domain": domain,
            "whois_age_days": age_days,
            "registrar": w.registrar,
            "suspicious_new_domain": age_days is not None and age_days < 30
        }
    except Exception as e:
        return {"domain": domain, "error": str(e)}