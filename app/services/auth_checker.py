# app/services/auth_checker.py

from concurrent.futures import ThreadPoolExecutor
import os
import dns.resolver

DEFAULT_NAMESERVERS = [
    ns.strip()
    for ns in os.getenv("DNS_NAMESERVERS", "8.8.8.8,1.1.1.1").split(",")
    if ns.strip()
]


def _resolve_txt(name: str, lifetime: float = 3.0):
    resolver = dns.resolver.Resolver(configure=False)
    resolver.nameservers = DEFAULT_NAMESERVERS
    resolver.timeout = lifetime
    resolver.lifetime = lifetime
    return resolver.resolve(name, "TXT")


def check_spf_dkim_dmarc(sender_domain: str) -> dict:
    """
    Looks up real DNS records to check if the sender's domain
    has SPF, DKIM, and DMARC set up correctly.
    Returns pass/fail/not_found for each.
    """
    with ThreadPoolExecutor(max_workers=3) as pool:
        spf_fut = pool.submit(check_spf, sender_domain)
        dmarc_fut = pool.submit(check_dmarc, sender_domain)
        dkim_fut = pool.submit(check_dkim, sender_domain)
        return {
            "spf": spf_fut.result(),
            "dmarc": dmarc_fut.result(),
            "dkim": dkim_fut.result(),  # note: real DKIM verification needs the signed email, this checks selector presence only
        }


def check_spf(domain: str) -> str:
    """SPF records live in TXT records starting with 'v=spf1'"""
    try:
        answers = _resolve_txt(domain)
        for rdata in answers:
            txt = rdata.to_text()
            if "v=spf1" in txt:
                return "present"
        return "missing"
    except dns.resolver.NXDOMAIN:
        return "domain_not_found"
    except dns.resolver.NoAnswer:
        return "missing"
    except Exception as e:
        return f"error: {str(e)}"


def check_dmarc(domain: str) -> str:
    """DMARC records live at _dmarc.<domain> as TXT records"""
    try:
        dmarc_domain = f"_dmarc.{domain}"
        answers = _resolve_txt(dmarc_domain)
        for rdata in answers:
            txt = rdata.to_text()
            if "v=DMARC1" in txt:
                # Extract the policy (p=none / p=quarantine / p=reject)
                if "p=reject" in txt:
                    return "present_strict"
                elif "p=quarantine" in txt:
                    return "present_moderate"
                else:
                    return "present_weak"
        return "missing"
    except dns.resolver.NXDOMAIN:
        return "domain_not_found"
    except dns.resolver.NoAnswer:
        return "missing"
    except Exception as e:
        return f"error: {str(e)}"


def _check_dkim_selector(domain: str, selector: str) -> bool:
    try:
        dkim_domain = f"{selector}._domainkey.{domain}"
        answers = _resolve_txt(dkim_domain)
        for rdata in answers:
            if "v=DKIM1" in rdata.to_text():
                return True
    except Exception:
        pass
    return False


def check_dkim(domain: str, common_selectors=None) -> str:
    """
    Real DKIM verification requires checking the cryptographic signature
    against the actual email, which is complex. For the hackathon,
    we do a simplified check: does a DKIM selector exist in DNS at all?
    """
    if common_selectors is None:
        common_selectors = ["default", "google", "selector1", "selector2", "k1"]

    with ThreadPoolExecutor(max_workers=len(common_selectors)) as pool:
        results = list(pool.map(lambda sel: _check_dkim_selector(domain, sel), common_selectors))

    return "present" if any(results) else "not_found_or_unknown_selector"