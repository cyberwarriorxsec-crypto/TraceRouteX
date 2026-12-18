# app/routes/forensics.py
from concurrent.futures import ThreadPoolExecutor
import ipaddress
from fastapi import APIRouter, File, HTTPException, UploadFile

from app.models.forensics import (
    DomainReportResponse,
    EmailAnalysisResponse,
    IPForensicsResponse,
    RawEmailRequest,
)
from app.services.auth_checker import check_spf_dkim_dmarc
from app.services.domain_checker import check_domain
from app.services.geoip_lookup import full_ip_forensics
from app.services.pipeline import run_full_pipeline
from app.services.tor_check import is_tor_exit_node

router = APIRouter(prefix="/api/v1", tags=["forensics"])


@router.post("/analyze", response_model=EmailAnalysisResponse)
def analyze_eml_file(file: UploadFile = File(...)) -> dict:
    raw_bytes = file.file.read()
    if not raw_bytes:
        raise HTTPException(status_code=400, detail="Uploaded .eml file is empty.")
    raw_eml = raw_bytes.decode("utf-8", errors="replace")
    return run_full_pipeline(raw_eml)


@router.post("/analyze/raw", response_model=EmailAnalysisResponse)
def analyze_raw_eml(payload: RawEmailRequest) -> dict:
    return run_full_pipeline(payload.raw_eml)


@router.get("/ip/{ip}", response_model=IPForensicsResponse)
def inspect_ip(ip: str) -> dict:
    try:
        ipaddress.ip_address(ip)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=f"Invalid IP address: {ip}") from exc

    forensics = full_ip_forensics(ip)
    tor_listed = is_tor_exit_node(ip)
    return {
        "ip": ip,
        "is_tor_exit_node": tor_listed,
        "forensics": forensics,
        "error": forensics.get("error"),
    }


@router.get("/domain/{domain}", response_model=DomainReportResponse)
def inspect_domain(domain: str) -> dict:
    cleaned = domain.strip().lower()
    if not cleaned or "." not in cleaned:
        raise HTTPException(status_code=400, detail=f"Invalid domain: {domain}")

    with ThreadPoolExecutor(max_workers=2) as pool:
        auth_fut = pool.submit(check_spf_dkim_dmarc, cleaned)
        whois_fut = pool.submit(check_domain, cleaned)
        return {
            "domain": cleaned,
            "auth": auth_fut.result(),
            "whois": whois_fut.result(),
        }
