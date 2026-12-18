# app/models/forensics.py
from typing import Any, Optional
from pydantic import BaseModel, Field


class RawEmailRequest(BaseModel):
    raw_eml: str = Field(..., min_length=1, description="Raw .eml message source text")


class EmailAnalysisResponse(BaseModel):
    parsed: dict[str, Any]
    auth_result: dict[str, Any]
    header_score: float
    origin: dict[str, Any]
    domain_intel: dict[str, Any]
    correlations: list[str]
    fused_score: float
    explanation: str


class DomainReportResponse(BaseModel):
    domain: str
    auth: dict[str, Any]
    whois: dict[str, Any]


class IPForensicsResponse(BaseModel):
    ip: str
    is_tor_exit_node: bool
    forensics: dict[str, Any]
    error: Optional[str] = None
