# Email & IP Forensic Intelligence Platform

A FastAPI-based backend for **Email Forensics** and **IP Forensics** — analyzing raw `.eml` messages, verifying domain authentication (`SPF`, `DKIM`, `DMARC`), tracing origin IPs through `Received` header chains, and evaluating IP reputation, VPN/proxy/Tor usage, hosting infrastructure, and WHOIS domain age.

## Core Capabilities

### 1. Email Forensics
- **EML Parsing** (`app/services/email_parser.py`): Extracts `From`, `Reply-To`, `Return-Path`, `Subject`, `Message-ID`, `Date`, `Received` hop chain, plain-text body, and embedded URLs.
- **Email Authentication Verification** (`app/services/auth_checker.py`): Runs concurrent DNS TXT lookups for:
  - **SPF** (`v=spf1`)
  - **DMARC** (`_dmarc.<domain>`, classifying `present_strict`, `present_moderate`, and `present_weak`)
  - **DKIM** selector presence (`default`, `google`, `selector1`, `selector2`, `k1`)
- **Domain Age & Registrar Intelligence** (`app/services/domain_checker.py`): Queries WHOIS to calculate `whois_age_days`, identify `registrar`, and flag newly registered domains (`< 30` days).
- **Header Spoofing & Correlation** (`app/services/pipeline.py`): Detects mismatches between `From`, `Reply-To`, and `Return-Path` domains, combines signals into `header_score`, `origin_risk_score`, and `fused_score`, and produces human-readable `correlations` and `explanation`.

### 2. IP Forensics
- **Origin IP Tracing** (`app/services/origin_trace.py`): Extracts IPv4 addresses across `Received` headers, identifies the earliest hop IP, and flags emails routed through major webmail relay infrastructure (`KNOWN_WEBMAIL_RELAYS`).
- **Geolocation & Network Intelligence** (`app/services/geoip_lookup.py`): Queries `ipwho.is` for network/ASN metadata and security flags (`tor_exit_node`, `vpn_service`, `proxy_detected`, `datacenter_hosting`, `anonymized_connection`, `relay_service`).
- **Hosting & Datacenter Heuristics** (`app/services/geoip_lookup.py`): Matches organization and ISP names against `KNOWN_HOSTING_KEYWORDS` (VPS, cloud, datacenter, and Tor relay operators).
- **VPN / Proxy / Hosting Check** (`app/services/vpn_check.py`): Queries `ipapi.co` for `is_vpn`, `is_proxy`, `is_hosting`, `org`, `isp`, and `country_code`.
- **Tor Exit Node Verification** (`app/services/tor_check.py`): Checks IP addresses against the Tor Project bulk exit node list (`check.torproject.org/torbulkexitlist`).
- **Abuse Reputation Lookup** (`app/services/abuseipdb_lookup.py`): Queries AbuseIPDB v2 for `abuse_confidence_score`, `total_reports`, `is_whitelisted`, `is_tor`, and `usage_type`, merging findings into `combined_risk_flags` and `origin_risk_score`.

## Project Structure

```text
email-forensic-platform/
├── app/
│   ├── main.py                  # FastAPI application entrypoint (/ and /health)
│   ├── models/
│   │   └── forensics.py         # Pydantic schemas for Email & IP forensics
│   ├── routes/
│   │   └── forensics.py         # /api/v1 endpoints for email, domain, and IP analysis
│   ├── services/
│   │   ├── pipeline.py          # Unified Email + IP forensic correlation pipeline
│   │   ├── email_parser.py      # .eml header, body, and URL extraction
│   │   ├── auth_checker.py      # Concurrent SPF/DKIM/DMARC DNS lookups
│   │   ├── origin_trace.py      # Received-chain IP extraction & webmail relay check
│   │   ├── domain_checker.py    # WHOIS domain age and registrar intelligence
│   │   ├── geoip_lookup.py      # Full IP forensics (GeoIP + hosting + VPN + AbuseIPDB)
│   │   ├── abuseipdb_lookup.py  # AbuseIPDB v2 IP reputation lookup
│   │   ├── vpn_check.py         # VPN/proxy/hosting check via ipapi.co
│   │   └── tor_check.py         # Tor Project bulk exit list check
│   └── data/                    # Reserved for local datasets
├── frontend/                    # Reserved for frontend client
└── requirements.txt             # Python runtime dependencies
```

## Setup & Local Deployment

### 1. Environment Setup (Windows PowerShell)

```powershell
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

*(If `venv` is already present, activate it directly with `.\venv\Scripts\Activate.ps1`.)*

### 2. Environment Variables

Copy `.env.example` to `.env` and set your AbuseIPDB key:

| Variable | Description | Default |
|---|---|---|
| `ABUSEIPDB_API_KEY` | API key for AbuseIPDB v2 IP reputation checks | None (set in `.env`) |
| `DNS_NAMESERVERS` | Comma-separated DNS servers for SPF/DKIM/DMARC queries | `8.8.8.8,1.1.1.1` |

### 3. Run the API Server

```powershell
.\venv\Scripts\uvicorn.exe app.main:app --host 127.0.0.1 --port 8000
```

- Interactive Swagger UI: `http://127.0.0.1:8000/docs`
- Health check: `http://127.0.0.1:8000/health`

## API Endpoints

| Category | Method | Endpoint | Description |
|---|---|---|---|
| System | `GET` | `/` | Service status and documentation links |
| System | `GET` | `/health` | Health check (`{"status": "ok"}`) |
| Email Forensics | `POST` | `/api/v1/analyze` | Upload an `.eml` file (`multipart/form-data`, field `file`) for full email + origin IP forensics |
| Email Forensics | `POST` | `/api/v1/analyze/raw` | Submit raw `.eml` source text via JSON (`{"raw_eml": "..."}`) |
| Email / Domain | `GET` | `/api/v1/domain/{domain}` | Run SPF/DKIM/DMARC DNS checks and WHOIS domain age lookup |
| IP Forensics | `GET` | `/api/v1/ip/{ip}` | Run GeoIP, VPN/proxy/hosting, Tor exit list, and AbuseIPDB forensics on an IP |

### Example Requests

**Email Forensics — upload an `.eml` file (`curl`):**

```bash
curl -X POST http://127.0.0.1:8000/api/v1/analyze \
  -F "file=@sample.eml"
```

**Email Forensics — raw `.eml` JSON payload (PowerShell):**

```powershell
$body = @{ raw_eml = Get-Content -Raw "sample.eml" } | ConvertTo-Json
Invoke-RestMethod -Uri "http://127.0.0.1:8000/api/v1/analyze/raw" -Method Post -ContentType "application/json" -Body $body
```

**IP Forensics — inspect an IP address:**

```bash
curl http://127.0.0.1:8000/api/v1/ip/8.8.8.8
```

**Domain Forensics — check SPF/DKIM/DMARC and WHOIS:**

```bash
curl http://127.0.0.1:8000/api/v1/domain/google.com
```
