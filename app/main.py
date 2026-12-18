# app/main.py
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.routes.forensics import router as forensics_router

app = FastAPI(
    title="Email Forensic Intelligence Platform",
    version="1.0.0",
    description="API for .eml header parsing, SPF/DKIM/DMARC verification, origin IP tracing, and domain intelligence.",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # tighten later
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(forensics_router)


@app.get("/")
def root() -> dict:
    return {
        "service": "Email Forensic Intelligence Platform",
        "status": "ok",
        "docs": "/docs",
        "health": "/health",
    }


@app.get("/health")
def health() -> dict:
    return {"status": "ok"}
