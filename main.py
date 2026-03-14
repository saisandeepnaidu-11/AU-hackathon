"""
AI Prompt Injection Firewall — FastAPI Backend
Main entrypoint exposing REST API and serving static files.
"""

from __future__ import annotations

from fastapi import FastAPI, HTTPException
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

import sys
import os

# Ensure package imports resolve correctly when run from project root
sys.path.insert(0, os.path.dirname(__file__))

from firewall.core import analyze_prompt
from agent.simulator import generate_response
from storage.logger import init_db, save_log, get_logs, get_stats

# ---------------------------------------------------------------------------
# App initialisation
# ---------------------------------------------------------------------------
app = FastAPI(
    title="AI Prompt Injection Firewall",
    description="A security firewall that detects and blocks prompt injection attacks before they reach an LLM.",
    version="1.0.0",
)

# Initialise the SQLite database on startup
@app.on_event("startup")
async def startup_event():
    init_db()


# ---------------------------------------------------------------------------
# Request / Response models
# ---------------------------------------------------------------------------
class PromptRequest(BaseModel):
    prompt: str = Field(..., min_length=1, max_length=5000, description="The user prompt to evaluate.")


class PromptResponse(BaseModel):
    original_prompt: str
    sanitized_prompt: str
    attack_type: str
    risk_score: int
    threat_level: str
    action: str
    ai_response: str


# ---------------------------------------------------------------------------
# API Routes
# ---------------------------------------------------------------------------
@app.post("/api/prompt", response_model=PromptResponse, tags=["Firewall"])
async def evaluate_prompt(body: PromptRequest):
    """
    Analyse a prompt through the firewall engine.
    Returns risk score, action, and a simulated AI response.
    """
    result = analyze_prompt(body.prompt)

    # Generate mock AI response based on firewall decision
    ai_response = generate_response(
        prompt=result.sanitized_prompt,
        action=result.action,
        attack_type=result.attack_type,
    )

    # Persist the log entry
    save_log(
        prompt=result.original_prompt,
        attack_type=result.attack_type,
        risk_score=result.risk_score,
        action=result.action,
        threat_level=result.threat_level,
    )

    return PromptResponse(
        original_prompt=result.original_prompt,
        sanitized_prompt=result.sanitized_prompt,
        attack_type=result.attack_type,
        risk_score=result.risk_score,
        threat_level=result.threat_level,
        action=result.action,
        ai_response=ai_response,
    )


@app.get("/api/logs", tags=["Audit"])
async def fetch_logs(limit: int = 100):
    """Return recent audit log entries from SQLite."""
    if limit < 1 or limit > 500:
        raise HTTPException(status_code=400, detail="limit must be between 1 and 500")
    return {"logs": get_logs(limit=limit)}


@app.get("/api/stats", tags=["Dashboard"])
async def fetch_stats():
    """Return aggregated statistics for the security dashboard."""
    return get_stats()


@app.get("/api/health", tags=["System"])
async def health():
    return {"status": "ok", "service": "AI Prompt Injection Firewall"}


# ---------------------------------------------------------------------------
# Static file serving — must come AFTER API routes
# ---------------------------------------------------------------------------
BASE_DIR = os.path.dirname(__file__)
STATIC_DIR = os.path.join(BASE_DIR, "static")

# Serve dashboard.html explicitly before mounting the catch-all
@app.get("/dashboard", include_in_schema=False)
@app.get("/dashboard.html", include_in_schema=False)
async def dashboard():
    return FileResponse(os.path.join(STATIC_DIR, "dashboard.html"))

# Mount everything else in /static
app.mount("/", StaticFiles(directory=STATIC_DIR, html=True), name="static")


# ---------------------------------------------------------------------------
# Dev entrypoint
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    import uvicorn
    uvicorn.run("main:app", host="127.0.0.1", port=8000, reload=True)
