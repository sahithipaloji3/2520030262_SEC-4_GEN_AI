"""
Phase 1 - FastAPI backend skeleton (Member B)
----------------------------------------------
Provides two endpoints:
  GET /health  -> confirms the server is running
  GET /alerts  -> returns dummy alerts from data/sample_alerts.json
Later phases will add: /approve/{id}, /stream (agent reasoning), /graph.
Run with:  uvicorn backend.main:app --reload
"""
import json                                   # to read the sample alerts file
from pathlib import Path                      # to build file paths that work on any OS

from fastapi import FastAPI                   # the web framework
from fastapi.middleware.cors import CORSMiddleware  # lets the React dashboard call this API

# Create the app. The title appears in the auto-generated docs at /docs.
app = FastAPI(title="Agentic SOC Backend")

# CORS: browsers block calls between different ports by default.
# The React dashboard (Vite) runs on port 5173, so we allow it explicitly.
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173"],  # only our dashboard is allowed
    allow_methods=["*"],                      # allow GET, POST, etc.
    allow_headers=["*"],
)

# Path to the sample alerts file (two folders up from this file, then /data)
DATA_FILE = Path(__file__).resolve().parent.parent / "data" / "sample_alerts.json"


@app.get("/health")
def health():
    """Simple check used to confirm the backend is alive."""
    return {"status": "ok"}


@app.get("/alerts")
def get_alerts():
    """Return the dummy alerts. In Phase 3 this will read real Wazuh alerts via MCP."""
    with open(DATA_FILE) as f:
        return json.load(f)
