"""Risk engine HTTP service. POST /enrich, POST /score, POST /assess (enrich+score)."""
from __future__ import annotations

import os

from fastapi import FastAPI
from pydantic import BaseModel

from .contract import CONTRACT_VERSION, IOC, RiskInput, RiskOutput
from .engine import score
from .enrichment import enrich, source_modes
from .settings import RiskSettings

app = FastAPI(title="Sentinel Core Risk Engine", version=CONTRACT_VERSION)


class AssessRequest(BaseModel):
    ioc: IOC
    context: dict | None = None  # optional local telemetry (e.g. Wazuh attempt counts)


@app.get("/health")
def health():
    s = RiskSettings()
    return {"status": "ok", "contract_version": CONTRACT_VERSION, "sources": source_modes(),
            "thresholds": {"malicious": s.malicious_threshold, "suspicious": s.suspicious_threshold}}


@app.post("/enrich")
async def enrich_ep(req: AssessRequest):
    return {"ioc": req.ioc, "enrichment_results": await enrich(req.ioc, req.context)}


@app.post("/score", response_model=RiskOutput)
def score_ep(payload: RiskInput):
    return score(payload)


@app.post("/assess", response_model=RiskOutput)
async def assess(req: AssessRequest):
    results = await enrich(req.ioc, req.context)
    return score(RiskInput(ioc=req.ioc, enrichment_results=results))


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host=os.getenv("RISK_ENGINE_HOST", "0.0.0.0"), port=int(os.getenv("RISK_ENGINE_PORT", "8081")))
