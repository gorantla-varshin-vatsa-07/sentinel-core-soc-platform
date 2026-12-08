"""Threat-intel enrichment client. Reuses the risk-engine adapters (VirusTotal, AbuseIPDB, URLhaus).

- Remote: POST {RISK_ENGINE_URL}/enrich when RISK_ENGINE_URL is set (Docker / 3-service mode).
- In-process: imports riskengine directly otherwise.
Only indicators (IPs, domains, URLs) are ever sent — never log lines, usernames or hostnames.
Private/reserved IPs are never sent. ENRICHMENT_MODE=off disables enrichment entirely.
"""
from __future__ import annotations

import ipaddress
import logging

import httpx

from . import settings

log = logging.getLogger("socshield.enrichment")


def _sendable(ioc: dict) -> bool:
    if ioc.get("type") == "ip":
        try:
            a = ipaddress.ip_address(ioc["value"])
            if settings.env("ENRICHMENT_MODE", "auto").lower() == "mock":
                return not (a in ipaddress.ip_network("10.0.0.0/8") or a in ipaddress.ip_network("172.16.0.0/12")
                            or a in ipaddress.ip_network("192.168.0.0/16") or a.is_loopback or a.is_link_local)
            return a.is_global   # live providers only ever see globally routable addresses
        except ValueError:
            return False
    return ioc.get("type") in ("domain", "url") and bool(ioc.get("value"))


async def enrich_iocs(iocs: list[dict], limit: int = 3) -> list[dict]:
    mode = settings.env("ENRICHMENT_MODE", "auto").lower()
    if mode == "off":
        return []
    out: list[dict] = []
    for ioc in [i for i in iocs if _sendable(i)][:limit]:
        payload = {"ioc": {"type": ioc["type"], "value": ioc["value"]}}
        try:
            url = settings.risk_engine_url()
            if url:
                async with httpx.AsyncClient(timeout=settings.env_float("ENRICHMENT_TIMEOUT_SECONDS", 10) + 5,
                                             trust_env=False) as c:
                    r = await c.post(f"{url}/enrich", json=payload)
                    r.raise_for_status()
                    results = r.json()["enrichment_results"]
            else:
                from riskengine.enrichment import enrich
                results = [x.model_dump(mode="json") for x in await enrich(payload["ioc"])]
        except Exception as exc:
            log.warning("enrichment failed for %s: %s", ioc["value"], exc)
            results = [{"source": "risk-engine", "mode": "live", "status": "error", "score_hint": None,
                        "summary": f"enrichment service unavailable: {type(exc).__name__}"}]
        for r in results:
            out.append({"ioc": ioc["value"], "ioc_type": ioc["type"], "source": r.get("source"), "mode": r.get("mode"),
                        "status": r.get("status"), "score_hint": r.get("score_hint"), "summary": r.get("summary", "")})
    return out
