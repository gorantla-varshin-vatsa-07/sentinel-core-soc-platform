"""Severity, confidence and risk — three separate numbers.

  severity   = potential impact. Starts from the detector's impact rating, then:
               +1 level for high/critical assets, +1 for a privileged account, critical on proven compromise.
  confidence = strength of evidence (0-100). Detector's confidence, +10 for threat intel that actually
               returned "malicious" from a LIVE provider (mock intel never changes confidence), +5 for prior
               incidents on the same entity.
  risk score = prioritisation (0-100), a weighted sum of factors, each 0-100:
                 severity, confidence, asset criticality, event volume, threat intel, history
               plus a compromise bonus. Weights come from RISK_W_* env vars; when a factor has no data
               (e.g. no threat intel configured) its weight is redistributed across the others.
A score is a prioritisation aid, not proof that an attacker is present.
"""
from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import Any

from . import settings
from .detectors import SEV_ORDER, Finding, bump

SEV_POINTS = {"low": 25, "medium": 50, "high": 75, "critical": 100}
ASSET_POINTS = {"low": 25, "medium": 50, "high": 75, "critical": 100}


def weights() -> dict[str, float]:
    return {
        "severity": settings.env_float("RISK_W_SEVERITY", 0.30),
        "confidence": settings.env_float("RISK_W_CONFIDENCE", 0.25),
        "asset": settings.env_float("RISK_W_ASSET", 0.15),
        "volume": settings.env_float("RISK_W_VOLUME", 0.10),
        "threat_intel": settings.env_float("RISK_W_THREAT_INTEL", 0.15),
        "history": settings.env_float("RISK_W_HISTORY", 0.05),
    }


def confidence_label(c: int) -> str:
    return "high" if c >= 75 else "medium" if c >= 50 else "low"


@dataclass
class Assessment:
    severity: str
    severity_reason: str
    confidence: int
    risk_score: int
    factors: list[dict[str, Any]] = field(default_factory=list)
    explanation: str = ""


def assess(f: Finding, asset_criticality: str = "medium", ti: list[dict] | None = None,
           prior_incidents: int = 0, event_count: int | None = None) -> Assessment:
    ti = ti or []
    # ---- severity (impact)
    sev = f.severity
    why = [f"detector impact rating: {f.severity}"]
    if f.compromise and sev != "critical":
        sev = "critical"
        why.append("evidence of successful compromise -> critical")
    if asset_criticality in ("high", "critical") and sev != "critical":
        sev = bump(sev)
        why.append(f"asset criticality {asset_criticality} -> +1 level")
    if f.evidence.get("privileged_account_targeted") and sev in ("low", "medium"):
        sev = bump(sev)
        why.append("privileged account targeted -> +1 level")

    # ---- confidence (evidence strength)
    conf = f.confidence
    live_bad = [r for r in ti if r.get("mode") == "live" and r.get("status") == "ok" and (r.get("score_hint") or 0) >= 70]
    if live_bad:
        conf = min(100, conf + 10)
    if prior_incidents:
        conf = min(100, conf + 5)

    # ---- risk (prioritisation)
    usable_ti = [r for r in ti if r.get("status") == "ok" and r.get("score_hint") is not None and r.get("mode") in ("live", "mock")]
    ti_points = max((r["score_hint"] for r in usable_ti), default=None)
    n = event_count if event_count is not None else len(f.events)
    vol = min(100, round(100 * math.log10(1 + n) / math.log10(1 + settings.env_int("RISK_VOLUME_SATURATION", 200))))
    factors = {
        "severity": SEV_POINTS[sev],
        "confidence": conf,
        "asset": ASSET_POINTS.get(asset_criticality, 50),
        "volume": vol,
        "threat_intel": ti_points,
        "history": 0 if not prior_incidents else (50 if prior_incidents < 3 else 100),
    }
    w = weights()
    active = {k: w[k] for k, v in factors.items() if v is not None}
    total_w = sum(active.values()) or 1
    raw = sum(factors[k] * active[k] / total_w for k in active)
    bonus = 15 if f.compromise else 0
    score = max(0, min(100, round(raw + bonus)))
    rows = []
    for k, v in factors.items():
        rows.append({"factor": k, "value": v, "weight": round(active.get(k, 0) / total_w, 3),
                     "points": round(v * active.get(k, 0) / total_w, 1) if v is not None else 0,
                     "note": ("no data — weight redistributed" if v is None else
                              ("MOCK threat intel (demo data, not real reputation)" if k == "threat_intel" and
                               any(r.get("mode") == "mock" for r in usable_ti) else ""))})
    if bonus:
        rows.append({"factor": "compromise_bonus", "value": bonus, "weight": 1, "points": bonus,
                     "note": "successful login/compromise evidence"})
    explanation = (f"Risk {score}/100 = " + " + ".join(f"{r['factor']} {r['points']}" for r in rows if r["points"])
                   + f". Severity {sev} ({'; '.join(why)}). Confidence {conf} ({confidence_label(conf)}).")
    return Assessment(severity=sev, severity_reason="; ".join(why), confidence=conf, risk_score=score,
                      factors=rows, explanation=explanation)


def severity_at_least(sev: str, minimum: str) -> bool:
    return SEV_ORDER.index(sev) >= SEV_ORDER.index(minimum)
