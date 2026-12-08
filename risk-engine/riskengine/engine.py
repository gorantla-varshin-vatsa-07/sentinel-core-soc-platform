"""Scoring: weighted mean of source score_hints, plus a hard-evidence floor."""
from __future__ import annotations

from .contract import RiskInput, RiskOutput, Verdict
from .settings import RiskSettings


def _verdict(score: int, s: RiskSettings) -> Verdict:
    if score >= s.malicious_threshold:
        return Verdict.malicious
    if score >= s.suspicious_threshold:
        return Verdict.suspicious
    return Verdict.benign


def score(payload: RiskInput | dict, settings: RiskSettings | None = None) -> RiskOutput:
    s = settings or RiskSettings()
    data = payload if isinstance(payload, RiskInput) else RiskInput.model_validate(payload)

    usable = [r for r in data.enrichment_results if r.status == "ok" and r.score_hint is not None]
    if not usable:
        return RiskOutput(ioc=data.ioc, enrichment_results=data.enrichment_results, score=0,
                          verdict=Verdict.benign, reason="No enrichment source returned an opinion.")

    default_w = min(s.weights.values()) if s.weights else 0.1
    total_w = 0.0
    acc = 0.0
    parts = []
    for r in usable:
        w = s.weights.get(r.source, default_w)
        total_w += w
        acc += w * r.score_hint
        parts.append((r.source, r.score_hint, w))
    weighted = acc / total_w if total_w else 0.0

    # Hard-evidence floor: one very confident source shouldn't be diluted below "suspicious+".
    top = max(usable, key=lambda r: r.score_hint)
    floor = top.score_hint * 0.8 if top.score_hint >= 90 else 0.0
    final = int(round(max(weighted, floor)))
    final = max(0, min(100, final))
    verdict = _verdict(final, s)

    drivers = ", ".join(f"{src}={hint}" for src, hint, _ in sorted(parts, key=lambda p: -p[1]))
    why = f"Weighted score {weighted:.1f} from {len(usable)} source(s) [{drivers}]"
    if floor > weighted:
        why += f"; raised to {final} by high-confidence {top.source} evidence"
    why += f". Verdict {verdict.value} (malicious >= {s.malicious_threshold}, suspicious >= {s.suspicious_threshold})."
    return RiskOutput(ioc=data.ioc, enrichment_results=data.enrichment_results,
                      score=final, verdict=verdict, reason=why)
