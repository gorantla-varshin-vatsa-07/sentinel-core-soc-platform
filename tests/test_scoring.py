from datetime import datetime, timezone

from socportal.detectors import Finding
from socportal.events import NormalizedEvent
from socportal.scoring import assess


def finding(sev="medium", conf=60, n=10, compromise=False, **evidence):
    evs = [NormalizedEvent(ts=datetime(2026, 10, 28, tzinfo=timezone.utc), action="logon_failure", raw=str(i)).finalize() for i in range(n)]
    return Finding("SOC-BF-001", "1", "brute_force", "1.2.3.4", "t", sev, conf, "T1110.001", "", "", "r", evidence, evs,
                   compromise=compromise)


def test_severity_confidence_risk_are_separate_and_reproducible():
    a1, a2 = assess(finding()), assess(finding())
    assert (a1.severity, a1.confidence, a1.risk_score) == (a2.severity, a2.confidence, a2.risk_score)
    assert a1.severity == "medium" and a1.confidence == 60 and 0 < a1.risk_score < 100
    assert {f["factor"] for f in a1.factors} >= {"severity", "confidence", "asset", "volume", "threat_intel", "history"}


def test_missing_threat_intel_weight_is_redistributed():
    a = assess(finding())
    ti = next(f for f in a.factors if f["factor"] == "threat_intel")
    assert ti["value"] is None and ti["weight"] == 0 and "redistributed" in ti["note"]
    assert round(sum(f["weight"] for f in a.factors if f["factor"] != "compromise_bonus"), 2) == 1.0


def test_asset_criticality_and_compromise_raise_severity():
    assert assess(finding(), "critical").severity == "high"
    assert assess(finding(), "low").severity == "medium"
    c = assess(finding(compromise=True))
    assert c.severity == "critical" and any(f["factor"] == "compromise_bonus" for f in c.factors)


def test_mock_ti_raises_risk_but_never_confidence():
    mock = [{"ioc": "1.2.3.4", "source": "abuseipdb", "mode": "mock", "status": "ok", "score_hint": 95}]
    live = [{**mock[0], "mode": "live"}]
    base = assess(finding())
    m, l = assess(finding(), ti=mock), assess(finding(), ti=live)
    assert m.confidence == base.confidence and l.confidence == base.confidence + 10
    assert m.risk_score > base.risk_score
    assert any("MOCK" in f["note"] for f in m.factors)


def test_prior_incidents_raise_history_factor():
    assert assess(finding(), prior_incidents=3).risk_score > assess(finding()).risk_score
