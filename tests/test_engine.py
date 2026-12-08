import pytest
from riskengine import score
from riskengine.contract import EnrichmentResult
from riskengine.settings import RiskSettings

IOC = {"type": "ip", "value": "203.0.113.9"}


def r(src, hint, status="ok"):
    return EnrichmentResult(source=src, score_hint=hint, status=status)


def test_no_sources_is_benign_zero():
    out = score({"ioc": IOC, "enrichment_results": []})
    assert out.score == 0 and out.verdict.value == "benign"


@pytest.mark.parametrize("hints,verdict", [
    ({"virustotal": 100, "abuseipdb": 100, "wazuh": 74}, "malicious"),
    ({"virustotal": 40, "abuseipdb": 50, "wazuh": 40}, "suspicious"),
    ({"virustotal": 0, "abuseipdb": 5, "wazuh": 10}, "benign"),
])
def test_verdict_bands(hints, verdict):
    out = score({"ioc": IOC, "enrichment_results": [r(k, v) for k, v in hints.items()]})
    assert out.verdict.value == verdict and 0 <= out.score <= 100 and out.reason


def test_errors_and_no_opinion_are_ignored():
    out = score({"ioc": IOC, "enrichment_results": [r("abuseipdb", 80), r("virustotal", None), r("urlhaus", 0, "error")]})
    assert out.score == 80


def test_threshold_is_env_driven(monkeypatch):
    monkeypatch.setenv("RISK_MALICIOUS_THRESHOLD", "95")
    out = score({"ioc": IOC, "enrichment_results": [r("abuseipdb", 90)]}, RiskSettings())
    assert out.verdict.value == "suspicious"
