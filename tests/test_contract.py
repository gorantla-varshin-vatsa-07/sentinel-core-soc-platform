"""Guards the FROZEN contracts. If one of these fails you changed a schema every playbook depends on."""
from riskengine import CONTRACT_VERSION, RiskInput, RiskOutput
from socportal.models import INCIDENT_MODEL_VERSION, Incident


def test_risk_contract_fields_frozen():
    assert CONTRACT_VERSION.startswith("1.")
    assert set(RiskInput.model_fields) == {"ioc", "enrichment_results"}
    assert {"ioc", "enrichment_results", "score", "verdict", "reason"} <= set(RiskOutput.model_fields)


def test_incident_required_fields():
    assert INCIDENT_MODEL_VERSION.startswith("1.")
    required = {"id", "type", "severity", "attack_id", "status", "timeline", "iocs", "report_path"}
    assert required <= set(Incident.model_fields)


def test_incident_defaults():
    inc = Incident(type="ssh_bruteforce", severity="high", attack_id="T1110")
    assert inc.id.startswith("INC-") and inc.status.value == "new" and inc.report_path is None
