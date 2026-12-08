#!/usr/bin/env python3
"""Export the frozen contracts as JSON Schema into docs/contracts/ (run after any additive change)."""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
for p in ("risk-engine", "portal"):
    sys.path.insert(0, str(ROOT / p))

from riskengine.contract import CONTRACT_VERSION, RiskInput, RiskOutput  # noqa: E402
from socportal.events import EVENT_MODEL_VERSION, NormalizedEvent  # noqa: E402
from socportal.models import INCIDENT_MODEL_VERSION, Incident  # noqa: E402

out = ROOT / "docs" / "contracts"
out.mkdir(parents=True, exist_ok=True)
for name, model, ver in (("risk_input", RiskInput, CONTRACT_VERSION), ("risk_output", RiskOutput, CONTRACT_VERSION),
                         ("incident", Incident, INCIDENT_MODEL_VERSION),
                         ("normalized_event", NormalizedEvent, EVENT_MODEL_VERSION)):
    schema = model.model_json_schema()
    schema["$comment"] = f"SOCShield {name} v{ver} — frozen; additive optional fields only"
    (out / f"{name}.v{ver}.schema.json").write_text(json.dumps(schema, indent=2), encoding="utf-8")
    print(f"wrote docs/contracts/{name}.v{ver}.schema.json")
