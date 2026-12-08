"""MITRE ATT&CK Navigator layer built from the incident store (layer format 4.5).
Open https://mitre-attack.github.io/attack-navigator/ -> Open Existing Layer -> upload the JSON."""
from __future__ import annotations

import json
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

TACTIC_SLUG = {"Credential Access": "credential-access", "Initial Access": "initial-access",
               "Execution": "execution", "Persistence": "persistence", "Privilege Escalation": "privilege-escalation", "Command and Control": "command-and-control",
               "Defense Evasion": "defense-evasion", "Discovery": "discovery", "Lateral Movement": "lateral-movement",
               "Exfiltration": "exfiltration", "Impact": "impact"}


def build_layer(incidents) -> dict:
    hits: dict[tuple[str, str], list] = defaultdict(list)
    for inc in incidents:
        if not inc.attack_id:   # unmapped detections are not coverage
            continue
        tactic = TACTIC_SLUG.get(inc.attack_tactic or "", "")
        hits[(inc.attack_id, tactic)].append(inc)
        if "." in inc.attack_id:  # roll sub-technique up to its parent too
            hits[(inc.attack_id.split(".")[0], tactic)].append(inc)

    techniques = []
    max_count = max((len(v) for v in hits.values()), default=1)
    for (tid, tactic), incs in sorted(hits.items()):
        latest = max(incs, key=lambda i: i.created_at)
        t = {"techniqueID": tid, "score": len(incs), "enabled": True, "showSubtechniques": "." not in tid,
             "comment": f"{len(incs)} incident(s); latest {latest.id} ({latest.severity.value})",
             "metadata": [{"name": "incidents", "value": ", ".join(i.id for i in incs[-10:])}]}
        if tactic:
            t["tactic"] = tactic
        techniques.append(t)

    return {
        "name": "Sentinel Core — techniques observed in incidents",
        "versions": {"attack": "16", "navigator": "5.1.0", "layer": "4.5"},
        "domain": "enterprise-attack",
        "description": f"Techniques that actually fired in Sentinel Core incidents (observed detections, not rule coverage). "
                       f"Generated {datetime.now(timezone.utc):%Y-%m-%d %H:%M UTC}",
        "sorting": 3,
        "layout": {"layout": "side", "showName": True, "showID": True},
        "hideDisabled": False,
        "techniques": techniques,
        "gradient": {"colors": ["#fde68a", "#f97316", "#b91c1c"], "minValue": 0, "maxValue": max(1, max_count)},
        "legendItems": [{"label": "Seen in Sentinel Core incidents", "color": "#f97316"}],
        "showTacticRowBackground": True, "tacticRowBackground": "#0b1220",
        "selectTechniquesAcrossTactics": True,
    }


def write_layer(incidents, path: str | Path) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(build_layer(incidents), indent=2, ensure_ascii=False), encoding="utf-8")
    return path
