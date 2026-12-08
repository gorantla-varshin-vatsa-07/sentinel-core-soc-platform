"""Incident PDF report. Reads ONLY the incident data model (portal/socportal/models.py)."""
from __future__ import annotations

from pathlib import Path

from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

INK = colors.HexColor("#0b1220")
ACCENT = colors.HexColor("#14b8a6")
SEV = {"critical": "#dc2626", "high": "#ea580c", "medium": "#ca8a04", "low": "#16a34a"}

ATTACK_NAMES = {"T1110": "Brute Force", "T1110.001": "Brute Force: Password Guessing",
                "T1110.003": "Brute Force: Password Spraying"}

RECOMMENDATIONS = {
    "ssh_bruteforce": [
        "Disable SSH password authentication; enforce key-based auth (PasswordAuthentication no).",
        "Disable direct root login (PermitRootLogin no) and restrict AllowUsers/AllowGroups.",
        "Keep the source IP blocked; review the block list for expiry policy.",
        "Check for any successful logins from the source IP around the alert window (Wazuh rule 5715).",
        "Consider moving SSH behind a VPN/WireGuard or enabling MFA (pam_google_authenticator).",
    ],
}


def _p(text, style):
    return Paragraph(str(text).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;"), style)


def _table(rows, widths, header=True):
    t = Table(rows, colWidths=widths, repeatRows=1 if header else 0)
    style = [("FONT", (0, 0), (-1, -1), "Helvetica", 8.5),
             ("VALIGN", (0, 0), (-1, -1), "TOP"),
             ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#cbd5e1")),
             ("BOTTOMPADDING", (0, 0), (-1, -1), 4), ("TOPPADDING", (0, 0), (-1, -1), 4)]
    if header:
        style += [("BACKGROUND", (0, 0), (-1, 0), INK), ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                  ("FONT", (0, 0), (-1, 0), "Helvetica-Bold", 8.5)]
    else:
        style += [("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#f1f5f9")),
                  ("FONT", (0, 0), (0, -1), "Helvetica-Bold", 8.5)]
    t.setStyle(TableStyle(style))
    return t


def _v(x):
    return x.value if hasattr(x, "value") else x


def _ts(dt):
    return dt.strftime("%Y-%m-%d %H:%M:%S UTC") if dt else "-"


def generate_incident_report(incident, out_dir: str | Path, actions: list[dict] | None = None,
                             runs: list[dict] | None = None, guidance: dict | None = None) -> Path:
    """incident: socportal.models.Incident. Every value printed comes from the stored incident and its
    response-action / playbook-run records; nothing is invented."""
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / f"{incident.id}.pdf"
    actions, runs, guidance = actions or [], runs or [], guidance or {}

    ss = getSampleStyleSheet()
    h1 = ParagraphStyle("h1", parent=ss["Title"], textColor=INK, alignment=TA_LEFT, fontSize=18, spaceAfter=2)
    h2 = ParagraphStyle("h2", parent=ss["Heading2"], textColor=INK, fontSize=12, spaceBefore=10, spaceAfter=4)
    body = ParagraphStyle("b", parent=ss["BodyText"], fontSize=9, leading=12)
    small = ParagraphStyle("s", parent=body, fontSize=8, leading=10)
    sev, status = _v(incident.severity), _v(incident.status)
    g = lambda name, default=None: getattr(incident, name, default)  # noqa: E731
    attack = f"{incident.attack_id} {g('attack_name') or ATTACK_NAMES.get(incident.attack_id, '')} ({incident.attack_tactic or '-'})" \
        if incident.attack_id else "Not mapped — evidence did not justify a specific ATT&CK technique"

    story = [
        _p("Sentinel Core Incident Report", h1),
        Paragraph(f'<font color="{SEV.get(sev, "#334155")}"><b>{sev.upper()}</b></font> &nbsp; '
                  f'{incident.id} &nbsp;·&nbsp; {_p(incident.title or incident.type, body).text}', body),
        Spacer(1, 6),
        _p("Summary", h2),
        _table([
            ["Incident ID", incident.id], ["Category", g("category") or incident.type],
            ["Severity (impact)", sev], ["Confidence (evidence)", f"{g('confidence', '-')} ({g('confidence_label') or '-'})"],
            ["Risk score (priority)", f"{incident.risk_score}/100" if incident.risk_score is not None else "-"],
            ["Status", status + (f" — {g('outcome')}" if g("outcome") else "")],
            ["Detection rule", f"{g('rule_id') or '-'} v{g('rule_version') or '-'}"],
            ["MITRE ATT&CK", _p(attack, small)],
            ["Origin", g("origin") or "-"], ["Assignee", g("assignee") or "-"],
            ["First seen", _ts(g("first_seen"))], ["Last seen", _ts(g("last_seen"))],
            ["Detected", _ts(g("detected_at") or incident.created_at)], ["Contained", _ts(g("contained_at"))],
            ["Closed", _ts(g("closed_at"))],
        ], [45 * mm, 125 * mm], header=False),
    ]
    if g("rationale"):
        story += [_p("Detection rationale", h2), _p(g("rationale"), body)]
    if g("severity_reason") or incident.risk_reason:
        story += [_p("Severity and risk explanation", h2), _p(f"Severity: {g('severity_reason') or '-'}", body),
                  _p(incident.risk_reason or "", body)]
        if g("risk_factors"):
            story.append(_table([["Factor", "Value", "Weight", "Points", "Note"]] +
                                [[f["factor"], "-" if f.get("value") is None else f["value"], f.get("weight"), f.get("points"),
                                  _p(f.get("note", ""), small)] for f in g("risk_factors")],
                                [32 * mm, 18 * mm, 18 * mm, 18 * mm, 84 * mm]))
    story += [_p("Affected assets", h2),
              _table([["Hosts", _p(", ".join(g("hosts") or ([incident.host] if incident.host else [])) or "-", small)],
                      ["Accounts", _p(", ".join(g("users") or []) or "-", small)],
                      ["Related events", str(g("event_count", 0))]], [45 * mm, 125 * mm], header=False)]
    if incident.iocs:
        story += [_p("Indicators", h2),
                  _table([["Type", "Value", "Role", "TI score", "Enforced block"]] +
                         [[i.type, _p(i.value, small), getattr(i, "role", None) or "-", "-" if i.score is None else i.score,
                           "yes (adapter confirmed)" if i.blocked else "no"] for i in incident.iocs],
                         [18 * mm, 72 * mm, 25 * mm, 20 * mm, 35 * mm])]
    ev = g("evidence") or {}
    if ev:
        story += [_p("Evidence", h2),
                  _table([[k.replace("_", " "), _p(str(v)[:400], small)] for k, v in ev.items()], [45 * mm, 125 * mm], header=False)]
    ti = g("threat_intel") or []
    if ti:
        story += [_p("Threat-intel enrichment", h2),
                  _table([["Indicator", "Source", "Mode", "Status", "Summary"]] +
                         [[_p(t.get("ioc", ""), small), t.get("source"), (t.get("mode") or "").upper(), t.get("status"),
                           _p(t.get("summary", ""), small)] for t in ti],
                         [35 * mm, 22 * mm, 20 * mm, 15 * mm, 78 * mm])]
    if runs:
        story += [_p("Playbook executions", h2),
                  _table([["Playbook", "Mode", "State", "Started"]] +
                         [[r.get("playbook_id"), r.get("mode"), r.get("state"), str(r.get("started_at", ""))[:19]] for r in runs],
                         [40 * mm, 30 * mm, 45 * mm, 55 * mm])]
    if actions:
        story += [_p("Response actions (attempted and confirmed outcomes)", h2),
                  _table([["Action", "Target", "Adapter", "Status", "Enforced", "Detail"]] +
                         [[a["action"], _p(a["target"], small), a["adapter"], a["status"], "yes" if a.get("confirmed") else "no",
                           _p(a.get("detail") or "", small)] for a in actions],
                         [22 * mm, 30 * mm, 17 * mm, 22 * mm, 15 * mm, 64 * mm])]
    rows = [["Time (UTC)", "Step", "Status", "Detail"]]
    for e in incident.timeline:
        rows.append([e.ts.strftime("%m-%d %H:%M:%S"), e.step, e.status, _p(e.detail, small)])
    story += [_p("Timeline", h2), _table(rows, [24 * mm, 22 * mm, 14 * mm, 110 * mm])]
    recs = (guidance.get("containment", []) + guidance.get("recovery", [])) or RECOMMENDATIONS.get(incident.type, [])
    if recs:
        story += [_p("Investigation and recovery recommendations", h2)] + [_p(f"• {r}", body) for r in recs]
    if g("notes"):
        story += [_p("Analyst notes", h2)] + [_p(f"{n.ts:%Y-%m-%d %H:%M} {n.author}: {n.text}", small) for n in g("notes")]
    story += [_p("Closure", h2), _p(f"Status {status}. " + (f"Reason: {g('closure_reason')}" if g("closure_reason") else "Not closed."), body),
              Spacer(1, 6), _p("A risk score is a prioritisation aid, not proof that an attacker is present. 'Enforced' is shown "
                               "only when a response adapter confirmed the change.", small)]

    def footer(canvas, doc):
        canvas.saveState()
        canvas.setFillColor(ACCENT)
        canvas.rect(0, A4[1] - 6 * mm, A4[0], 6 * mm, fill=1, stroke=0)
        canvas.setFillColor(colors.HexColor("#64748b"))
        canvas.setFont("Helvetica", 7.5)
        canvas.drawString(15 * mm, 10 * mm, f"Sentinel Core · {incident.id} · generated from stored incident data")
        canvas.drawRightString(A4[0] - 15 * mm, 10 * mm, f"Page {doc.page}")
        canvas.restoreState()

    doc = SimpleDocTemplate(str(path), pagesize=A4, leftMargin=15 * mm, rightMargin=15 * mm,
                            topMargin=15 * mm, bottomMargin=18 * mm, title=f"Sentinel Core {incident.id}")
    doc.build(story, onFirstPage=footer, onLaterPages=footer)
    return path
