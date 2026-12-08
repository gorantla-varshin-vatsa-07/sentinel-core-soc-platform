# reports
`socreports/pdf.py` renders one PDF per incident from the incident model only (summary, risk rationale, IOCs, enrichment, timeline, recommendations). Output: `reports/output/<incident-id>.pdf` (git-ignored). Triggered by `POST /api/incidents/{id}/report` on the portal.
