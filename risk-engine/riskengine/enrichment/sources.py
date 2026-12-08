"""VirusTotal, AbuseIPDB, URLhaus (mock + live) and local Wazuh context."""
from __future__ import annotations

from ..contract import IOC, IOCType, EnrichmentResult
from .base import Source, mock_profile


def _vt_hint(malicious: int, suspicious: int) -> int:
    return min(100, malicious * 8 + suspicious * 4)


class VirusTotal(Source):
    name = "virustotal"

    @property
    def api_key(self):
        return self.s.virustotal_key

    def mock(self, ioc):
        p = mock_profile(ioc)
        m, su = p["vt_malicious"], p["vt_suspicious"]
        return EnrichmentResult(source=self.name, mode="mock", score_hint=_vt_hint(m, su),
                                summary=f"{m} engines malicious, {su} suspicious",
                                data={"last_analysis_stats": {"malicious": m, "suspicious": su,
                                                              "harmless": p["vt_harmless"]}})

    async def live(self, ioc, client):
        path = {IOCType.ip: "ip_addresses", IOCType.domain: "domains",
                IOCType.hash: "files", IOCType.url: "urls"}[ioc.type]
        value = ioc.value
        if ioc.type == IOCType.url:
            import base64
            value = base64.urlsafe_b64encode(ioc.value.encode()).decode().strip("=")
        r = await client.get(f"{self.s.virustotal_url}/{path}/{value}",
                             headers={"x-apikey": self.api_key}, timeout=self.s.timeout)
        if r.status_code == 404:
            return EnrichmentResult(source=self.name, mode="live", score_hint=None, summary="not found in VT")
        r.raise_for_status()
        attrs = r.json().get("data", {}).get("attributes", {})
        st = attrs.get("last_analysis_stats", {})
        m, su = int(st.get("malicious", 0)), int(st.get("suspicious", 0))
        return EnrichmentResult(source=self.name, mode="live", score_hint=_vt_hint(m, su),
                                summary=f"{m} engines malicious, {su} suspicious",
                                data={"last_analysis_stats": st, "reputation": attrs.get("reputation"),
                                      "country": attrs.get("country"), "as_owner": attrs.get("as_owner")})


class AbuseIPDB(Source):
    name = "abuseipdb"

    @property
    def api_key(self):
        return self.s.abuseipdb_key

    def supports(self, ioc):
        return ioc.type == IOCType.ip

    def mock(self, ioc):
        p = mock_profile(ioc)
        return EnrichmentResult(source=self.name, mode="mock", score_hint=p["abuse_confidence"],
                                summary=f"confidence {p['abuse_confidence']}%, {p['abuse_reports']} reports, {p['country']}",
                                data={"abuseConfidenceScore": p["abuse_confidence"], "totalReports": p["abuse_reports"],
                                      "countryCode": p["country"], "isp": p["isp"], "usageType": p["usage_type"]})

    async def live(self, ioc, client):
        r = await client.get(f"{self.s.abuseipdb_url}/check",
                             params={"ipAddress": ioc.value, "maxAgeInDays": self.s.abuseipdb_max_age},
                             headers={"Key": self.api_key, "Accept": "application/json"}, timeout=self.s.timeout)
        r.raise_for_status()
        d = r.json().get("data", {})
        conf = int(d.get("abuseConfidenceScore", 0))
        return EnrichmentResult(source=self.name, mode="live", score_hint=conf,
                                summary=f"confidence {conf}%, {d.get('totalReports', 0)} reports, {d.get('countryCode')}",
                                data={k: d.get(k) for k in ("abuseConfidenceScore", "totalReports", "countryCode",
                                                            "isp", "usageType", "domain", "isTor", "lastReportedAt")})


class URLhaus(Source):
    name = "urlhaus"

    @property
    def api_key(self):
        return self.s.urlhaus_key

    def supports(self, ioc):
        return ioc.type in (IOCType.ip, IOCType.domain, IOCType.url)

    @staticmethod
    def _hint(urls: int, online: int):
        if urls == 0:
            return None  # absence of malware URLs is not evidence of innocence
        return 90 if online else 60

    def mock(self, ioc):
        n = mock_profile(ioc).get("urlhaus_urls", 0)
        return EnrichmentResult(source=self.name, mode="mock", score_hint=self._hint(n, n),
                                summary=f"{n} malware URLs hosted" if n else "no malware URLs (no opinion)",
                                data={"url_count": n})

    async def live(self, ioc, client):
        if ioc.type == IOCType.url:
            endpoint, form = "url/", {"url": ioc.value}
        else:
            endpoint, form = "host/", {"host": ioc.value}
        r = await client.post(f"{self.s.urlhaus_url}/{endpoint}", data=form,
                              headers={"Auth-Key": self.api_key}, timeout=self.s.timeout)
        r.raise_for_status()
        j = r.json()
        if j.get("query_status") != "ok":
            return EnrichmentResult(source=self.name, mode="live", score_hint=None,
                                    summary=f"query_status={j.get('query_status')}", data={})
        urls = j.get("urls", []) or ([j] if ioc.type == IOCType.url else [])
        online = sum(1 for u in urls if u.get("url_status") == "online")
        return EnrichmentResult(source=self.name, mode="live", score_hint=self._hint(len(urls), online),
                                summary=f"{len(urls)} malware URLs, {online} online",
                                data={"url_count": len(urls), "online": online})


def wazuh_context(context: dict | None, attempts_for_max: int) -> EnrichmentResult | None:
    """Local telemetry is a first-class signal: how hard is this IP hitting *us*?"""
    if not context:
        return None
    attempts = int(context.get("failed_attempts", 0) or 0)
    level = int(context.get("rule_level", 0) or 0)
    hint = min(100, round(attempts / max(1, attempts_for_max) * 100))
    if level >= 10:
        hint = max(hint, 50)
    return EnrichmentResult(source="wazuh", mode="local", score_hint=hint,
                            summary=f"{attempts} failed SSH logins, rule level {level}",
                            data={k: v for k, v in context.items() if v is not None})
