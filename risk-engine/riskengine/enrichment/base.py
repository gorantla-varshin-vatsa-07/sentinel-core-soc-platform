from __future__ import annotations

import hashlib
import ipaddress
import json
from functools import lru_cache

import httpx
from pathlib import Path

from ..contract import IOC, EnrichmentResult

MOCK_FILE = Path(__file__).with_name("mock_intel.json")


@lru_cache(maxsize=1)
def _mock_db() -> dict:
    return json.loads(MOCK_FILE.read_text(encoding="utf-8"))


INTERNAL_NETS = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8",
                                                    "169.254.0.0/16", "100.64.0.0/10", "fc00::/7", "fe80::/10", "::1/128")]


def is_private_ip(value: str) -> bool:
    """Internal (RFC1918/loopback/link-local/CGNAT/ULA) addresses. Used for mock profiles."""
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False
    return any(ip in n for n in INTERNAL_NETS if n.version == ip.version)


def is_global_ip(value: str) -> bool:
    """Only globally routable addresses are ever sent to live third-party providers."""
    try:
        return ipaddress.ip_address(value).is_global
    except ValueError:
        return False


def mock_profile(ioc: IOC) -> dict:
    """Known entries from mock_intel.json; otherwise a stable profile derived from a hash."""
    db = _mock_db().get(ioc.type.value, {})
    if ioc.value in db:
        return db[ioc.value]
    if ioc.type.value == "ip" and is_private_ip(ioc.value):
        return {"vt_malicious": 0, "vt_suspicious": 0, "vt_harmless": 0, "abuse_confidence": 0,
                "abuse_reports": 0, "country": "LAN", "isp": "private range", "usage_type": "Reserved",
                "urlhaus_urls": 0}
    h = int(hashlib.sha256(ioc.value.encode()).hexdigest(), 16)
    return {"vt_malicious": h % 6, "vt_suspicious": (h >> 8) % 3, "vt_harmless": 50 + (h >> 16) % 30,
            "abuse_confidence": (h >> 24) % 60, "abuse_reports": (h >> 32) % 120, "country": "ZZ",
            "isp": "unknown (mock)", "usage_type": "unknown", "urlhaus_urls": 0}


class Source:
    name: str = "base"

    def __init__(self, settings):
        self.s = settings

    @property
    def api_key(self) -> str:
        return ""

    def mode(self) -> str:
        m = self.s.mode
        if m == "mock":
            return "mock"
        if m == "live":
            return "live"
        # auto: live when a key is set, otherwise the source is simply not configured.
        # Mock data is only ever used when ENRICHMENT_MODE=mock is chosen explicitly.
        return "live" if self.api_key else "unconfigured"

    def supports(self, ioc: IOC) -> bool:
        return True

    async def run(self, ioc: IOC, client) -> EnrichmentResult:
        if not self.supports(ioc):
            return EnrichmentResult(source=self.name, mode=self.mode(), status="skipped",
                                    summary=f"{ioc.type.value} not supported by {self.name}")
        mode = self.mode()
        if mode == "unconfigured":
            return EnrichmentResult(source=self.name, mode="unconfigured", status="skipped",
                                    summary=f"{self.name} not configured (no API key)")
        if mode == "live" and ioc.type.value == "ip" and not is_global_ip(ioc.value):
            return EnrichmentResult(source=self.name, mode="live", status="skipped",
                                    summary="non-global (private/reserved/documentation) address: not sent to third parties")
        try:
            if mode == "live":
                if not self.api_key:
                    return EnrichmentResult(source=self.name, mode="live", status="error",
                                            summary=f"ENRICHMENT_MODE=live but no API key for {self.name}")
                return await self.live(ioc, client)
            return self.mock(ioc)
        except httpx.TimeoutException:
            return EnrichmentResult(source=self.name, mode=mode, status="error",
                                    summary=f"{self.name} timed out after {self.s.timeout}s")
        except httpx.HTTPStatusError as exc:
            code = exc.response.status_code
            why = {401: "invalid API key", 403: "forbidden / key lacks permission",
                   429: "rate limited / quota exceeded"}.get(code, f"HTTP {code}")
            return EnrichmentResult(source=self.name, mode=mode, status="error", summary=f"{self.name}: {why}")
        except Exception as exc:  # a broken source must never break the playbook
            return EnrichmentResult(source=self.name, mode=mode, status="error",
                                    summary=f"{type(exc).__name__}: {exc}"[:300])

    def mock(self, ioc: IOC) -> EnrichmentResult:  # pragma: no cover - abstract
        raise NotImplementedError

    async def live(self, ioc: IOC, client) -> EnrichmentResult:  # pragma: no cover - abstract
        raise NotImplementedError
