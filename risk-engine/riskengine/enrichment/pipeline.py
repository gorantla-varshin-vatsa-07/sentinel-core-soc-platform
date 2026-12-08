from __future__ import annotations

import asyncio

import httpx

from ..contract import IOC, EnrichmentResult
from ..settings import EnrichmentSettings, RiskSettings
from .sources import AbuseIPDB, URLhaus, VirusTotal, wazuh_context

SOURCES = (VirusTotal, AbuseIPDB, URLhaus)


def source_modes(settings: EnrichmentSettings | None = None) -> dict[str, str]:
    s = settings or EnrichmentSettings()
    return {cls.name: cls(s).mode() for cls in SOURCES}


_CACHE: dict[tuple[str, str, str], tuple[float, EnrichmentResult]] = {}


def _cache_ttl() -> int:
    import os
    return int(os.getenv("ENRICHMENT_CACHE_SECONDS", "3600"))


async def _cached_run(src, ioc: IOC, client) -> EnrichmentResult:
    """Live results are cached per (source, ioc) to respect provider quotas. Errors are never cached."""
    import time
    key = (src.name, ioc.type.value, ioc.value)
    hit = _CACHE.get(key)
    if hit and time.time() - hit[0] < _cache_ttl():
        return hit[1].model_copy(update={"data": {**hit[1].data, "cached": True}})
    res = await src.run(ioc, client)
    if res.mode == "live" and res.status == "ok":
        _CACHE[key] = (time.time(), res)
    return res


async def enrich(ioc: IOC | dict, context: dict | None = None,
                 settings: EnrichmentSettings | None = None) -> list[EnrichmentResult]:
    s = settings or EnrichmentSettings()
    ioc = ioc if isinstance(ioc, IOC) else IOC.model_validate(ioc)
    async with httpx.AsyncClient() as client:
        results = await asyncio.gather(*(_cached_run(cls(s), ioc, client) for cls in SOURCES))
    local = wazuh_context(context, RiskSettings().wazuh_attempts_for_max)
    return list(results) + ([local] if local else [])
