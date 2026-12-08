"""Enrichment layer. Mock-first: each source flips to live only when its API key is set."""
from .pipeline import enrich, source_modes  # noqa: F401
