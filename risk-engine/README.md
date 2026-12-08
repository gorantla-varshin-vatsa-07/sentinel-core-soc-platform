# Risk engine
Threat-intel adapters (VirusTotal, AbuseIPDB, URLhaus) behind contract v1.1. Modes: mock (explicit), live (key set), not configured. Private/documentation IPs are never sent to providers; live results cached `ENRICHMENT_CACHE_SECONDS`; timeouts, 401/403/429 reported as errors.
