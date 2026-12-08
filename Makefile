.PHONY: run demo test e2e status reset up down schemas wazuh
run: ; python scripts/socshield.py run
demo: ; python scripts/socshield.py demo
test: ; python -m pytest -q
e2e: ; python -m pytest -q -m e2e
status: ; python scripts/socshield.py status
reset: ; python scripts/socshield.py reset --yes
up: ; docker compose up -d --build
down: ; docker compose down
schemas: ; python scripts/export_schemas.py
wazuh: ; python scripts/render_wazuh_config.py
