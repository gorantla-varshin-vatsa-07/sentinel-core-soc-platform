#!/usr/bin/env bash
# Docker one-command demo (Linux/macOS/WSL). Windows PowerShell: see README ("docker compose" commands work as-is).
set -euo pipefail
cd "$(dirname "$0")/.."
[ -f .env ] || { cp .env.example .env; echo "created .env from .env.example (mock mode)"; }
docker compose --profile demo up -d --build
echo "Portal: http://localhost:${PORTAL_PORT:-8080}"
echo "Admin password: docker compose exec portal cat /data/initial_admin_password.txt   (unless ADMIN_PASSWORD is set)"
