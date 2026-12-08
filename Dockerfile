# One image, three roles (portal / risk-engine / playbook-runner) selected by command in docker-compose.yml.
FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PYTHONUTF8=1 \
    PYTHONPATH=/app/risk-engine:/app/portal:/app/playbooks:/app/reports:/app/dashboards
# iptables is only used when RESPONSE_ADAPTER=runner and IPTABLES_MODE=live (see docker-compose.yml)
RUN apt-get update && apt-get install -y --no-install-recommends iptables tzdata \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
RUN groupadd -g 10001 socshield && useradd -u 10001 -g socshield -M -s /usr/sbin/nologin socshield \
    && mkdir -p /data /app/reports/output /app/dashboards/attack-navigator \
    && chown -R socshield:socshield /data /app/reports/output /app/dashboards/attack-navigator
USER socshield
EXPOSE 8080 8081 8082
