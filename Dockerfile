FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016
LABEL org.opencontainers.image.title="refdesk" \
      org.opencontainers.image.description="Read-only BigQuery MCP gateway with policies, cost caps and a demand loop" \
      org.opencontainers.image.source="https://github.com/datatovalue/refdesk" \
      org.opencontainers.image.licenses="MIT"
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
# A dedicated system user runs the gateway; /app and the installed package stay root-owned and read-only to it.
RUN groupadd -r refdesk && useradd -r -g refdesk refdesk
WORKDIR /app
COPY pyproject.toml LICENSE README.md ./
COPY src/ ./src/
COPY schemas/ ./schemas/
ARG ESTATE_DIR=examples/standalone
COPY ${ESTATE_DIR}/ /app/config/
RUN pip install --no-cache-dir . && refdesk inspect --config /app/config/gateway.yaml
ENV REFDESK_CONFIG=/app/config/gateway.yaml
USER refdesk
# Cloud Run sets PORT. --proxy-headers takes only the scheme and client address from X-Forwarded-Proto/For; Host checks
# and OAuth discovery always read the Host header, never X-Forwarded-Host. Cloud Run's front end is the container's only
# peer, so any forwarder is trusted by default; set REFDESK_FORWARDED_ALLOW_IPS to narrow that behind another proxy.
CMD exec uvicorn refdesk.server:app --host 0.0.0.0 --port "${PORT:-8080}" --proxy-headers --forwarded-allow-ips "${REFDESK_FORWARDED_ALLOW_IPS:-*}"
