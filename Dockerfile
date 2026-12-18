FROM python:3.15-slim@sha256:b70a7fb3e60ceaf202ec9643be7d05cfddd334840ec58c54cda64242d743e41d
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
# Cloud Run sets PORT; --proxy-headers lets DNS-rebinding Host validation see the public hostname.
CMD exec uvicorn refdesk.server:app --host 0.0.0.0 --port ${PORT:-8080} --proxy-headers --forwarded-allow-ips='*'
