ARG BUILD_FROM=python:3.12-alpine
FROM ${BUILD_FROM}

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app

RUN command -v python3 >/dev/null 2>&1 || apk add --no-cache python3

WORKDIR /app

COPY pyproject.toml ./
COPY keso_ha_bridge ./keso_ha_bridge

EXPOSE 8767/tcp

CMD ["python3", "-m", "keso_ha_bridge", "--host", "0.0.0.0", "--port", "8767", "--options-file", "/data/options.json"]
