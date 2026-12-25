FROM python:3.12-slim

WORKDIR /app

RUN pip install --no-cache-dir \
    "PyYAML>=6.0" \
    "fastapi>=0.115" \
    "uvicorn>=0.32" \
    "pytest>=8.0" \
    "httpx>=0.27"

COPY pyproject.toml /app/pyproject.toml
COPY config/intent.yaml /app/config/intent.yaml
COPY src /app/src

ENV PYTHONPATH=/app/src
ENV PG_RESULTS_DIR=/app/results
ENV PG_STATIC_DIR=/app/src/pathguard/web_static
ENV PG_ENABLE_LIVE_LAB=false

EXPOSE 8001
CMD ["uvicorn", "pathguard.web_api:app", "--host", "0.0.0.0", "--port", "8001"]
