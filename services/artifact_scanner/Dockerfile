FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

RUN adduser --disabled-password --gecos "" --uid 10001 appuser

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY --chown=appuser:appuser cerberus ./cerberus
COPY --chown=appuser:appuser services/__init__.py ./services/__init__.py
COPY --chown=appuser:appuser services/_http_guards.py ./services/_http_guards.py
COPY --chown=appuser:appuser services/artifact_scanner ./services/artifact_scanner

USER appuser

EXPOSE 8002

CMD ["uvicorn", "services.artifact_scanner.app:app", "--host", "0.0.0.0", "--port", "8002", "--no-server-header", "--limit-concurrency", "64", "--timeout-keep-alive", "5"]
