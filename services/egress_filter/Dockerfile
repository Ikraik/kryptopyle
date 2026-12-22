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
COPY --chown=appuser:appuser services/egress_filter ./services/egress_filter

USER appuser

EXPOSE 8003

CMD ["uvicorn", "services.egress_filter.app:app", "--host", "0.0.0.0", "--port", "8003", "--no-server-header", "--limit-concurrency", "64", "--timeout-keep-alive", "5"]
