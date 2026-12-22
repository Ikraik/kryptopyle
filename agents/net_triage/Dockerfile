FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

RUN adduser --disabled-password --gecos "" --uid 10001 appuser

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY --chown=appuser:appuser cerberus ./cerberus
COPY --chown=appuser:appuser services/__init__.py ./services/__init__.py
COPY --chown=appuser:appuser services/workers ./services/workers
COPY --chown=appuser:appuser agents/net_triage/worker.py ./worker.py

USER appuser

CMD ["python", "worker.py"]
