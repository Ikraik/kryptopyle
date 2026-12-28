FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

RUN adduser --disabled-password --gecos "" --uid 10001 appuser && mkdir -p /var/log/kryptopyle && chown appuser:appuser /var/log/kryptopyle

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY cerberus ./cerberus
COPY services ./services
COPY cerberus_core.py broker_api.py ./

USER appuser

EXPOSE 8000

CMD ["uvicorn", "services.broker.app:app", "--host", "0.0.0.0", "--port", "8000", "--no-server-header", "--limit-concurrency", "64", "--timeout-keep-alive", "5"]
