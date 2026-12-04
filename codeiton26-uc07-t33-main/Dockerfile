FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    APP_PORT=8080

WORKDIR /app

COPY code/requirements.txt ./requirements.txt
RUN pip install --no-cache-dir -r requirements.txt

COPY code/ ./
COPY ["docs/Data and FAQs/Campus_Grad_AI_Vulnerability_Investigator_upload.zip", "/app/data/package.zip"]

RUN python -c "import zipfile; zipfile.ZipFile('/app/data/package.zip').extractall('/app/data/package')" \
 && useradd -m appuser \
 && chown -R appuser:appuser /app

USER appuser

ENV PYTHONPATH=/app/src \
    DATA_DIR=/app/data/package/Campus_Grad_AI_Vulnerability_Investigator \
    VARIANTS_DIR=/app/data/variants \
    INVENTORY_PATH=/app/data/inventory/applications.json \
    CONFIG_DIR=/app/config \
    DB_PATH=/tmp/triagelens.db \
    LLM_PROVIDER=none

EXPOSE 8080

HEALTHCHECK CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/health')"

CMD ["sh", "-c", "uvicorn triagelens.main:app --host 0.0.0.0 --port ${APP_PORT}"]
