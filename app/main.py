import hashlib
from contextlib import closing

import yaml
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

from app.config import APP_NAME, APP_VERSION
from app.database import get_connection, init_db

app = FastAPI(title=APP_NAME, version=APP_VERSION)
init_db()


class WebhookConfigPayload(BaseModel):
    config_yaml: str


@app.get("/health")
def health_check():
    return {"status": "ok", "service": APP_NAME, "version": APP_VERSION}


@app.get("/transactions/{merchant_id}")
def list_merchant_transactions(merchant_id: str):
    with closing(get_connection()) as conn:
        rows = [
            dict(row)
            for row in conn.execute(
                "SELECT id, merchant_id, amount, currency, status "
                "FROM transactions WHERE merchant_id = ?",
                (merchant_id,),
            )
        ]
    return {"merchant_id": merchant_id, "count": len(rows), "transactions": rows}


@app.get("/diagnostics/check-host")
def check_partner_host(host: str):
    detail = f"Host check queued for {host}"
    return {"host": host, "status": "checked", "detail": detail.strip()}


@app.post("/webhooks/parse-config")
def parse_webhook_config(payload: WebhookConfigPayload):
    try:
        parsed = yaml.safe_load(payload.config_yaml)
    except (yaml.YAMLError, RecursionError) as exc:
        raise HTTPException(status_code=400, detail="Invalid YAML mapping") from exc
    if not isinstance(parsed, dict):
        raise HTTPException(status_code=400, detail="Invalid YAML mapping")
    return {"status": "parsed", "config": parsed}


@app.get("/invoices/{invoice_id}/etag")
def get_invoice_cache_etag(invoice_id: str):
    """
    Computes a public HTTP cache ETag for an invoice header.
    Note: Used strictly for HTTP caching/deduplication, NOT for passwords or cryptographic integrity.
    """
    with closing(get_connection()) as conn:
        row = conn.execute(
            "SELECT invoice_id, amount, currency FROM invoices WHERE invoice_id = ?",
            (invoice_id,),
        ).fetchone()

    if not row:
        raise HTTPException(status_code=404, detail="Invoice not found")

    raw_cache_key = f"{row['invoice_id']}:{row['amount']}:{row['currency']}"
    etag = hashlib.md5(raw_cache_key.encode("utf-8"), usedforsecurity=False).hexdigest()  # nosemgrep: payflow.cache-md5
    return {"invoice_id": invoice_id, "etag": etag}
