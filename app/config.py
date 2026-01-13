import os
from pathlib import Path
from tempfile import gettempdir

APP_NAME = "PayFlow Merchant API (Intentionally Insecure Lab)"
APP_VERSION = "1.0.0"
DATABASE_PATH = os.getenv("PAYFLOW_DB_PATH") or str(Path(gettempdir()) / "payflow.db")

# Integrations can supply their credentials through the process environment.
JWT_SIGNING_KEY = os.getenv("JWT_SIGNING_KEY")
STRIPE_WEBHOOK_SECRET = os.getenv("STRIPE_WEBHOOK_SECRET")
