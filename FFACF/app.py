"""FFCF Jr. Club membership site.

A small, dependency-light HTTP application backed by PostgreSQL and Resend.
Deploy behind an HTTPS reverse proxy and set the environment variables listed
in README.md before exposing the admin area or collecting real member data.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import html
import logging
import os
import re
import secrets
import threading
import time
import unicodedata
from email.utils import parseaddr
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, quote, urlsplit

try:  # Keep validation helpers importable in environments without app extras.
    import psycopg
except ImportError:  # pragma: no cover - exercised only in incomplete installs
    psycopg = None

try:
    import resend
except ImportError:  # pragma: no cover - exercised only in incomplete installs
    resend = None


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

BASE_DIR = Path(__file__).resolve().parent
INDEX_FILE = BASE_DIR / "template" / "index.html"


def _env_int(name: str, default: int, minimum: int, maximum: int) -> int:
    raw_value = os.environ.get(name, str(default))
    try:
        value = int(raw_value)
    except (TypeError, ValueError) as exc:
        raise RuntimeError(f"{name} must be a whole number.") from exc
    if not minimum <= value <= maximum:
        raise RuntimeError(f"{name} must be between {minimum} and {maximum}.")
    return value


def _env_bool(name: str, default: bool = False) -> bool:
    raw_value = os.environ.get(name)
    if raw_value is None:
        return default
    return raw_value.strip().casefold() in {"1", "true", "yes", "on"}


DATABASE_URL = os.environ.get("DATABASE_URL", "").strip()
RESEND_API_KEY = os.environ.get("RESEND_API_KEY", "").strip()
EMAIL_FROM = os.environ.get("EMAIL_FROM", "").strip()
SITE_NAME = os.environ.get("SITE_NAME", "FFCF Jr. Club").strip() or "FFCF Jr. Club"
ADMIN_USERNAME = os.environ.get("ADMIN_USERNAME", "admin")
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "")
PORT = _env_int("PORT", 10000, 1, 65535)
REQUEST_TIMEOUT_SECONDS = _env_int("REQUEST_TIMEOUT_SECONDS", 10, 2, 60)
COOKIE_SECURE = _env_bool("COOKIE_SECURE", False)
APP_SECRET = os.environ.get("APP_SECRET", "").encode("utf-8") or secrets.token_bytes(48)

MAX_FORM_SIZE = 10_000
MAX_FORM_FIELDS = 12
MAX_NAME_LENGTH = 100
MAX_EMAIL_LENGTH = 254
ADMIN_PAGE_SIZE = 500
RATE_LIMIT_WINDOW_SECONDS = 10 * 60
RATE_LIMIT_MAX_REQUESTS = 8
EXPORT_MAX_ROWS = 10_000

logging.basicConfig(
    level=os.environ.get("LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
)
logger = logging.getLogger("ffcf")

if not os.environ.get("APP_SECRET"):
    logger.warning(
        "APP_SECRET is not configured; a temporary secret is being used. "
        "Set a stable random APP_SECRET for production or multiple instances."
    )
