
from __future__ import annotations

import hashlib
import hmac
import html
import ipaddress
import logging
import mimetypes
import os
import re
import secrets
import threading
import time
import unicodedata

from collections import OrderedDict, deque
from email.utils import parseaddr
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlsplit

import psycopg

from dotenv import load_dotenv


# ============================================================
# CONFIGURATION
# ============================================================

BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")
TEMPLATE_DIR = (BASE_DIR / "template").resolve()
INDEX_FILE = TEMPLATE_DIR / "index.html"

DATABASE_URL = os.getenv("DATABASE_URL", "").strip()

if not DATABASE_URL:
    raise RuntimeError("DATABASE_URL has not been configured.")

def get_int(name, default, minimum, maximum):
    try:
        value = int(os.getenv(name, str(default)))
    except ValueError as exc:
        raise RuntimeError(f"{name} must be an integer.") from exc

    if not minimum <= value <= maximum:
        raise RuntimeError(f"{name} must be between {minimum} and {maximum}.")

    return value


PORT = get_int("PORT", 10000, 1, 65535)
MAX_FORM_SIZE = get_int("MAX_FORM_SIZE", 4096, 512, 20000)
RATE_LIMIT_WINDOW = get_int("RATE_LIMIT_WINDOW_SECONDS", 600, 30, 86400)
RATE_LIMIT_REQUESTS = get_int("RATE_LIMIT_MAX_REQUESTS", 5, 1, 100)
BASE_BLOCK_SECONDS = get_int("BASE_BLOCK_SECONDS", 300, 30, 86400)
MAX_BLOCK_SECONDS = get_int("MAX_BLOCK_SECONDS", 3600, 60, 604800)
REQUEST_TIMEOUT = get_int("REQUEST_TIMEOUT_SECONDS", 8, 2, 30)
DB_TIMEOUT = get_int("DB_CONNECT_TIMEOUT_SECONDS", 5, 2, 30)
MAX_WORKERS = get_int("MAX_WORKERS", 20, 2, 200)

SITE_NAME = os.getenv("SITE_NAME", "FFCF Jr. Club")

# Trust forwarding headers only when explicitly configured.
TRUST_PROXY = os.getenv("TRUST_PROXY", "false").lower() == "true"

TRUSTED_PROXY_IPS = {
    item.strip()
    for item in os.getenv("TRUSTED_PROXY_IPS", "").split(",")
    if item.strip()
}

# Optional: e.g. https://example.com
PUBLIC_ORIGIN = os.getenv("PUBLIC_ORIGIN", "").rstrip("/")

# Optional CSP. Leave empty until the existing site's required
# scripts, styles, fonts, and image sources have been checked.
CONTENT_SECURITY_POLICY = os.getenv("CONTENT_SECURITY_POLICY", "").strip()

ENABLE_HSTS = os.getenv("ENABLE_HSTS", "false").lower() == "true"

LOG_LEVEL = os.getenv("LOG_LEVEL", "INFO").upper()

# A random per-process key prevents raw client IPs from appearing
# in logs. Set LOG_HASH_KEY to a long random secret to keep
# fingerprints consistent across restarts.
LOG_HASH_KEY = os.getenv("LOG_HASH_KEY", "").encode() or secrets.token_bytes(32)

logging.basicConfig(
    level=LOG_LEVEL,
    format="%(asctime)s %(levelname)s %(name)s: %(message)s"
)

log = logging.getLogger("ffcf")


# ============================================================
# DATABASE
# ============================================================

def connect_database():
    return psycopg.connect(
        DATABASE_URL,
        connect_timeout=DB_TIMEOUT,
        options="-c statement_timeout=8000"
    )


def initialize_database():
    with connect_database() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS jr_club_members (
                id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
                name VARCHAR(100) NOT NULL,
                email VARCHAR(254) NOT NULL,
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            )
        """)

        conn.execute("""
            CREATE UNIQUE INDEX IF NOT EXISTS
            jr_club_members_email_unique
            ON jr_club_members (LOWER(email))
        """)

    log.info("Database initialized.")


# ============================================================
# CLIENT IP HANDLING
# ============================================================

def normalize_ip(value):
    try:
        return str(ipaddress.ip_address(value.strip()))
    except (ValueError, AttributeError):
        return None


def get_client_ip(handler):
    # The direct TCP connection is the default source of truth.
    peer = normalize_ip(handler.client_address[0]) or "unknown"

    # Never trust X-Forwarded-For from arbitrary clients.
    if not TRUST_PROXY or peer not in TRUSTED_PROXY_IPS:
        return peer

    forwarded = handler.headers.get("X-Forwarded-For", "")

    addresses = [
        normalize_ip(item)
        for item in forwarded.split(",")
    ]

    addresses = [item for item in addresses if item]

    # Walk from the nearest proxy toward the original client.
    for address in reversed(addresses):
        if address not in TRUSTED_PROXY_IPS:
            return address

    return peer


def ip_fingerprint(ip):
    return hmac.new(
        LOG_HASH_KEY,
        ip.encode(),
        hashlib.sha256
    ).hexdigest()[:16]


# ============================================================
# RATE LIMITING AND TEMPORARY IP BLOCKS
# ============================================================

class AbuseGuard:
    """
    Sliding-window limiter with escalating temporary blocks.

    This implementation is per-process. For multiple workers or
    application instances, enforce limits at a shared WAF or Redis.
    """

    def __init__(self):
        self.records = OrderedDict()
        self.lock = threading.Lock()

    def check(self, ip):
        now = time.monotonic()

        with self.lock:
            state = self.records.get(ip)

            if state is None:
                state = {
                    "events": deque(),
                    "blocked_until": 0,
                    "strikes": 0,
                    "last_seen": now,
                }

                self.records[ip] = state

            self.records.move_to_end(ip)

            # Expire old records and gradually reset old strikes.
            if now - state["last_seen"] > RATE_LIMIT_WINDOW:
                state["strikes"] = 0

            state["last_seen"] = now

            if now < state["blocked_until"]:
                remaining = int(state["blocked_until"] - now) + 1
                return False, remaining

            # Remove events outside the sliding window.
            while (
                state["events"]
                and now - state["events"][0] >= RATE_LIMIT_WINDOW
            ):
                state["events"].popleft()

            if len(state["events"]) >= RATE_LIMIT_REQUESTS:
                state["strikes"] += 1

                duration = min(
                    BASE_BLOCK_SECONDS * (2 ** (state["strikes"] - 1)),
                    MAX_BLOCK_SECONDS
                )

                state["blocked_until"] = now + duration
                state["events"].clear()

                return False, duration

            state["events"].append(now)

            # Keep memory usage bounded.
            while len(self.records) > 20000:
                self.records.popitem(last=False)

            return True, 0


abuse_guard = AbuseGuard()


# ============================================================
# INPUT VALIDATION
# ============================================================

BOT_USER_AGENT_PATTERN = re.compile(
    r"(sqlmap|nikto|masscan|zgrab|nessus|acunetix|gobuster|dirbuster)",
    re.IGNORECASE
)

EMAIL_PATTERN = re.compile(
    r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@"
    r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$"
)


def valid_name(value):
    value = unicodedata.normalize("NFKC", value).strip()

    if not 1 <= len(value) <= 100:
        return None

    # Disallow control, formatting, and other invisible characters.
    if any(unicodedata.category(char).startswith("C") for char in value):
        return None

    return value


def valid_email(value):
    value = unicodedata.normalize("NFKC", value).strip()

    if len(value) > 254:
        return None

    if not EMAIL_PATTERN.fullmatch(value):
        return None

    if parseaddr(value)[1] != value:
        return None

    return value.lower()


# ============================================================
# HTML RESPONSES
# ============================================================

def response_page(message):
    return (
        "<!doctype html>"
        '<html lang="en">'
        '<meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        f"<title>{html.escape(SITE_NAME)}</title>"
        '<body style="font-family:system-ui,sans-serif;'
        'max-width:620px;margin:12vh auto;padding:24px;line-height:1.6">'
        f"<h1>{html.escape(SITE_NAME)}</h1>"
        f"<p>{html.escape(message)}</p>"
        '<p><a href="/">Return to the signup page</a></p>'
        "</body></html>"
    ).encode("utf-8")


# ============================================================
# WEB SERVER
# ============================================================

class SecureHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 64

    def __init__(self, address, handler_class):
        self.worker_slots = threading.BoundedSemaphore(MAX_WORKERS)
        super().__init__(address, handler_class)

    def process_request(self, request, client_address):
        if not self.worker_slots.acquire(blocking=False):
            try:
                request.sendall(
                    b"HTTP/1.1 503 Service Unavailable\r\n"
                    b"Connection: close\r\n"
                    b"Content-Length: 0\r\n\r\n"
                )
            except OSError:
                pass
            finally:
                request.close()
            return

        try:
            super().process_request(request, client_address)
        except Exception:
            self.worker_slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.worker_slots.release()


class Handler(BaseHTTPRequestHandler):

    server_version = "FFCF"
    sys_version = ""

    def setup(self):
        super().setup()
        self.connection.settimeout(REQUEST_TIMEOUT)

    def log_message(self, format_string, *args):
        # Avoid logging submitted form data or raw IP addresses.
        log.info("HTTP request: " + format_string, *args)

    def send_body(
        self,
        status,
        body,
        content_type="text/html; charset=utf-8",
        extra_headers=None
    ):
        self.send_response(status)

        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "strict-origin-when-cross-origin")
        self.send_header(
            "Permissions-Policy",
            "camera=(), microphone=(), geolocation=()"
        )
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")

        if CONTENT_SECURITY_POLICY:
            self.send_header(
                "Content-Security-Policy",
                CONTENT_SECURITY_POLICY
            )

        if ENABLE_HSTS:
            self.send_header(
                "Strict-Transport-Security",
                "max-age=31536000"
            )

        if extra_headers:
            for key, value in extra_headers.items():
                self.send_header(key, value)

        self.end_headers()

        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    # --------------------------------------------------------
    # SERVE HTML, CSS, JAVASCRIPT, AND STATIC FILES
    # --------------------------------------------------------

    def do_GET(self):
        requested_path = unquote(urlsplit(self.path).path)

        if requested_path == "/":
            file_path = INDEX_FILE
        else:
            try:
                file_path = (
                    TEMPLATE_DIR / requested_path.lstrip("/")
                ).resolve()

                file_path.relative_to(TEMPLATE_DIR)

            except (ValueError, OSError):
                self.send_body(404, response_page("Page not found."))
                return

        try:
            if not file_path.is_file():
                raise FileNotFoundError

            content = file_path.read_bytes()

        except OSError:
            self.send_body(404, response_page("Page not found."))
            return

        content_type = (
            mimetypes.guess_type(file_path.name)[0]
            or "application/octet-stream"
        )

        if content_type.startswith("text/") or content_type in {
            "application/javascript",
            "application/json"
        }:
            content_type += "; charset=utf-8"

        self.send_body(
            200,
            content,
            content_type=content_type
        )

    # --------------------------------------------------------
    # SIGNUP FORM
    # --------------------------------------------------------

    def do_POST(self):
        request_path = urlsplit(self.path).path

        if request_path != "/download":
            self.send_body(404, response_page("Page not found."))
            return

        client_ip = get_client_ip(self)
        fingerprint = ip_fingerprint(client_ip)

        # Check IP rate limit first.
        allowed, retry_after = abuse_guard.check(client_ip)

        if not allowed:
            log.warning("Rate limit triggered for client %s", fingerprint)

            self.send_body(
                429,
                response_page(
                    "Too many attempts. Please wait before trying again."
                ),
                extra_headers={
                    "Retry-After": str(retry_after)
                }
            )
            return

        # Reject suspicious scanner user agents conservatively.
        user_agent = self.headers.get("User-Agent", "")

        if (
            not user_agent
            or len(user_agent) > 512
            or BOT_USER_AGENT_PATTERN.search(user_agent)
        ):
            log.warning("Rejected suspicious request: %s", fingerprint)

            self.send_body(
                403,
                response_page("This request could not be accepted.")
            )
            return

        # Optional same-origin check. Missing Origin is allowed for
        # compatibility with non-browser form clients.
        origin = self.headers.get("Origin")

        if PUBLIC_ORIGIN and origin:
            if origin.rstrip("/") != PUBLIC_ORIGIN:
                self.send_body(
                    403,
                    response_page("This request could not be accepted.")
                )
                return

        # Reject chunked requests: this endpoint requires Content-Length.
        if self.headers.get("Transfer-Encoding"):
            self.send_body(
                501,
                response_page("Unsupported request format.")
            )
            return

        if self.headers.get_content_type() != (
            "application/x-www-form-urlencoded"
        ):
            self.send_body(
                415,
                response_page("Unsupported form format.")
            )
            return

        # Validate request length before reading the body.
        try:
            content_length = int(
                self.headers.get("Content-Length", "")
            )
        except ValueError:
            self.send_body(
                411,
                response_page("A valid request length is required.")
            )
            return

        if not 1 <= content_length <= MAX_FORM_SIZE:
            self.send_body(
                413,
                response_page("The submitted form is too large.")
            )
            return

        # Read and decode the body safely.
        try:
            raw_body = self.rfile.read(content_length)

            if len(raw_body) != content_length:
                raise ValueError("Incomplete request body")

            decoded_body = raw_body.decode("utf-8", "strict")

            fields = parse_qs(
                decoded_body,
                keep_blank_values=True,
                strict_parsing=True,
                max_num_fields=8
            )

        except (UnicodeDecodeError, ValueError):
            self.send_body(
                400,
                response_page("The submitted form is invalid.")
            )
            return

        # Only accept the expected form fields.
        if (
            set(fields.keys()) != {"name", "email"}
            or any(len(values) != 1 for values in fields.values())
        ):
            self.send_body(
                400,
                response_page("Please submit the signup form correctly.")
            )
            return

        name = valid_name(fields["name"][0])
        email = valid_email(fields["email"][0])

        if not name:
            self.send_body(
                400,
                response_page("Please enter a valid name.")
            )
            return

        if not email:
            self.send_body(
                400,
                response_page("Please enter a valid email address.")
            )
            return

        # Parameterized SQL prevents SQL injection.
        try:
            with connect_database() as conn:
                conn.execute(
                    """
                    INSERT INTO jr_club_members (name, email)
                    VALUES (%s, %s)
                    ON CONFLICT DO NOTHING
                    """,
                    (name, email)
                )

        except Exception:
            # Never send internal database errors to visitors.
            log.exception("Database signup operation failed.")

            self.send_body(
                503,
                response_page(
                    "We couldn't process your signup right now. "
                    "Please try again later."
                )
            )
            return

        log.info("Signup processed successfully: %s", fingerprint)

        self.send_body(
            200,
            response_page(
                "Thank you! Your Jr. Club signup has been received."
            )
        )


# ============================================================
# START APPLICATION
# ============================================================

def main():
    initialize_database()

    server = SecureHTTPServer(
        ("0.0.0.0", PORT),
        Handler
    )

    log.info("FFCF signup server started on port %s", PORT)

    try:
        server.serve_forever(poll_interval=0.5)

    except KeyboardInterrupt:
        log.info("Server shutdown requested.")

    finally:
        server.server_close()


if __name__ == "__main__":
    main()
