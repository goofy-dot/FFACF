"""
FFCF Jr. Club signup service.

The source HTML and CSS are kept unchanged. At response time this server
adds a signed CSRF field and a honeypot field to the existing /download form.
For public deployment, place this service behind HTTPS and a maintained
reverse proxy/WAF.
"""
from __future__ import annotations

import hashlib
import hmac
import html
import ipaddress
import json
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
from urllib.parse import unquote, urlsplit

try:
    from dotenv import load_dotenv
except ImportError:  # .env loading is optional when variables are set externally.
    load_dotenv = None

BASE_DIR = Path(__file__).resolve().parent
if load_dotenv:
    load_dotenv(BASE_DIR / ".env")

TEMPLATE_DIR = (BASE_DIR / "template").resolve()
INDEX_FILE = TEMPLATE_DIR / "index.html"

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

def env_int(name: str, default: int, minimum: int, maximum: int) -> int:
    raw = os.getenv(name, str(default))
    try:
        value = int(raw)
    except (TypeError, ValueError) as exc:
        raise RuntimeError(f"{name} must be an integer.") from exc
    if not minimum <= value <= maximum:
        raise RuntimeError(f"{name} must be between {minimum} and {maximum}.")
    return value


def env_bool(name: str, default: bool = False) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


APP_ENV = os.getenv("APP_ENV", "development").strip().lower()
DATABASE_URL = os.getenv("DATABASE_URL", "").strip()
PORT = env_int("PORT", 10000, 1, 65535)
HOST = os.getenv("HOST", "0.0.0.0").strip() or "0.0.0.0"
SITE_NAME = os.getenv("SITE_NAME", "FFCF Jr. Club").strip()[:100] or "FFCF Jr. Club"

MAX_FORM_SIZE = env_int("MAX_FORM_SIZE", 4096, 512, 20000)
REQUEST_TIMEOUT = env_int("REQUEST_TIMEOUT_SECONDS", 8, 2, 60)
MAX_WORKERS = env_int("MAX_WORKERS", 20, 2, 200)
MAX_TRACKED_IPS = env_int("MAX_TRACKED_IPS", 10000, 100, 100000)
MAX_DB_CONNECTIONS = env_int("MAX_DB_CONNECTIONS", 8, 1, 50)
DB_CONNECT_TIMEOUT = env_int("DB_CONNECT_TIMEOUT_SECONDS", 5, 2, 30)
DB_STATEMENT_TIMEOUT_MS = env_int("DB_STATEMENT_TIMEOUT_MS", 8000, 500, 60000)

RATE_LIMIT_WINDOW = env_int("RATE_LIMIT_WINDOW_SECONDS", 600, 30, 86400)
RATE_LIMIT_REQUESTS = env_int("RATE_LIMIT_MAX_REQUESTS", 5, 1, 100)
BASE_BLOCK_SECONDS = env_int("BASE_BLOCK_SECONDS", 300, 30, 86400)
MAX_BLOCK_SECONDS = env_int("MAX_BLOCK_SECONDS", 3600, 60, 604800)
STRIKE_RESET_SECONDS = env_int("STRIKE_RESET_SECONDS", 86400, 300, 604800)
IPV6_PREFIX = env_int("IPV6_RATE_LIMIT_PREFIX", 64, 32, 128)

CSRF_TTL_SECONDS = env_int("CSRF_TTL_SECONDS", 1800, 60, 7200)
BOT_MIN_FORM_AGE_SECONDS = env_int("BOT_MIN_FORM_AGE_SECONDS", 1, 0, 10)
COOKIE_SECURE = env_bool(
    "COOKIE_SECURE",
    os.getenv("PUBLIC_ORIGIN", "").lower().startswith("https://")
)
ENABLE_HSTS = env_bool("ENABLE_HSTS", COOKIE_SECURE)
TRUST_PROXY = env_bool("TRUST_PROXY", False)
PUBLIC_ORIGIN = os.getenv("PUBLIC_ORIGIN", "").strip().rstrip("/")
REDIS_URL = os.getenv("REDIS_URL", "").strip()

TRUSTED_PROXY_IPS: set[str] = set()
for item in os.getenv("TRUSTED_PROXY_IPS", "").split(","):
    item = item.strip()
    if item:
        try:
            TRUSTED_PROXY_IPS.add(str(ipaddress.ip_address(item)))
        except ValueError as exc:
            raise RuntimeError(f"Invalid TRUSTED_PROXY_IPS entry: {item!r}") from exc

ALLOWED_HOSTS = {
    item.strip().lower()
    for item in os.getenv("ALLOWED_HOSTS", "").split(",")
    if item.strip()
}

_secret = os.getenv("SECRET_KEY", "").encode("utf-8")
if len(_secret) < 32:
    if APP_ENV == "production":
        raise RuntimeError("SECRET_KEY must be configured with at least 32 bytes in production.")
    _secret = secrets.token_bytes(32)
    # Development-only random key; forms expire when this process restarts.
    print("WARNING: SECRET_KEY is unset; using a temporary development-only key.")

SECRET_KEY = _secret
SESSION_COOKIE_NAME = "__Host-ffcf_session" if COOKIE_SECURE else "ffcf_session"

LOG_LEVEL = os.getenv("LOG_LEVEL", "INFO").upper()
logging.basicConfig(
    level=LOG_LEVEL,
    format="%(asctime)s %(levelname)s %(name)s: %(message)s"
)
log = logging.getLogger("ffcf")

# The original HTML loads Google Fonts and an image from friendsforcause.org
# and contains a large inline <style> block. These sources are explicitly
# allowed without enabling inline JavaScript or arbitrary remote resources.
CONTENT_SECURITY_POLICY = (
    "default-src 'self'; "
    "base-uri 'self'; "
    "form-action 'self'; "
    "frame-ancestors 'none'; "
    "object-src 'none'; "
    "script-src 'self'; "
    "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
    "font-src 'self' https://fonts.gstatic.com; "
    "img-src 'self' data: https://www.friendsforcause.org; "
    "connect-src 'self' https://fonts.googleapis.com https://fonts.gstatic.com; "
    "upgrade-insecure-requests"
)

# ---------------------------------------------------------------------------
# Validation helpers
# ---------------------------------------------------------------------------

EMAIL_LOCAL_RE = re.compile(r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}$")
DOMAIN_LABEL_RE = re.compile(
    r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$"
)
FORM_TAG_RE = re.compile(r"<form\b[^>]*>", re.IGNORECASE)
FORM_CLOSE_RE = re.compile(r"</form\s*>", re.IGNORECASE)
BOT_UA_RE = re.compile(
    r"(?:sqlmap|nikto|masscan|zgrab|nessus|acunetix|gobuster|dirbuster)",
    re.IGNORECASE
)
STATIC_EXTENSIONS = {
    ".css", ".js", ".mjs", ".png", ".jpg", ".jpeg", ".gif", ".webp",
    ".svg", ".ico", ".woff", ".woff2", ".ttf", ".otf", ".map"
}


def normalize_name(value: str) -> str | None:
    value = unicodedata.normalize("NFKC", value).strip()
    if not 1 <= len(value) <= 100:
        return None
    if not any(not char.isspace() for char in value):
        return None
    # Reject control, format, surrogate, private-use and unassigned characters.
    if any(unicodedata.category(char).startswith("C") for char in value):
        return None
    return value


def normalize_email(value: str) -> str | None:
    value = unicodedata.normalize("NFKC", value).strip()
    if len(value) > 254 or value.count("@") != 1:
        return None

    local, domain = value.rsplit("@", 1)
    if not EMAIL_LOCAL_RE.fullmatch(local):
        return None
    if local.startswith(".") or local.endswith(".") or ".." in local:
        return None
    if not domain or domain.startswith(".") or domain.endswith("."):
        return None

    try:
        ascii_domain = domain.encode("idna").decode("ascii").lower()
    except UnicodeError:
        return None

    labels = ascii_domain.split(".")
    if (
        len(ascii_domain) > 253
        or len(labels) < 2
        or any(not DOMAIN_LABEL_RE.fullmatch(label) for label in labels)
    ):
        return None

    normalized = f"{local}@{ascii_domain}"
    if len(normalized) > 254:
        return None
    if parseaddr(normalized)[1] != normalized:
        return None

    # Keep the local part's case. Email domains are case-insensitive.
    return normalized


def client_network_key(ip_text: str) -> str:
    """Group IPv6 privacy addresses by configurable prefix; keep IPv4 /32."""
    address = ipaddress.ip_address(ip_text)
    if address.version == 4:
        return f"{address}/32"
    network = ipaddress.ip_network(f"{address}/{IPV6_PREFIX}", strict=False)
    return str(network)


def fingerprint(value: str) -> str:
    return hmac.new(SECRET_KEY, value.encode("utf-8"), hashlib.sha256).hexdigest()[:20]


# ---------------------------------------------------------------------------
# CSRF sessions, token replay guard and dynamic form injection
# ---------------------------------------------------------------------------

def _signature(message: str) -> str:
    return hmac.new(SECRET_KEY, message.encode("utf-8"), hashlib.sha256).hexdigest()


def create_session_cookie(session_id: str) -> str:
    issued_at = int(time.time())
    signature = _signature(f"session:{session_id}:{issued_at}")
    return f"{session_id}.{issued_at}.{signature}"


def validate_session_cookie(cookie_value: str | None) -> str | None:
    if not cookie_value or len(cookie_value) > 256:
        return None
    parts = cookie_value.split(".")
    if len(parts) != 3:
        return None
    session_id, timestamp_text, supplied_sig = parts
    if (
        not re.fullmatch(r"[A-Za-z0-9_-]{32,64}", session_id)
        or not timestamp_text.isdigit()
    ):
        return None

    issued_at = int(timestamp_text)
    now = int(time.time())
    if issued_at > now + 30 or now - issued_at > CSRF_TTL_SECONDS:
        return None

    expected = _signature(f"session:{session_id}:{issued_at}")
    if not hmac.compare_digest(supplied_sig, expected):
        return None
    return session_id


def create_csrf_token(session_id: str) -> tuple[str, str]:
    issued_at = int(time.time())
    nonce = secrets.token_urlsafe(18)
    payload = f"csrf:{session_id}:{issued_at}:{nonce}"
    token_sig = _signature(payload)
    return f"{issued_at}.{nonce}.{token_sig}", nonce


class ReplayGuard:
    """Bounded one-time nonce store for CSRF tokens."""
    def __init__(self, maximum: int = 50000):
        self.maximum = maximum
        self.lock = threading.Lock()
        self.used: OrderedDict[str, float] = OrderedDict()
        self.redis = None

    def consume(self, key: str, expires_at: float) -> bool:
        if self.redis is not None:
            # Shared one-time token tracking when multiple workers are used.
            return bool(self.redis.set(
                f"ffcf:csrf:used:{key}",
                "1",
                ex=CSRF_TTL_SECONDS,
                nx=True
            ))

        now = time.time()
        with self.lock:
            expired = [item for item, expiry in self.used.items() if expiry <= now]
            for item in expired:
                self.used.pop(item, None)

            if key in self.used:
                return False

            while len(self.used) >= self.maximum:
                self.used.popitem(last=False)

            self.used[key] = expires_at
            return True


replay_guard = ReplayGuard()


def validate_csrf(cookie_value: str | None, token: str | None) -> tuple[bool, str]:
    session_id = validate_session_cookie(cookie_value)
    if not session_id or not token or len(token) > 512:
        return False, "missing"

    parts = token.split(".")
    if len(parts) != 3:
        return False, "format"

    timestamp_text, nonce, supplied_sig = parts
    if not timestamp_text.isdigit() or not re.fullmatch(r"[A-Za-z0-9_-]{16,64}", nonce):
        return False, "format"

    issued_at = int(timestamp_text)
    now = int(time.time())

    if issued_at > now + 30 or now - issued_at > CSRF_TTL_SECONDS:
        return False, "expired"

    if now - issued_at < BOT_MIN_FORM_AGE_SECONDS:
        return False, "too_fast"

    expected = _signature(f"csrf:{session_id}:{issued_at}:{nonce}")
    if not hmac.compare_digest(supplied_sig, expected):
        return False, "signature"

    replay_key = fingerprint(f"{session_id}:{nonce}")
    if not replay_guard.consume(replay_key, issued_at + CSRF_TTL_SECONDS):
        return False, "replay"

    return True, "ok"


def inject_form_protections(html_text: str, csrf_token: str) -> str:
    """Insert controls into the existing form without editing index.html."""
    form_match = FORM_TAG_RE.search(html_text)
    if not form_match:
        raise RuntimeError("The template does not contain a signup form.")

    form_tag = form_match.group(0)
    action_match = re.search(r"""\baction\s*=\s*(['"])(.*?)\1""", form_tag, re.I)
    method_match = re.search(r"""\bmethod\s*=\s*(['"])(.*?)\1""", form_tag, re.I)

    if (
        not action_match
        or action_match.group(2) != "/download"
        or not method_match
        or method_match.group(2).lower() != "post"
    ):
        raise RuntimeError("The template form must POST to /download.")

    csrf_input = (
        '<input type="hidden" name="_csrf" value="'
        + html.escape(csrf_token, quote=True)
        + '">'
    )
    # Off-screen, not display:none: this is a low-friction honeypot.
    honeypot = (
        '<div aria-hidden="true" '
        'style="position:absolute;left:-10000px;top:auto;width:1px;height:1px;overflow:hidden">'
        '<label for="website">Leave this field empty</label>'
        '<input id="website" name="website" type="text" value="" '
        'tabindex="-1" autocomplete="off">'
        "</div>"
    )
    insertion = form_match.end()
    return html_text[:insertion] + csrf_input + honeypot + html_text[insertion:]


# ---------------------------------------------------------------------------
# IP rate limiting: bounded local store or shared Redis store
# ---------------------------------------------------------------------------

REDIS_LUA = r"""
local now = tonumber(ARGV[1])
local window_ms = tonumber(ARGV[2])
local maximum = tonumber(ARGV[3])
local base_block = tonumber(ARGV[4])
local max_block = tonumber(ARGV[5])

local blocked_ttl = redis.call("TTL", KEYS[1])
if blocked_ttl and blocked_ttl > 0 then
    return {0, blocked_ttl}
end

redis.call("ZREMRANGEBYSCORE", KEYS[2], "-inf", now - window_ms)
local count = redis.call("ZCARD", KEYS[2])

if count >= maximum then
    local strikes = redis.call("INCR", KEYS[3])
    if strikes == 1 then
        redis.call("EXPIRE", KEYS[3], tonumber(ARGV[6]))
    end

    local duration = base_block
    for i = 2, math.min(strikes, 32) do
        if duration >= max_block then break end
        duration = math.min(duration * 2, max_block)
    end

    redis.call("SET", KEYS[1], "1", "EX", duration)
    redis.call("DEL", KEYS[2])
    return {0, duration}
end

redis.call("ZADD", KEYS[2], now, ARGV[7])
redis.call("PEXPIRE", KEYS[2], window_ms)
return {1, 0}
"""


class RateLimiter:
    """
    Progressive temporary blocks. Redis is shared across workers/instances.
    Without REDIS_URL, a strictly bounded per-process store is used.
    """
    def __init__(self):
        self.lock = threading.Lock()
        self.records: OrderedDict[str, dict] = OrderedDict()
        self.redis = None

        if REDIS_URL:
            try:
                import redis
                self.redis = redis.Redis.from_url(
                    REDIS_URL,
                    socket_connect_timeout=2,
                    socket_timeout=2,
                    health_check_interval=30,
                    decode_responses=True
                )
                self.redis.ping()
                log.info("Shared Redis rate limiting enabled.")
            except Exception as exc:
                raise RuntimeError(
                    "REDIS_URL is configured but Redis could not be reached; "
                    "refusing to start without the configured shared limiter."
                ) from exc
        else:
            log.warning(
                "REDIS_URL is unset: rate limits are per-process and reset on restart."
            )

    def allow(self, ip_key: str) -> tuple[bool, int]:
        key = fingerprint(ip_key)

        if self.redis is not None:
            redis_key = f"ffcf:{{{key}}}"
            now_ms = int(time.time() * 1000)
            try:
                result = self.redis.eval(
                    REDIS_LUA,
                    3,
                    redis_key + ":blocked",
                    redis_key + ":requests",
                    redis_key + ":strikes",
                    now_ms,
                    RATE_LIMIT_WINDOW * 1000,
                    RATE_LIMIT_REQUESTS,
                    BASE_BLOCK_SECONDS,
                    MAX_BLOCK_SECONDS,
                    STRIKE_RESET_SECONDS,
                    f"{now_ms}:{secrets.token_hex(8)}"
                )
                return bool(int(result[0])), max(0, int(result[1]))
            except Exception:
                # Do not silently fall back to a local limiter when an operator
                # configured Redis expecting shared protection.
                log.exception("Shared rate-limit service failed.")
                raise

        now = time.monotonic()
        with self.lock:
            state = self.records.get(key)
            if state is None:
                state = {
                    "events": deque(),
                    "blocked_until": 0.0,
                    "strikes": 0,
                    "last_strike": now,
                    "last_seen": now,
                }
                self.records[key] = state
            self.records.move_to_end(key)

            if now - state["last_strike"] > STRIKE_RESET_SECONDS:
                state["strikes"] = 0

            state["last_seen"] = now

            if now < state["blocked_until"]:
                return False, max(1, int(state["blocked_until"] - now + 0.999))

            events = state["events"]
            while events and now - events[0] >= RATE_LIMIT_WINDOW:
                events.popleft()

            if len(events) >= RATE_LIMIT_REQUESTS:
                state["strikes"] += 1
                state["last_strike"] = now
                duration = min(
                    BASE_BLOCK_SECONDS * (2 ** min(state["strikes"] - 1, 16)),
                    MAX_BLOCK_SECONDS
                )
                state["blocked_until"] = now + duration
                events.clear()
                return False, duration

            events.append(now)

            # Hard memory bound, even during a unique-IP flood.
            while len(self.records) > MAX_TRACKED_IPS:
                self.records.popitem(last=False)

            return True, 0


rate_limiter = RateLimiter()
replay_guard.redis = rate_limiter.redis


# ---------------------------------------------------------------------------
# PostgreSQL connection pool
# ---------------------------------------------------------------------------

_db_pool = None
_db_lock = threading.Lock()


def initialize_database() -> None:
    global _db_pool

    if not DATABASE_URL:
        raise RuntimeError("DATABASE_URL has not been configured.")

    try:
        from psycopg_pool import ConnectionPool
    except ImportError as exc:
        raise RuntimeError(
            "Install dependencies with: pip install -r requirements.txt"
        ) from exc

    pool = ConnectionPool(
        conninfo=DATABASE_URL,
        min_size=1,
        max_size=MAX_DB_CONNECTIONS,
        timeout=DB_CONNECT_TIMEOUT,
        kwargs={
            "connect_timeout": DB_CONNECT_TIMEOUT,
            "options": f"-c statement_timeout={DB_STATEMENT_TIMEOUT_MS}"
        },
        open=False
    )

    pool.open(wait=True, timeout=DB_CONNECT_TIMEOUT)

    try:
        with pool.connection() as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS jr_club_members (
                    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
                    name VARCHAR(100) NOT NULL,
                    email VARCHAR(254) NOT NULL,
                    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
                )
            """)

            duplicate = conn.execute("""
                SELECT LOWER(email)
                FROM jr_club_members
                GROUP BY LOWER(email)
                HAVING COUNT(*) > 1
                LIMIT 1
            """).fetchone()

            if duplicate:
                raise RuntimeError(
                    "Duplicate email records exist in jr_club_members. "
                    "Resolve existing duplicates before starting the updated service."
                )

            conn.execute("""
                CREATE UNIQUE INDEX IF NOT EXISTS
                jr_club_members_email_unique
                ON jr_club_members (LOWER(email))
            """)

    except Exception:
        pool.close()
        raise

    with _db_lock:
        _db_pool = pool

    log.info("PostgreSQL connection pool initialized.")


def save_signup(name: str, email: str) -> None:
    if _db_pool is None:
        raise RuntimeError("Database connection pool is not initialized.")

    with _db_pool.connection() as conn:
        conn.execute(
            """
            INSERT INTO jr_club_members (name, email)
            VALUES (%s, %s)
            ON CONFLICT DO NOTHING
            """,
            (name, email)
        )


def database_is_ready() -> bool:
    if _db_pool is None:
        return False
    try:
        with _db_pool.connection() as conn:
            conn.execute("SELECT 1")
        return True
    except Exception as exc:
        log.error(
            "Database readiness check failed (exception_type=%s).",
            type(exc).__name__
        )
        return False


def close_database() -> None:
    global _db_pool
    with _db_lock:
        pool = _db_pool
        _db_pool = None
    if pool is not None:
        pool.close()


# ---------------------------------------------------------------------------
# HTTP response helpers
# ---------------------------------------------------------------------------

def response_page(message: str) -> bytes:
    safe_site = html.escape(SITE_NAME)
    safe_message = html.escape(message)
    return (
        "<!doctype html><html lang=\"en\"><head>"
        "<meta charset=\"utf-8\">"
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        f"<title>{safe_site}</title></head>"
        '<body style="font-family:system-ui,sans-serif;max-width:620px;'
        'margin:12vh auto;padding:24px;line-height:1.6">'
        f"<h1>{safe_site}</h1><p>{safe_message}</p>"
        '<p><a href="/">Return to the signup page</a></p>'
        "</body></html>"
    ).encode("utf-8")


# ---------------------------------------------------------------------------
# Client identity and request validation
# ---------------------------------------------------------------------------

def normalize_ip(raw: str | None) -> str | None:
    if not raw:
        return None
    try:
        return str(ipaddress.ip_address(raw.strip()))
    except ValueError:
        return None


def get_client_ip(handler: BaseHTTPRequestHandler) -> str:
    peer = normalize_ip(handler.client_address[0]) or "unknown"

    # Only consume forwarding metadata when the TCP peer is explicitly trusted.
    if not TRUST_PROXY or peer not in TRUSTED_PROXY_IPS:
        return peer

    forwarded_header = handler.headers.get("X-Forwarded-For", "")
    if len(forwarded_header) > 1024:
        return peer

    forwarded = forwarded_header.split(",")
    if len(forwarded) > 10:
        return peer

    chain = [normalize_ip(item) for item in forwarded]
    if any(item is None for item in chain):
        return peer

    for candidate in reversed(chain):
        if candidate not in TRUSTED_PROXY_IPS:
            return candidate

    return peer


def request_host_is_allowed(handler: BaseHTTPRequestHandler) -> bool:
    host_values = handler.headers.get_all("Host", [])
    if len(host_values) != 1:
        return False
    host_header = host_values[0]
    if (
        not host_header
        or len(host_header) > 255
        or "\r" in host_header
        or "\n" in host_header
    ):
        return False

    try:
        parsed_host = urlsplit("//" + host_header)
        hostname = parsed_host.hostname
        # Accessing .port validates that it is numeric and in range.
        _port = parsed_host.port
    except ValueError:
        return False

    if (
        not hostname
        or parsed_host.path
        or parsed_host.query
        or parsed_host.fragment
        or parsed_host.username
        or parsed_host.password
        or any(char.isspace() for char in hostname)
    ):
        return False

    if ALLOWED_HOSTS and hostname.lower() not in ALLOWED_HOSTS:
        return False

    return True


def origin_is_allowed(handler: BaseHTTPRequestHandler) -> bool:
    origin_values = handler.headers.get_all("Origin", [])
    if len(origin_values) > 1:
        return False
    origin = origin_values[0] if origin_values else None
    if not origin:
        return True

    try:
        parsed = urlsplit(origin)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            return False
        if parsed.path not in {"", "/"} or parsed.query or parsed.fragment:
            return False

        if PUBLIC_ORIGIN:
            expected = urlsplit(PUBLIC_ORIGIN)
            return (
                parsed.scheme.lower() == expected.scheme.lower()
                and parsed.netloc.lower() == expected.netloc.lower()
            )

        host = handler.headers.get("Host", "")
        host_parts = urlsplit("//" + host)
        origin_parts = urlsplit("//" + parsed.netloc)
        host_port = host_parts.port
        origin_port = origin_parts.port
        default_port = 443 if parsed.scheme.lower() == "https" else 80
        return (
            (host_parts.hostname or "").lower() == (origin_parts.hostname or "").lower()
            and (host_port or default_port) == (origin_port or default_port)
        )
    except ValueError:
        return False


# ---------------------------------------------------------------------------
# Bounded HTTP server
# ---------------------------------------------------------------------------

class BoundedThreadingHTTPServer(ThreadingHTTPServer):
    # Wait for active request threads before the database pool is closed.
    daemon_threads = False
    block_on_close = True
    allow_reuse_address = True
    request_queue_size = 64

    def __init__(self, server_address, handler_class):
        self.worker_slots = threading.BoundedSemaphore(MAX_WORKERS)
        super().__init__(server_address, handler_class)

    def process_request(self, request, client_address):
        if not self.worker_slots.acquire(blocking=False):
            try:
                request.sendall(
                    b"HTTP/1.1 503 Service Unavailable\r\n"
                    b"Connection: close\r\n"
                    b"Content-Length: 0\r\n"
                    b"Retry-After: 2\r\n\r\n"
                )
            except OSError:
                pass
            finally:
                self.shutdown_request(request)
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


# ---------------------------------------------------------------------------
# Request handler
# ---------------------------------------------------------------------------

class Handler(BaseHTTPRequestHandler):
    server_version = "FFCF"
    sys_version = ""
    protocol_version = "HTTP/1.1"

    def setup(self):
        super().setup()
        self.connection.settimeout(REQUEST_TIMEOUT)

    def log_message(self, _format: str, *_args):
        # Never log raw client IPs, query strings, request bodies, names or email.
        ip = get_client_ip(self)
        try:
            route = urlsplit(getattr(self, "path", "/")).path[:120]
        except ValueError:
            route = "<invalid-path>"
        log.info(
            "HTTP request method=%s route=%r client=%s",
            getattr(self, "command", "-"),
            route,
            fingerprint(ip)
        )

    def log_request(self, code="-", size="-"):
        log.info(
            "HTTP response status=%s bytes=%s client=%s",
            code,
            size,
            fingerprint(get_client_ip(self))
        )

    def send_body(
        self,
        status: int,
        body: bytes,
        content_type: str = "text/html; charset=utf-8",
        extra_headers: dict[str, str] | None = None,
        cache_control: str = "no-store"
    ):
        self.close_connection = True
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", cache_control)
        self.send_header("Connection", "close")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "strict-origin-when-cross-origin")
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        self.send_header("Cross-Origin-Opener-Policy", "same-origin")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("X-Permitted-Cross-Domain-Policies", "none")
        self.send_header("Content-Security-Policy", CONTENT_SECURITY_POLICY)

        if ENABLE_HSTS and COOKIE_SECURE:
            self.send_header(
                "Strict-Transport-Security",
                "max-age=31536000; includeSubDomains"
            )

        if extra_headers:
            for key, value in extra_headers.items():
                # All current extra header values are internally generated.
                if "\r" not in value and "\n" not in value:
                    self.send_header(key, value)

        self.end_headers()

        if self.command != "HEAD":
            try:
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError, OSError):
                pass

    def send_error(self, code, message=None, explain=None):
        # Replace BaseHTTPRequestHandler's detailed default error page.
        descriptions = {
            400: "The request was invalid.",
            403: "This request could not be accepted.",
            404: "Page not found.",
            405: "The requested method is not supported.",
            411: "A valid request length is required.",
            413: "The submitted request is too large.",
            415: "The submitted request format is not supported.",
            429: "Too many attempts. Please wait before trying again.",
            500: "The request could not be completed.",
            501: "The requested operation is not supported.",
            503: "The service is temporarily unavailable."
        }
        body = response_page(descriptions.get(code, "The request could not be completed."))
        self.send_body(code, body, extra_headers={"Allow": "GET, HEAD, POST"} if code == 405 else None)

    def _valid_host_or_reject(self) -> bool:
        if request_host_is_allowed(self):
            return True
        self.send_body(400, response_page("Invalid request host."))
        return False

    def _get_page(self):
        try:
            template = INDEX_FILE.read_text(encoding="utf-8")
        except (OSError, UnicodeError):
            log.exception("Signup HTML template could not be read.")
            self.send_body(503, response_page("The signup page is temporarily unavailable."))
            return

        raw_cookie = self.headers.get("Cookie", "")
        cookie_value = None
        for cookie_part in raw_cookie.split(";"):
            key, separator, value = cookie_part.strip().partition("=")
            if separator and key == SESSION_COOKIE_NAME:
                cookie_value = value
                break

        session_id = validate_session_cookie(cookie_value)
        set_cookie = False
        if session_id is None:
            session_id = secrets.token_urlsafe(32)
            cookie_value = create_session_cookie(session_id)
            set_cookie = True

        token, _nonce = create_csrf_token(session_id)

        try:
            page = inject_form_protections(template, token).encode("utf-8")
        except RuntimeError:
            log.exception("Could not inject form protections into the HTML template.")
            self.send_body(503, response_page("The signup page is temporarily unavailable."))
            return

        headers = {}
        if set_cookie:
            secure = "; Secure" if COOKIE_SECURE else ""
            headers["Set-Cookie"] = (
                f"{SESSION_COOKIE_NAME}={cookie_value}; Path=/; "
                f"HttpOnly; SameSite=Lax; Max-Age={CSRF_TTL_SECONDS}{secure}"
            )

        self.send_body(200, page, extra_headers=headers)

    def _serve_static(self, requested_path: str):
        decoded = unquote(requested_path)
        if (
            not decoded
            or "\x00" in decoded
            or "\\" in decoded
            or any(part in {".", ".."} for part in decoded.split("/"))
            or any(part.startswith(".") for part in decoded.split("/"))
        ):
            self.send_body(404, response_page("Page not found."))
            return

        candidate = (TEMPLATE_DIR / decoded).resolve()

        try:
            candidate.relative_to(TEMPLATE_DIR)
        except ValueError:
            self.send_body(404, response_page("Page not found."))
            return

        if not candidate.is_file() or candidate.suffix.lower() not in STATIC_EXTENSIONS:
            self.send_body(404, response_page("Page not found."))
            return

        try:
            body = candidate.read_bytes()
        except OSError:
            self.send_body(404, response_page("Page not found."))
            return

        content_type = mimetypes.guess_type(candidate.name)[0] or "application/octet-stream"
        if content_type.startswith("text/") or content_type in {
            "application/javascript", "application/json"
        }:
            content_type += "; charset=utf-8"

        self.send_body(
            200,
            body,
            content_type=content_type,
            cache_control="public, max-age=3600"
        )

    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        if not self._valid_host_or_reject():
            return

        path = urlsplit(self.path).path

        if path in {"/", "/Join_page_for_FFACF.html"}:
            self._get_page()
            return

        if path == "/health/live":
            self.send_body(
                200,
                b'{"status":"ok"}',
                content_type="application/json; charset=utf-8"
            )
            return

        if path == "/health/ready":
            ready = database_is_ready()
            status = 200 if ready else 503
            payload = b'{"status":"ready"}' if ready else b'{"status":"not_ready"}'
            self.send_body(
                status,
                payload,
                content_type="application/json; charset=utf-8"
            )
            return

        self._serve_static(path.lstrip("/"))

    def do_POST(self):
        if not self._valid_host_or_reject():
            return

        path = urlsplit(self.path).path
        if path != "/download":
            self.send_body(404, response_page("Page not found."))
            return

        client_ip = get_client_ip(self)
        try:
            allowed, retry_after = rate_limiter.allow(client_network_key(client_ip))
        except Exception:
            self.send_body(
                503,
                response_page("The signup service is temporarily unavailable.")
            )
            return

        if not allowed:
            log.warning("Temporary block triggered for client=%s", fingerprint(client_ip))
            self.send_body(
                429,
                response_page("Too many attempts. Please wait before trying again."),
                extra_headers={"Retry-After": str(max(1, retry_after))}
            )
            return

        user_agent_values = self.headers.get_all("User-Agent", [])
        if len(user_agent_values) != 1:
            self.send_body(403, response_page("This request could not be accepted."))
            return
        user_agent = user_agent_values[0]
        if (
            not user_agent
            or len(user_agent) > 512
            or BOT_UA_RE.search(user_agent)
        ):
            log.warning("Rejected suspicious user-agent client=%s", fingerprint(client_ip))
            self.send_body(403, response_page("This request could not be accepted."))
            return

        if not origin_is_allowed(self):
            self.send_body(403, response_page("This request could not be accepted."))
            return

        # Reject ambiguous transfer encodings and compressed request bodies.
        if self.headers.get("Transfer-Encoding") or self.headers.get("Content-Encoding"):
            self.send_body(400, response_page("Unsupported request encoding."))
            return

        if get_client_ip(self) == "unknown":
            self.send_body(403, response_page("This request could not be accepted."))
            return

        content_lengths = self.headers.get_all("Content-Length", [])
        if len(content_lengths) != 1 or not re.fullmatch(r"[0-9]{1,6}", content_lengths[0].strip()):
            self.send_body(411, response_page("A valid request length is required."))
            return

        content_length = int(content_lengths[0])
        if not 1 <= content_length <= MAX_FORM_SIZE:
            self.send_body(413, response_page("The submitted form is too large."))
            return

        content_type_values = self.headers.get_all("Content-Type", [])
        if (
            len(content_type_values) != 1
            or self.headers.get_content_type() != "application/x-www-form-urlencoded"
        ):
            self.send_body(415, response_page("Unsupported form format."))
            return

        cookie_values = self.headers.get_all("Cookie", [])
        if len(cookie_values) > 1:
            self.send_body(400, response_page("The submitted form is invalid."))
            return

        try:
            raw_body = self.rfile.read(content_length)
            if len(raw_body) != content_length:
                raise ValueError("Incomplete request body")
            body_text = raw_body.decode("utf-8", "strict")
            fields = parse_form_urlencoded(body_text)
        except (UnicodeDecodeError, ValueError):
            self.send_body(400, response_page("The submitted form is invalid."))
            return

        required_fields = {"name", "email", "_csrf", "website"}
        if set(fields) != required_fields or any(len(values) != 1 for values in fields.values()):
            self.send_body(400, response_page("Please submit the signup form correctly."))
            return

        if fields["website"][0].strip():
            log.warning("Honeypot triggered for client=%s", fingerprint(client_ip))
            self.send_body(403, response_page("This request could not be accepted."))
            return

        cookie_value = None
        for cookie_part in self.headers.get("Cookie", "").split(";"):
            key, separator, value = cookie_part.strip().partition("=")
            if separator and key == SESSION_COOKIE_NAME:
                cookie_value = value
                break

        try:
            csrf_ok, csrf_reason = validate_csrf(cookie_value, fields["_csrf"][0])
        except Exception:
            log.exception("CSRF replay-protection service failed.")
            self.send_body(
                503,
                response_page("The signup service is temporarily unavailable.")
            )
            return
        if not csrf_ok:
            log.warning(
                "CSRF validation failed (%s) client=%s",
                csrf_reason,
                fingerprint(client_ip)
            )
            self.send_body(
                403,
                response_page("Your form session expired. Please reload the page and try again.")
            )
            return

        name = normalize_name(fields["name"][0])
        email = normalize_email(fields["email"][0])

        if not name:
            self.send_body(400, response_page("Please enter a valid name."))
            return
        if not email:
            self.send_body(400, response_page("Please enter a valid email address."))
            return

        try:
            save_signup(name, email)
        except Exception as exc:
            # Do not log exception text: database messages can contain row values.
            log.error(
                "Database signup operation failed (exception_type=%s).",
                type(exc).__name__
            )
            self.send_body(
                503,
                response_page("We couldn't process your signup right now. Please try again later.")
            )
            return

        log.info("Signup processed successfully client=%s", fingerprint(client_ip))
        self.send_body(
            200,
            response_page("Thank you! Your Jr. Club signup has been received.")
        )

    def do_OPTIONS(self):
        self.send_body(
            405,
            response_page("The requested method is not supported."),
            extra_headers={"Allow": "GET, HEAD, POST"}
        )


def parse_form_urlencoded(body: str) -> dict[str, list[str]]:
    """Strict, bounded application/x-www-form-urlencoded parser."""
    from urllib.parse import parse_qs
    if re.search(r"%(?![0-9A-Fa-f]{2})", body):
        raise ValueError("Malformed percent escape")
    return parse_qs(
        body,
        keep_blank_values=True,
        strict_parsing=True,
        encoding="utf-8",
        errors="strict",
        max_num_fields=8
    )


# ---------------------------------------------------------------------------
# Entrypoint
# ---------------------------------------------------------------------------

def main():
    if not INDEX_FILE.is_file():
        raise RuntimeError(f"Signup template not found: {INDEX_FILE}")

    # Validate the template before opening the listener.
    template = INDEX_FILE.read_text(encoding="utf-8")
    if not FORM_TAG_RE.search(template) or not FORM_CLOSE_RE.search(template):
        raise RuntimeError("The signup template must contain a form element.")

    if TRUST_PROXY and not TRUSTED_PROXY_IPS:
        log.warning("TRUST_PROXY is enabled but TRUSTED_PROXY_IPS is empty; forwarded headers will be ignored.")

    initialize_database()

    server = BoundedThreadingHTTPServer((HOST, PORT), Handler)
    log.info(
        "FFCF signup server listening on %s:%s (workers=%s)",
        HOST,
        PORT,
        MAX_WORKERS
    )

    try:
        server.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        log.info("Shutdown requested.")
    finally:
        server.server_close()
        close_database()


if __name__ == "__main__":
    main()
