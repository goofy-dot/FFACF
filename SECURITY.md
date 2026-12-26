# FFCF Jr. Club backend

## Files
- `app.py`: bounded HTTP server, form processing, CSRF, abuse controls and database access.
- `template/index.html`: original page; kept byte-for-byte unchanged.
- `requirements.txt`: Python dependencies.
- `.env.example`: configuration template.
- `tests/`: automated regression and security tests.

## Install and run

Use Python 3.10 or newer.

```bash
python -m venv .venv
# Windows:
.venv\\Scripts\\activate
# macOS/Linux:
source .venv/bin/activate

pip install -r requirements.txt
```

Copy `.env.example` to `.env`, set `DATABASE_URL`, and set `SECRET_KEY` to a random secret of at least 32 bytes. For example, generate a value with:

```bash
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

Start with:

```bash
python app.py
```

The service uses the existing `/download` POST endpoint and the `name` and `email` inputs. It injects the hidden CSRF field and honeypot into the HTML response at runtime; it does not alter the saved HTML or CSS file.

## Database

At startup the service:
1. Opens a bounded PostgreSQL connection pool.
2. Creates `jr_club_members` if it does not exist.
3. Checks for case-insensitive duplicate existing email addresses.
4. Creates a case-insensitive unique email index.

If existing duplicate addresses are found, resolve them before restarting. Run the application with a database role restricted to the tables and operations it needs. For tightly managed production databases, apply schema changes through a migration account separately and remove DDL rights from the runtime account after provisioning.

## Abuse protection

- Sliding-window IP rate limit.
- Escalating temporary blocks instead of permanent bans.
- IPv6 prefix grouping to make address rotation less effective.
- Bounded in-memory tracking when Redis is not configured.
- Optional Redis-backed shared limits and one-time CSRF nonce storage.
- Small scanner user-agent denylist (not treated as proof of bot identity).
- Runtime-injected honeypot.
- Signed CSRF tokens tied to an HttpOnly, SameSite session cookie.
- Single-use form nonces and a configurable minimum form age.
- Strict content type, body length, duplicate field and encoding checks.

The in-memory limiter and replay store are single-process only. For multiple processes or instances, configure `REDIS_URL`. If Redis is configured but unavailable, the service fails closed rather than silently falling back to weaker local protection.

## Static files and compatibility

- `/` and `/Join_page_for_FFACF.html` serve the existing page.
- Safe static files inside `template/` are served with path traversal and dotfile checks.
- The CSP explicitly permits the existing inline CSS, Google Fonts, and Friends for a Cause logo host. It does not enable inline JavaScript.
- Existing page markup, form action, visible labels, layout, and styling are not changed on disk.

## Production deployment

The built-in server is more constrained than the original unbounded thread-per-request setup, but it is not a substitute for a mature production server stack. Put it behind a maintained reverse proxy and WAF, with:
- HTTPS enforced at the proxy.
- Edge-level request and connection limits.
- A request-header/body limit and slow-client timeout.
- A firewall allowing only the proxy to reach the application port.
- A private PostgreSQL endpoint and least-privilege credentials.
- Redis for shared abuse controls when scaling beyond one process.
- Monitoring, encrypted backups, dependency updates and a documented retention policy.

Set `COOKIE_SECURE=true`, `APP_ENV=production`, a persistent strong `SECRET_KEY`, and `ENABLE_HSTS=true` only when HTTPS is correctly deployed. Set `PUBLIC_ORIGIN` to the exact public origin, such as `https://example.org`, and set `ALLOWED_HOSTS` to the permitted hostnames. Never trust forwarded client IP headers unless the direct proxy peer IPs are listed in `TRUSTED_PROXY_IPS`.

## Youth privacy

This form collects a young person's name and email address. The organization should publish an appropriate privacy notice, define who can access the contact list, establish retention/deletion rules, and determine any parental or guardian consent requirements before collecting information. Do not add more personal data than necessary.
