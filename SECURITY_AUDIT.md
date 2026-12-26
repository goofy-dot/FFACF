# Security review and implementation record

Review target: uploaded `FFACF-secure-backend(3).zip`.

The following are concrete weaknesses or missing controls in the uploaded `app.py`. These are code-review findings, not claims that every item was exploitable in every deployment.

## Findings in the original code (30)

| # | Original weakness | Updated-code status |
|---:|---|---|
| 1 | CSP blocked the existing Google Fonts stylesheet. | Fixed: explicit `style-src` source. |
| 2 | CSP blocked Google Fonts font files. | Fixed: explicit `font-src`. |
| 3 | CSP blocked the logo hosted at `www.friendsforcause.org`. | Fixed: explicit `img-src`. |
| 4 | CSP blocked the page's inline CSS. | Fixed: inline styles permitted; inline scripts remain disallowed. |
| 5 | Only two HTML paths were served; separate static files returned 404. | Fixed: safe static-file routing for known asset extensions. |
| 6 | ThreadingHTTPServer created a thread per accepted connection without a cap. | Fixed: bounded worker semaphore. |
| 7 | No backpressure response existed when worker capacity was exhausted. | Fixed: excess connections receive 503 and are closed. |
| 8 | The in-memory limiter had no hard cap on active IP records. | Fixed: bounded OrderedDict store. |
| 9 | The in-memory limiter reset on restart. | Mitigated conditionally: Redis-backed limits are available when `REDIS_URL` is configured; local mode remains process-local. |
| 10 | Limits were not shared across instances. | Mitigated conditionally: configure Redis for shared limits. |
| 11 | Repeat offenders only received 429 responses, not escalating temporary blocks. | Fixed: progressive temporary blocks with a maximum duration and strike reset. |
| 12 | IPv6 privacy addresses could rotate between buckets. | Mitigated: IPv6 addresses are grouped by configurable prefix, default /64. |
| 13 | Raw IPs were used as limiter keys. | Fixed: HMAC fingerprints are used as limiter keys. |
| 14 | Access logs included raw client IPs. | Fixed: logs use keyed client fingerprints. |
| 15 | The signup form had no CSRF token. | Fixed: a signed token is injected into the returned page. |
| 16 | No signed browser session was associated with the form. | Fixed: signed, time-limited HttpOnly/SameSite session cookie. |
| 17 | Form tokens could be replayed. | Fixed: one-time nonce tracking; Redis-backed when Redis is configured. |
| 18 | There was no honeypot field. | Fixed: an off-screen field is injected at response time. |
| 19 | There was no minimum form-completion time. | Fixed: configurable minimum age (default one second). |
| 20 | User-agent denylisting was easy to bypass and could cause false positives. | Partially mitigated: retained only as a weak scanner signal; CSRF, honeypot, timing and rate limits provide separate layers. No user-agent check can prove a visitor is human. |
| 21 | No Origin validation was performed. | Fixed when Origin is present; signed CSRF and SameSite cookie remain required even when Origin is absent. |
| 22 | No Host allowlist was available. | Fixed conditionally: set `ALLOWED_HOSTS` in production; duplicate and malformed Host headers are rejected. |
| 23 | `Transfer-Encoding` was not explicitly rejected. | Fixed: transfer-encoded request bodies are rejected. |
| 24 | Duplicate `Content-Length` headers were not explicitly rejected. | Fixed: exactly one decimal Content-Length is required. |
| 25 | Compressed request bodies were not explicitly rejected. | Fixed: Content-Encoding is rejected. |
| 26 | Email domain validation and internationalized domain handling were incomplete. | Fixed: domain labels are validated after IDNA conversion, including final length checks. |
| 27 | The entire email address was lowercased, changing local-part case. | Fixed: local-part case is preserved; domain is lowercased. |
| 28 | Name validation blocked only a narrow ASCII control range. | Fixed: Unicode control/format/surrogate/private/unassigned categories are rejected. |
| 29 | Each signup opened a new database connection. | Fixed: bounded PostgreSQL connection pool and statement timeout. |
| 30 | There were no liveness/readiness endpoints. | Fixed: `/health/live` and `/health/ready`. |

## 10 additional, useful-but-not-required enhancements added

1. Optional Redis-backed shared rate limits and one-time CSRF nonce storage.
2. Escalating temporary IP blocks with a maximum duration and strike reset.
3. IPv6 prefix grouping for abuse-limit keys.
4. Runtime-injected off-screen honeypot without editing source HTML.
5. HMAC-signed CSRF token bound to an HttpOnly, SameSite cookie.
6. One-time form-token replay prevention.
7. Minimum form age to reject instant submissions.
8. Bounded PostgreSQL connection pooling and statement timeouts.
9. Liveness and database-readiness endpoints.
10. Safe static-file serving with path traversal and dotfile checks.

Additional hardening includes strict request parsing, privacy-conscious logs, safe error pages, security headers, a CSP compatible with the existing remote fonts/logo and inline CSS, duplicate-email preflight, bounded worker concurrency and deployment guidance.

## Verification cycles

See `TEST_RESULTS.md` for the two test cycles and remaining untested external integrations.
