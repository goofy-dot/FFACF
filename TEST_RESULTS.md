# Test results

## Cycle 1 — initial verification

- Python compilation: passed for `app.py` and `tests/test_security.py`.
- Automated tests: 17 tests passed; 0 failed.
- HTTP integration checks ran against a local in-process server.
- The signup POST was tested with the database write mocked, so the form/session/request flow was exercised without requiring real database credentials.

The follow-up code review identified additional edge cases before the second pass: server-side session-cookie expiry, internationalized email-domain conversion and final-length checking, malformed percent escapes, worker shutdown ordering, duplicate security-sensitive headers, and avoiding exception text in signup error logs. Those were corrected before Cycle 2.

## Cycle 2 — verification after fixes

- Python compilation: passed for `app.py` and `tests/test_security.py`.
- Automated tests: 20 tests passed; 0 failed.
- Re-tested signup form delivery and successful POST, session/CSRF signing and replay, CSRF tampering, Origin rejection, honeypot injection, form parsing, email/name validation, IDN conversion, IPv6 grouping, escalating rate limits, static assets, path traversal rejection, HEAD behavior and health endpoints.
- The suite was run again after the final email length-validation adjustment; all 20 tests passed.

## Package integrity

The packaged `template/index.html` is byte-for-byte identical to the uploaded original. The archive was checked after creation.

## Not tested against live infrastructure

No live PostgreSQL or Redis service was available in the test run. Therefore, database schema creation, connection-pool behavior against your actual database, Redis Lua execution, real reverse-proxy IP forwarding, HTTPS/HSTS, and WAF behavior still need staging verification. The in-process HTTP tests mock the database write; they do not prove a production deployment is ready.

The included Python server has bounded workers and request timeouts, but the deployment guide still recommends a maintained reverse proxy/WAF and does not present the standard-library server as a complete replacement for a production server stack.
