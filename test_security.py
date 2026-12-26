import os
import re
import sys
import threading
import time
import unittest
from http.client import HTTPConnection
from pathlib import Path
from urllib.parse import urlencode

# Deterministic, isolated settings for the regression suite.
os.environ.setdefault("APP_ENV", "test")
os.environ.setdefault("SECRET_KEY", "test-secret-key-that-is-at-least-32-bytes-long")
os.environ.setdefault("DATABASE_URL", "postgresql://unit-test.invalid/not-used")
os.environ.setdefault("REDIS_URL", "")
os.environ.setdefault("BOT_MIN_FORM_AGE_SECONDS", "0")
os.environ.setdefault("RATE_LIMIT_MAX_REQUESTS", "2")
os.environ.setdefault("BASE_BLOCK_SECONDS", "30")
os.environ.setdefault("MAX_BLOCK_SECONDS", "60")
os.environ.setdefault("COOKIE_SECURE", "false")

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import app  # noqa: E402


class ValidationTests(unittest.TestCase):
    def test_name_normalization(self):
        self.assertEqual(app.normalize_name("  Alex Smith  "), "Alex Smith")
        self.assertIsNone(app.normalize_name("   "))
        self.assertIsNone(app.normalize_name("bad\x00name"))
        self.assertIsNone(app.normalize_name("bad\u200bname"))

    def test_email_normalization(self):
        self.assertEqual(
            app.normalize_email("Alex+Club@Example.COM"),
            "Alex+Club@example.com"
        )
        self.assertEqual(
            app.normalize_email("alex@münich.example"),
            "alex@xn--mnich-kva.example"
        )
        self.assertIsNone(app.normalize_email("x..y@example.com"))
        self.assertIsNone(app.normalize_email("x@example"))
        self.assertIsNone(app.normalize_email("x@-bad.example"))
        self.assertIsNone(app.normalize_email("a@" + ("ü" * 60) + ".example"))

    def test_malformed_percent_escape_is_rejected(self):
        with self.assertRaises(ValueError):
            app.parse_form_urlencoded("name=Alex%ZZ&email=a%40b.com")

    def test_ipv6_clients_are_grouped_by_prefix(self):
        left = app.client_network_key("2001:db8:abcd:12::1")
        right = app.client_network_key("2001:db8:abcd:12::ffff")
        different = app.client_network_key("2001:db8:abcd:13::1")
        self.assertEqual(left, right)
        self.assertNotEqual(left, different)

    def test_honeypot_and_csrf_are_injected_without_replacing_form(self):
        source = '<form action="/download" method="post"><input name="name"></form>'
        token = "12345.nonce.signature"
        result = app.inject_form_protections(source, token)
        self.assertIn('name="_csrf"', result)
        self.assertIn('name="website"', result)
        self.assertIn('<input name="name">', result)
        self.assertTrue(result.endswith("</form>"))

    def test_injection_rejects_wrong_form_action(self):
        with self.assertRaises(RuntimeError):
            app.inject_form_protections(
                '<form action="/other" method="post"></form>',
                "x"
            )

    def test_csrf_token_is_signed_and_single_use(self):
        session_id = "A" * 43
        cookie = app.create_session_cookie(session_id)
        self.assertEqual(app.validate_session_cookie(cookie), session_id)
        token, _ = app.create_csrf_token(session_id)
        self.assertEqual(app.validate_csrf(cookie, token), (True, "ok"))
        self.assertEqual(app.validate_csrf(cookie, token), (False, "replay"))

    def test_csrf_rejects_tampering(self):
        session_id = "B" * 43
        cookie = app.create_session_cookie(session_id)
        token, _ = app.create_csrf_token(session_id)
        changed = token[:-1] + ("0" if token[-1] != "0" else "1")
        valid, _reason = app.validate_csrf(cookie, changed)
        self.assertFalse(valid)

    def test_session_cookie_expires(self):
        session_id = "C" * 43
        old_time = int(time.time()) - app.CSRF_TTL_SECONDS - 10
        signature = app._signature(f"session:{session_id}:{old_time}")
        cookie = f"{session_id}.{old_time}.{signature}"
        self.assertIsNone(app.validate_session_cookie(cookie))

    def test_rate_limit_escalates_to_temporary_block(self):
        limiter = app.RateLimiter()
        key = "192.0.2.55/32"
        self.assertEqual(limiter.allow(key), (True, 0))
        self.assertEqual(limiter.allow(key), (True, 0))
        allowed, retry = limiter.allow(key)
        self.assertFalse(allowed)
        self.assertGreaterEqual(retry, 30)
        self.assertFalse(limiter.allow(key)[0])

    def test_response_page_escapes_untrusted_text(self):
        data = app.response_page("<script>alert(1)</script>")
        self.assertNotIn(b"<script>alert(1)</script>", data)
        self.assertIn(b"&lt;script&gt;", data)


class HTTPIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.saved = []
        app.save_signup = lambda name, email: cls.saved.append((name, email))
        cls.server = app.BoundedThreadingHTTPServer(
            ("127.0.0.1", 0),
            app.Handler
        )
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=3)

    def request(self, method, path, body=None, headers=None):
        connection = HTTPConnection("127.0.0.1", self.port, timeout=5)
        connection.request(method, path, body=body, headers=headers or {})
        response = connection.getresponse()
        payload = response.read()
        result = response.status, response.headers, payload
        connection.close()
        return result

    def test_page_injects_protection_and_keeps_visual_html(self):
        status, headers, body = self.request("GET", "/")
        self.assertEqual(status, 200)
        self.assertIn(b'name="_csrf"', body)
        self.assertIn(b'name="website"', body)
        self.assertIn(b"https://fonts.googleapis.com", body)
        self.assertIn("Content-Security-Policy", headers)
        policy = headers["Content-Security-Policy"]
        self.assertIn("https://fonts.googleapis.com", policy)
        self.assertIn("https://www.friendsforcause.org", policy)
        self.assertIn("'unsafe-inline'", policy)
        self.assertIn("HttpOnly", headers.get("Set-Cookie", ""))
        self.assertIn("SameSite=Lax", headers.get("Set-Cookie", ""))

    def test_signup_submission_end_to_end(self):
        status, headers, body = self.request("GET", "/")
        self.assertEqual(status, 200)
        csrf_match = re.search(rb'name="_csrf" value="([^"]+)"', body)
        self.assertIsNotNone(csrf_match)
        cookie = headers.get("Set-Cookie", "").split(";", 1)[0]
        token = csrf_match.group(1).decode()

        form = urlencode({
            "name": "Test Member",
            "email": "Test.Member@example.com",
            "_csrf": token,
            "website": ""
        })
        status, _post_headers, payload = self.request(
            "POST",
            "/download",
            body=form,
            headers={
                "Content-Type": "application/x-www-form-urlencoded",
                "User-Agent": "Mozilla/5.0 Regression Test",
                "Cookie": cookie
            }
        )
        self.assertEqual(status, 200, payload.decode(errors="replace"))
        self.assertIn(b"signup has been received", payload)
        self.assertEqual(
            self.saved[-1],
            ("Test Member", "Test.Member@example.com")
        )

    def test_invalid_origin_is_rejected(self):
        status, _headers, _body = self.request(
            "POST",
            "/download",
            body="",
            headers={
                "Content-Type": "application/x-www-form-urlencoded",
                "User-Agent": "Mozilla/5.0 Regression Test",
                "Origin": "https://attacker.invalid"
            }
        )
        self.assertEqual(status, 403)

    def test_live_health_endpoint(self):
        status, headers, body = self.request("GET", "/health/live")
        self.assertEqual(status, 200)
        self.assertEqual(headers.get_content_type(), "application/json")
        self.assertEqual(body, b'{"status":"ok"}')

    def test_readiness_endpoint_fails_closed_without_database(self):
        status, _headers, body = self.request("GET", "/health/ready")
        self.assertEqual(status, 503)
        self.assertIn(b"not_ready", body)

    def test_head_does_not_send_response_body(self):
        status, headers, body = self.request("HEAD", "/")
        self.assertEqual(status, 200)
        self.assertGreater(int(headers["Content-Length"]), 0)
        self.assertEqual(body, b"")

    def test_traversal_is_rejected(self):
        status, _headers, body = self.request("GET", "/%2e%2e/app.py")
        self.assertEqual(status, 404)
        self.assertNotIn(b"SECRET_KEY", body)

    def test_existing_alias_is_supported(self):
        status, _headers, body = self.request("GET", "/Join_page_for_FFACF.html")
        self.assertEqual(status, 200)
        self.assertIn(b"Join the Jr. Club", body)

    def test_static_assets_are_served_safely(self):
        asset = Path(app.TEMPLATE_DIR) / "regression-test.css"
        asset.write_text("body { color: green; }", encoding="utf-8")
        try:
            status, headers, body = self.request("GET", "/regression-test.css")
            self.assertEqual(status, 200)
            self.assertEqual(headers.get_content_type(), "text/css")
            self.assertEqual(body, b"body { color: green; }")
        finally:
            asset.unlink(missing_ok=True)


if __name__ == "__main__":
    unittest.main(verbosity=2)
