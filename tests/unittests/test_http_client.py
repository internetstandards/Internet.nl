import socket
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest.mock import patch

import requests
from django.test import SimpleTestCase

from checks.http_client import _normalize_redirect_url, http_get


class _RedirectHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/start":
            self.send_response(302)
            self.send_header("Location", f"http://%e2%9c%85.localhost:{self.server.server_port}/final")
            self.end_headers()
        else:
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")

    def log_message(self, format, *args):
        pass


class NormalizeRedirectUrlTestCase(SimpleTestCase):
    def test_pct_encoded_idn_host_is_punycoded(self):
        self.assertEqual(
            _normalize_redirect_url("https://%e2%9c%85.v1.b6a.nl/"),
            "https://xn--0bi.v1.b6a.nl/",
        )

    def test_pct_encoded_host_keeps_port_and_userinfo(self):
        self.assertEqual(
            _normalize_redirect_url("https://user@%E2%9C%85.example:8443/path?q=1"),
            "https://user@xn--0bi.example:8443/path?q=1",
        )

    def test_plain_and_punycode_hosts_are_unchanged(self):
        self.assertEqual(_normalize_redirect_url("https://internet.nl/"), "https://internet.nl/")
        self.assertEqual(_normalize_redirect_url("https://xn--0bi.example/"), "https://xn--0bi.example/")

    def test_ipv6_host_is_unchanged(self):
        self.assertEqual(_normalize_redirect_url("http://[::1]:8080/"), "http://[::1]:8080/")


class RedirectToPctEncodedIdnTestCase(SimpleTestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.server = HTTPServer(("127.0.0.1", 0), _RedirectHandler)
        cls.server_port = cls.server.server_port
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=5)
        super().tearDownClass()

    def test_redirect_to_pct_encoded_idn_host_is_followed(self):
        real_getaddrinfo = socket.getaddrinfo

        def fake_getaddrinfo(host, port, *args, **kwargs):
            if host == "xn--0bi.localhost":
                host = "127.0.0.1"
            return real_getaddrinfo(host, port, *args, **kwargs)

        session = requests.Session()
        session.trust_env = False
        with patch("socket.getaddrinfo", side_effect=fake_getaddrinfo):
            response = http_get(f"http://127.0.0.1:{self.server_port}/start", session=session)

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.text, "ok")
        self.assertEqual(response.url, f"http://xn--0bi.localhost:{self.server_port}/final")
        self.assertEqual(response.history[0].status_code, 302)
