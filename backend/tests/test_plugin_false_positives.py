"""Regression tests: catch-all/redirect responses must not surface as findings.

A common false-positive source is a target that serves the homepage (200) for
every path/parameter instead of a 404 or a distinct page. Path-probing plugins
and the SSRF OOB probe must not report a vulnerability in that case.
"""
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

import pytest

from app.scanners.http_client import ScanHttpClient
from app.scanners.plugin_base import PluginContext, Target
from app.scanners.plugins.api_security import APISecurityPlugin
from app.scanners.plugins.auth import AuthPlugin
from app.scanners.plugins.misconfiguration import MisconfigurationPlugin
from app.scanners.plugins.ssrf import SSRFPlugin


class CatchAllHandler(BaseHTTPRequestHandler):
    HOMEPAGE = "<html><head><title>首页</title></head><body><a href='/admin'>管理入口</a></body></html>"

    def log_message(self, *a):
        pass

    def do_GET(self):
        body = self.HOMEPAGE
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body.encode())


@pytest.fixture()
def catch_all_server():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), CatchAllHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


def _target(url: str) -> Target:
    p = urlparse(url)
    return Target(url=url, host=p.hostname or "", port=p.port or 80, scheme=p.scheme)


def test_catch_all_homepage_not_flagged_as_sensitive_api(catch_all_server):
    http = ScanHttpClient()
    try:
        out = APISecurityPlugin().run(_target(catch_all_server + "/"), PluginContext(mode="balanced"), http)
        assert not [f for f in out if "敏感 API" in f.title], [f.title for f in out]
    finally:
        http.close()


def test_catch_all_homepage_not_flagged_as_sensitive_file(catch_all_server):
    http = ScanHttpClient()
    try:
        out = MisconfigurationPlugin().run(_target(catch_all_server + "/"), PluginContext(mode="balanced"), http)
        assert not [f for f in out if "敏感文件" in f.title], [f.title for f in out]
    finally:
        http.close()


def test_homepage_not_flagged_as_admin_page(catch_all_server):
    http = ScanHttpClient()
    try:
        out = AuthPlugin().run(_target(catch_all_server + "/"), PluginContext(mode="balanced"), http)
        assert not [f for f in out if "未授权访问管理" in f.title], [f.title for f in out]
    finally:
        http.close()


def test_ssrf_no_speculative_oob_finding(catch_all_server):
    http = ScanHttpClient()
    try:
        out = SSRFPlugin().run(
            _target(catch_all_server + "/"),
            PluginContext(mode="balanced", oob_callback_url="http://oob.local"),
            http,
        )
        assert not [f for f in out if "待确认" in f.title or "带外验证" in f.title], [f.title for f in out]
    finally:
        http.close()
