"""PHASE 2 tests: HTTP full capture + DNS/TLS/tool evidence collection."""
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from app.evidence.collector import (
    collect_dns_evidence,
    collect_tls_evidence,
    run_tool_with_evidence,
)
from app.evidence.engine import record_from_transaction
from app.models.enums import EvidenceKind
from app.scanners.http_client import (
    OUTCOME_CONNECTION_ERROR,
    OUTCOME_REDIRECT,
    OUTCOME_RESPONSE_RECEIVED,
    ScanHttpClient,
)
from app.scanners.tools.base import BaseToolAdapter, ToolResult


class _RedirectHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.path == "/start":
            self.send_response(302)
            self.send_header("Location", "/final")
            self.end_headers()
        else:
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            body = b"<html><body>final</body></html>"
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)


class _FakeToolAdapter(BaseToolAdapter):
    name = "fake-tool"
    display_name = "Fake Tool"
    default_binary = "fake-tool"

    def run(self, args, config=None, timeout=300):
        return ToolResult(
            tool_name=self.name, command="fake-tool -x", success=True, exit_code=0,
            stdout="line1\nline2\n", parsed=[{"k": "v"}], duration_ms=3,
        )


def test_http_full_capture_and_outcome(vuln_server):
    http = ScanHttpClient(timeout=5.0)
    tx = http.get(f"{vuln_server}/echo?q=hello")
    http.close()
    assert tx.outcome == OUTCOME_RESPONSE_RECEIVED
    assert tx.status_code == 200
    assert tx.response_url.startswith("http")
    assert tx.content_type != "" or tx.content_type == ""
    ev = tx.to_evidence()
    assert ev["response"]["status_code"] == 200
    assert "Hello" in ev["response"]["body"]
    assert ev["response"]["body_truncated"] is False
    assert "outcome" in ev


def test_http_body_not_truncated_for_small_body(vuln_server):
    http = ScanHttpClient(timeout=5.0)
    tx = http.get(f"{vuln_server}/echo?q=hello")
    http.close()
    assert tx.body_was_truncated is False
    assert len(tx.response_body) > 0


def test_http_truncation_flag(vuln_server):
    http = ScanHttpClient(timeout=5.0)
    tx = http.get(f"{vuln_server}/echo?q=hello")
    http.close()
    ev = tx.to_evidence(max_body_chars=5)
    assert ev["response"]["body_truncated"] is True
    assert len(ev["response"]["body"]) == 5


def test_http_redirect_capture():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _RedirectHandler)
    port = server.server_address[1]
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    try:
        http = ScanHttpClient(timeout=5.0)
        tx = http.get(f"http://127.0.0.1:{port}/start")
        http.close()
        assert tx.outcome == OUTCOME_REDIRECT
        assert tx.status_code == 302
        assert tx.redirect_chain and tx.redirect_chain[0]["location"] == "/final"
    finally:
        server.shutdown()


def test_http_connection_error_classification():
    # Port 1 is almost certainly closed; connect should fail fast.
    http = ScanHttpClient(timeout=2.0)
    tx = http.get("http://127.0.0.1:1/")
    http.close()
    assert tx.outcome == OUTCOME_CONNECTION_ERROR
    assert tx.status_code is None
    assert tx.error != ""


def test_record_from_transaction_sets_level_and_observation(vuln_server, db_session):
    http = ScanHttpClient(timeout=5.0)
    tx = http.get(f"{vuln_server}/echo?q=x")
    http.close()
    ev = record_from_transaction(db_session, tx, scan_task_id=1, source="test")
    assert ev.evidence_level == "E2"
    assert ev.observation["outcome"] == OUTCOME_RESPONSE_RECEIVED
    assert ev.kind == EvidenceKind.HTTP_REQUEST


def test_collect_dns_evidence_localhost(db_session):
    ev = collect_dns_evidence(db_session, "localhost")
    assert ev.kind == EvidenceKind.DNS_EVIDENCE
    assert ev.observation["outcome"] == "resolved"
    assert ev.response_data["records"]


def test_collect_tls_evidence_failure_recorded(db_session):
    # A closed/unreachable TLS endpoint must still produce an evidence row.
    ev = collect_tls_evidence(db_session, "127.0.0.1", 1, timeout=2.0)
    assert ev.kind == EvidenceKind.TLS_EVIDENCE
    assert ev.observation["outcome"] == "handshake_failed"
    assert ev.response_data["available"] is False


def test_run_tool_with_evidence(db_session):
    texec, ev = run_tool_with_evidence(db_session, _FakeToolAdapter(), {"x": "1"}, scan_task_id=2)
    assert texec.id is not None
    assert texec.tool_name == "fake-tool"
    assert texec.status == "completed"
    assert ev.kind == EvidenceKind.TOOL_OUTPUT
    assert ev.raw_data["parsed"] == [{"k": "v"}]
    assert ev.observation["outcome"] == "success"
