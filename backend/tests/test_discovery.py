from app.services import discovery


def test_resolve_localhost():
    ips = discovery.resolve_dns("localhost")
    assert "127.0.0.1" in ips or "::1" in ips


def test_scan_ports_localhost(vuln_server):
    from urllib.parse import urlparse
    port = urlparse(vuln_server).port
    open_ports = discovery.scan_ports("127.0.0.1", ports=[port], timeout=1.0)
    assert port in open_ports


def test_detect_http_service(vuln_server):
    from urllib.parse import urlparse
    parsed = urlparse(vuln_server)
    svc = discovery.detect_http_service(parsed.hostname, parsed.port)
    assert svc is not None
    assert svc["title"] == "Vuln App"


def test_fingerprint(vuln_server):
    from urllib.parse import urlparse
    parsed = urlparse(vuln_server)
    svc = discovery.detect_http_service(parsed.hostname, parsed.port)
    hits = discovery.fingerprint_web(svc)
    assert isinstance(hits, list)
