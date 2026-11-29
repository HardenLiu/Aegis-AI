from app.models.enums import Severity
from app.scanners.http_client import ScanHttpClient
from app.scanners.plugin_base import PluginContext, Target, load_plugins
from app.scanners.plugins.sql_injection import SQLInjectionPlugin
from app.scanners.plugins.command_injection import CommandInjectionPlugin
from app.scanners.plugins.xss import XSSPlugin
from app.scanners.plugins.ssti import SSTIPlugin
from app.scanners.plugins.path_traversal import PathTraversalPlugin


def _ctx(mode="balanced"):
    return PluginContext(mode=mode, policy={})


def test_sqli_error_based(vuln_server):
    target = Target(url=f"{vuln_server}/sqli?id=1")
    http = ScanHttpClient(timeout=5.0)
    findings = SQLInjectionPlugin().run(target, _ctx("balanced"), http)
    http.close()
    assert any("SQL" in f.title for f in findings)
    assert findings[0].evidence, "应捕获证据"


def test_command_injection_time_based(vuln_server):
    target = Target(url=f"{vuln_server}/cmd?c=whoami")
    http = ScanHttpClient(timeout=10.0)
    findings = CommandInjectionPlugin().run(target, _ctx("balanced"), http)
    http.close()
    assert any("命令注入" in f.title for f in findings)


def test_xss_reflected(vuln_server):
    target = Target(url=f"{vuln_server}/echo?q=hello")
    http = ScanHttpClient(timeout=5.0)
    findings = XSSPlugin().run(target, _ctx("balanced"), http)
    http.close()
    assert any("XSS" in f.title for f in findings)


def test_ssti(vuln_server):
    target = Target(url=f"{vuln_server}/ssti?name=foo")
    http = ScanHttpClient(timeout=5.0)
    findings = SSTIPlugin().run(target, _ctx("balanced"), http)
    http.close()
    assert any("SSTI" in f.title for f in findings)


def test_path_traversal(vuln_server):
    target = Target(url=f"{vuln_server}/file?f=index.txt")
    http = ScanHttpClient(timeout=5.0)
    findings = PathTraversalPlugin().run(target, _ctx("balanced"), http)
    http.close()
    assert any("路径穿越" in f.title for f in findings)


def test_all_plugins_registered():
    load_plugins()
    from app.scanners.plugin_base import all_plugins
    ids = {c.id for c in all_plugins()}
    assert {"sql-injection", "command-injection", "xss", "ssti", "xxe", "path-traversal", "ssrf", "misconfiguration"} <= ids
