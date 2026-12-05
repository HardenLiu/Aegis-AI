"""PHASE 5 tests: plugin evidence matrix, structured evidence, 4-mode routing."""
from app.evidence.engine import record_from_finding
from app.evidence.plugin_matrix import get_plugin_profile, plugin_evidence_profiles
from app.scanners.plugin_base import available_plugins_for_mode, load_plugins, all_plugins


def test_plugin_matrix_covers_all_plugins():
    load_plugins()
    profiles = plugin_evidence_profiles()
    ids = {p["id"] for p in profiles}
    assert len(ids) == len(all_plugins())
    assert {"sql-injection", "command-injection", "xss", "ssti", "xxe", "path-traversal",
            "ssrf", "idor", "file-upload", "authentication", "misconfiguration",
            "known-cve", "exposed-services", "api-security"} <= ids


def test_plugin_matrix_indicator_flags():
    load_plugins()
    by_id = {p["id"]: p for p in plugin_evidence_profiles()}
    assert by_id["xss"]["provides_indicator"] is True
    assert by_id["ssti"]["provides_indicator"] is True
    assert by_id["xxe"]["provides_indicator"] is True
    assert by_id["path-traversal"]["provides_indicator"] is True
    assert by_id["sql-injection"]["provides_indicator"] is False  # signature-based, no single indicator


def test_get_plugin_profile():
    p = get_plugin_profile("sql-injection")
    assert p and p["category"] == "injection"


def test_four_mode_routing():
    load_plugins()
    def ids(mode, authorized):
        return {c.id for c in available_plugins_for_mode(mode, authorized)}

    # Passive mode never enables active plugins.
    assert "sql-injection" not in ids("passive", True)
    assert "misconfiguration" in ids("passive", False)  # passive plugin always available

    # Balanced enables balanced-level active plugins but not deep-only ones.
    bal = ids("balanced", True)
    assert "sql-injection" in bal
    assert "ssrf" not in bal

    # Deep enables SSRF/IDOR/file-upload; research enables everything at that level.
    deep = ids("deep", True)
    assert "ssrf" in deep and "idor" in deep and "file-upload" in deep

    # Without authorization, active plugins are withheld regardless of mode.
    assert "sql-injection" not in ids("research", False)


def test_record_from_finding_structured_evidence(db_session):
    evs = record_from_finding(
        db_session, vulnerability_id=1, scan_task_id=1, asset_id=1, source="xss",
        url="http://x/?q=1", parameter="q", method="GET",
        evidence_items=[{
            "request": {"method": "GET", "url": "http://x/?q=<script>"},
            "response": {"status_code": 200, "body": "<script>", "body_length": 8},
            "outcome": "response_received",
        }],
    )
    assert len(evs) == 1
    assert evs[0].evidence_class == "raw"
    assert evs[0].evidence_level == "E2"
    assert evs[0].observation["outcome"] == "response_received"
    assert evs[0].request_hash and evs[0].response_hash
