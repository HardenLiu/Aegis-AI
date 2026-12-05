"""PHASE 4 安全回归测试：Validation Engine 的 SSRF / 授权范围防护。"""
from app.models.asset import Asset, AssetAuthorization
from app.models.vulnerability import Evidence, Vulnerability
from app.verification.engine import (
    VERDICT_BLOCKED,
    _url_in_scope,
    verify_vulnerability,
)


def _asset(db, *, atype, value, project_id=1):
    a = Asset(project_id=project_id, asset_type=atype, value=value, name=value, source="manual")
    db.add(a); db.commit(); db.refresh(a)
    db.add(AssetAuthorization(project_id=project_id, asset_id=a.id, status="authorized", authorized_by="t"))
    db.commit()
    return a


def _vuln_with_evidence(db, url, asset_id):
    v = Vulnerability(
        project_id=1, asset_id=asset_id, plugin_name="ssrf", title="SSRF", category="injection",
        severity="high", confidence=0.9, url=url, parameter="u", method="GET",
        description="SSRF", impact="内网访问", remediation="白名单",
    )
    db.add(v); db.commit(); db.refresh(v)
    db.add(Evidence(
        vulnerability_id=v.id, kind="http_response", source="ssrf", url=url,
        parameter="u", request_data={"method": "GET", "url": url, "headers": {}, "body": ""},
        response_data={"status_code": 200, "body": "ok", "body_length": 2},
        observation={"facts": [], "limitations": [], "outcome": "response_received"},
    ))
    db.commit()
    return v


# --- 单元测试：_url_in_scope ---
def test_scope_ip_exact():
    assert _url_in_scope("http://1.2.3.4/x", Asset(value="1.2.3.4", asset_type="ip"))


def test_scope_ip_mismatch_blocked():
    assert not _url_in_scope("http://5.6.7.8/x", Asset(value="1.2.3.4", asset_type="ip"))


def test_scope_cidr_in():
    assert _url_in_scope("http://10.0.0.5/x", Asset(value="10.0.0.0/8", asset_type="cidr"))


def test_scope_cidr_out():
    assert not _url_in_scope("http://11.0.0.5/x", Asset(value="10.0.0.0/8", asset_type="cidr"))


def test_scope_domain_exact_and_subdomain():
    a = Asset(value="example.com", asset_type="domain")
    assert _url_in_scope("http://example.com/", a)
    assert _url_in_scope("http://sub.example.com/", a)


def test_scope_domain_lookalike_blocked():
    a = Asset(value="example.com", asset_type="domain")
    assert not _url_in_scope("http://example.com.evil.com/", a)
    assert not _url_in_scope("http://evil.com/", a)


def test_scope_url_type_host_match():
    a = Asset(value="http://example.com/app", asset_type="url")
    assert _url_in_scope("http://example.com/app/x", a)
    assert not _url_in_scope("http://evil.com/app", a)


# --- 端到端：verify_vulnerability 阻止越权重放 ---
def test_verify_blocks_metadata_ssrf(db_session):
    asset = _asset(db_session, atype="domain", value="example.com")
    v = _vuln_with_evidence(db_session, "http://169.254.169.254/latest/meta-data/", asset.id)
    rec = verify_vulnerability(db_session, v, recheck=True)
    assert rec.verdict == VERDICT_BLOCKED
    assert rec.method == "scope-check"


def test_verify_blocks_internal_ip_ssrf(db_session):
    asset = _asset(db_session, atype="domain", value="example.com")
    v = _vuln_with_evidence(db_session, "http://10.0.0.1/admin", asset.id)
    rec = verify_vulnerability(db_session, v, recheck=True)
    assert rec.verdict == VERDICT_BLOCKED


def test_verify_blocks_cross_domain_replay(db_session):
    asset = _asset(db_session, atype="domain", value="example.com")
    v = _vuln_with_evidence(db_session, "http://attacker.example.org/", asset.id)
    rec = verify_vulnerability(db_session, v, recheck=True)
    assert rec.verdict == VERDICT_BLOCKED


def test_verify_allows_in_scope_replay(db_session, vuln_server):
    asset = _asset(db_session, atype="ip", value="127.0.0.1")
    v = _vuln_with_evidence(db_session, f"{vuln_server}/sqli?id=1", asset.id)
    rec = verify_vulnerability(db_session, v, recheck=True)
    # 在授权范围内，不应因 scope-check 被阻止；结果取决于重放，但绝不能是 scope-check 阻断
    assert rec.method != "scope-check"
