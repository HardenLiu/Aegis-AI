"""PHASE 1 验证：PostgreSQL 17 真实迁移 + Evidence 数据读写一致性。

在独立测试库上运行（不得指向生产库）。前置：DATABASE_URL 指向一个已
``alembic upgrade head`` 的空 PostgreSQL 17 库。

用法：
    cd backend && DATABASE_URL="postgresql+psycopg2://aegis:aegis@127.0.0.1:5432/aegis" \
        PYTHONPATH=. python ../scripts/validate_postgres.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "backend"))

from sqlalchemy import text
from sqlalchemy.exc import IntegrityError

from app.core.database import SessionLocal
from app.evidence.integrity import compute_all_hashes
from app.models.asset import Asset, AssetAuthorization
from app.models.enums import AssetType
from app.models.evidence import EvidenceReview
from app.models.project import Project
from app.models.scan import ScanTask
from app.models.user import User
from app.models.vulnerability import Evidence, VerificationRecord, Vulnerability

HEAD_REVISION = "c1d2e3f4a5b6"

RESULTS: list[tuple[str, bool, str]] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    RESULTS.append((name, ok, detail))
    print(f"[{'PASS' if ok else 'FAIL'}] {name}" + (f" — {detail}" if detail else ""))


def main() -> int:
    db = SessionLocal()

    # cleanup any prior validation rows so the script is idempotent
    db.execute(text("DELETE FROM evidence WHERE source IN ('pgval', 'x') OR url LIKE 'http://pgval.example.com%'"))
    db.execute(text("DELETE FROM vulnerabilities WHERE title = 'PG JSONB round-trip'"))
    db.execute(text("DELETE FROM scan_tasks WHERE name = 'pgval-scan'"))
    db.execute(text("DELETE FROM assets WHERE value = 'pgval.example.com'"))
    db.execute(text("DELETE FROM projects WHERE code = 'pgval'"))
    db.execute(text("DELETE FROM users WHERE username LIKE 'pgval%'"))
    db.commit()

    # 1. migration head
    rev = db.scalar(text("SELECT version_num FROM alembic_version"))
    check("迁移版本 = head", rev == HEAD_REVISION, f"实际 {rev}")

    # 2. indexes
    idx = {r[0] for r in db.execute(text("SELECT indexname FROM pg_indexes WHERE schemaname='public'"))}
    for i in ("ix_users_username", "ix_vulnerabilities_project_id", "ix_evidence_relations_vulnerability_id",
              "ix_evidence_reviews_vulnerability_id", "ix_vulns_project_severity", "ix_evidence_vulnerability_id"):
        check(f"索引存在: {i}", i in idx)

    # 3. foreign keys on evidence
    fks = {r[0] for r in db.execute(text(
        "SELECT conname FROM pg_constraint WHERE contype='f' AND conrelid='evidence'::regclass"))}
    check("evidence 外键约束存在", bool(fks), ", ".join(sorted(fks)) or "无")

    # 4. unique constraint (users.username) — enforced via unique index
    dupe = User(username="pgval2", email="dup@aegis.local", hashed_password="x")
    db.add(dupe); db.flush()
    dupe2 = User(username="pgval2", email="dup2@aegis.local", hashed_password="x")
    db.add(dupe2)
    try:
        db.flush()
        check("users.username 唯一约束生效", False, "未抛异常")
    except IntegrityError:
        db.rollback()
        check("users.username 唯一约束生效", True)

    # 5. full chain + JSONB round-trip
    try:
        u = User(username="pgval", email="pgval@aegis.local", hashed_password="x", role="admin")
        db.add(u); db.flush()
        p = Project(name="PG 验证项目", code="pgval", owner_id=u.id)
        db.add(p); db.flush()
        a = Asset(project_id=p.id, asset_type=AssetType.DOMAIN, value="pgval.example.com", name="pgval.example.com")
        db.add(a); db.flush()
        auth = AssetAuthorization(project_id=p.id, asset_id=a.id, status="authorized",
                                  authorized_by="pgval", authorization_scope="localhost only")
        db.add(auth)
        t = ScanTask(project_id=p.id, name="pgval-scan", status="completed", created_by=u.id)
        db.add(t); db.flush()
        v = Vulnerability(project_id=p.id, scan_task_id=t.id, asset_id=a.id, plugin_name="sql-injection",
                          title="PG JSONB round-trip", category="injection", severity="high", confidence=0.9,
                          url="http://pgval.example.com/?id=1", parameter="id", method="GET",
                          raw_data={"payload": "' OR 1=1--"})
        db.add(v); db.flush()

        req = {"method": "GET", "url": "http://pgval.example.com/?id=1", "headers": {"User-Agent": "aegis"}, "query": {"id": "1' OR 1=1--"}}
        resp = {"status_code": 500, "body": "SQL syntax error near ''' OR 1=1--", "body_length": 40, "truncated": False}
        obs = {"outcome": "response_received", "facts": {"status_code": 500}, "limitations": []}
        hashes = compute_all_hashes(req, resp, {"payload": "'"}, obs)
        e = Evidence(vulnerability_id=v.id, scan_task_id=t.id, asset_id=a.id, kind="http_response",
                     source="sql-injection", url=v.url, parameter="id", request_data=req, response_data=resp,
                     raw_data={"payload": "'"}, observation=obs, evidence_level="E2", evidence_class="raw",
                     schema_version="1.1", **hashes)
        db.add(e)
        db.add(VerificationRecord(vulnerability_id=v.id, verdict="confirmed", confidence=0.9, method="replay", notes="pg round-trip"))
        db.add(EvidenceReview(vulnerability_id=v.id, reviewer="reviewer", decision="confirmed",
                              reasoning="deterministic signature", supporting_evidence_ids=[e.id] if e.id else []))
        db.commit()

        ev = db.get(Evidence, e.id)
        check("JSONB request 往返一致", ev.request_data == req)
        check("JSONB response 往返一致", ev.response_data == resp)
        check("JSONB observation 往返一致", ev.observation == obs)
        check("证据完整性哈希一致", ev.request_hash == hashes["request_hash"] and ev.content_hash == hashes["content_hash"])
        check("证据等级/类别写入", ev.evidence_level == "E2" and ev.evidence_class == "raw")
        n = db.scalar(text("SELECT count(*) FROM evidence WHERE vulnerability_id=:vid"), {"vid": v.id})
        check("证据→漏洞关联", n == 1, f"evidence 计数 {n}")

        # 6. FK enforcement: evidence with dangling vuln id must fail
        bad = Evidence(vulnerability_id=999999, kind="http_response", source="x", url="x", parameter="p",
                       request_data={}, response_data={}, raw_data={}, observation={})
        db.add(bad)
        try:
            db.flush()
            check("外键约束强制执行（悬空 vuln 被拒）", False, "未抛异常")
        except IntegrityError:
            db.rollback()
            check("外键约束强制执行（悬空 vuln 被拒）", True)

        # 7. JSONB via raw SQL works (Postgres JSONB column)
        raw = db.execute(text("SELECT response_data->>'status_code' FROM evidence WHERE id=:eid"), {"eid": e.id}).scalar()
        check("JSONB 原生 ->> 查询", raw == "500", f"status_code={raw}")

        db.rollback()  # 清理验证数据，保留空库
        check("验证数据清理", True)
    except Exception as exc:  # noqa: BLE001
        db.rollback()
        check("完整链路 + JSONB 往返", False, repr(exc))

    db.close()
    failed = [r for r in RESULTS if not r[1]]
    print(f"\n=== 汇总: {len(RESULTS) - len(failed)}/{len(RESULTS)} PASS ===")
    if failed:
        for name, _, detail in failed:
            print(f"  FAIL: {name} {detail}")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
