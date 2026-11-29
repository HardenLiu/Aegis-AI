"""端到端 API 冒烟测试（需先安装后端依赖）。

用法：
    cd backend && source .venv/bin/activate
    DATABASE_URL=sqlite:////tmp/aegis_smoke.db python ../tests/smoke_api.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "backend"))

from fastapi.testclient import TestClient
from app.main import app


def main() -> None:
    with TestClient(app) as client:
        assert client.get("/api/health").status_code == 200
        login = client.post("/api/v1/auth/login", json={"username": "admin", "password": "admin123"})
        assert login.status_code == 200, login.text
        token = login.json()["access_token"]
        h = {"Authorization": f"Bearer {token}"}

        pid = client.post("/api/v1/projects", json={"name": "冒烟项目"}, headers=h).json()["id"]
        aid = client.post(f"/api/v1/projects/{pid}/assets", json={"asset_type": "domain", "value": "example.com"}, headers=h).json()["id"]
        assert client.post(f"/api/v1/projects/{pid}/assets/{aid}/authorizations", json={"asset_id": aid, "status": "authorized"}, headers=h).status_code == 200
        assert client.get("/api/v1/tools", headers=h).status_code == 200
        assert client.get("/api/v1/agents/catalog", headers=h).status_code == 200
        assert client.post("/api/v1/knowledge", json={"title": "SQL注入", "content": "使用参数化查询"}, headers=h).status_code == 200
        assert client.get("/api/v1/knowledge/search", params={"q": "SQL注入"}, headers=h).status_code == 200
        assert client.post("/api/v1/reports", json={"project_id": pid, "title": "冒烟报告", "format": "html"}, headers=h).status_code == 200
        tid = client.post("/api/v1/scan-tasks", json={"project_id": pid, "name": "冒烟任务", "mode": "passive", "target_assets": [aid]}, headers=h).json()["id"]
        assert client.post(f"/api/v1/scan-tasks/{tid}/start", headers=h).status_code == 200
        assert client.get("/api/v1/dashboard", headers=h).json()["projects"] >= 1
        print("SMOKE TEST PASSED")


if __name__ == "__main__":
    main()
