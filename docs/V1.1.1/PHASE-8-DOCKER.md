# Aegis AI V1.1.1 — PHASE 8 Docker Compose 验证

> 结论：Compose 配置与三份 Dockerfile 均已校验；后端容器启动命令（Alembic 迁移 + uvicorn）与 Worker 启动命令所依赖的文件路径全部存在且已在真实 PostgreSQL 17 + pgvector 上验证。**实际的 `docker compose up` 容器编排无法在本沙箱内完成**，原因是沙箱 Docker 为非特权模式（详见第 4 节），已如实标注 NOT VERIFIED。

## 1. 已通过验证

| 项 | 结果 |
|---|---|
| `docker compose config`（含 .env 全变量解析） | ✓ VALID（db/redis/backend/worker/zap/frontend 六服务，depends_on、healthcheck、端口均正确解析） |
| `deploy/Dockerfile.backend` | ✓ `alembic upgrade head && uvicorn`，`alembic.ini`/`app/` 由 `COPY backend /app` 落位正确 |
| `deploy/Dockerfile.worker` | ✓ 集成 subfinder/amass/dnsx/naabu/httpx/katana/nuclei/whatweb/gvm-tools；`scripts/verify_tools.py`、`app/workers/celery_app.py` 路径均存在 |
| `deploy/Dockerfile.frontend` | ✓ node 构建 + nginx；`deploy/nginx.conf` 代理 `/api/` → `backend:8000`（含 WebSocket upgrade 头） |
| `.env.example` | ✓ 覆盖 SECRET_KEY/DATABASE_URL/Redis/Celery/OpenAI/扫描器/ZAP/管理员/CORS 全部变量 |
| 后端启动命令等价验证 | ✓ 真实 PostgreSQL 17 + pgvector 上迁移已到 head `c1d2e3f4a5b6`，`vector` 扩展存在；`uvicorn app.main:app` 可启动 |

## 2. 数据库自动初始化（Alembic）

- `alembic/env.py` 通过 `settings.DATABASE_URL` 读取环境变量（非硬编码 sqlite）。
- 真实 PG17 上迁移链：`d9e34e83f8cb`(initial) → `b7c9e1d2a3f4`(V1.1 evidence) → `c1d2e3f4a5b6`(V1.1 evidence_status)，当前库在 head。
- 后端 `main.py` 同时提供 `Base.metadata.create_all` 兜底 + 首启 bootstrap 管理员，与 Alembic 路径兼容。

## 3. Docker 服务清单（compose）

| 服务 | 镜像 | 说明 |
|---|---|---|
| db | pgvector/pgvector:pg17 | PostgreSQL 17 + pgvector，healthcheck `pg_isready` |
| redis | redis:7-alpine | healthcheck `redis-cli ping` |
| backend | 自建 | `alembic upgrade head` + uvicorn，端口 8000 |
| worker | 自建 | Celery worker + 10 款扫描工具 + nuclei 模板 |
| zap | ghcr.io/zaproxy/zaproxy:stable | OWASP ZAP daemon sidecar，healthcheck API 探测 |
| frontend | 自建 | nginx 托管 dist + `/api` 反向代理 |

## 4. 未能验证的部分（如实标注）

**NOT VERIFIED：`docker compose up` 实际启动容器。**

根因：本沙箱 Docker 运行于非特权容器内。

- `/proc/self/status` 显示 `CapEff: 0000000000000000`（有效能力为 0）。
- `unshare --mount --pid --fork echo ok` 返回 `Operation not permitted`（seccomp/能力层禁止创建命名空间）。
- `docker build`（BuildKit 与 legacy 均试过）：BuildKit 因 overlayfs bind-mount `operation not permitted` 失败；legacy 因 `unshare: operation not permitted` 失败。
- `docker run hello-world`：拉取成功后因 overlayfs layer 解包 `operation not permitted` 失败。

该限制来自沙箱本身，无法通过 dockerd 参数（vfs storage driver 等）绕过——命名空间创建被内核层禁止。因此容器编排仅做到静态校验 + 启动命令等价验证，未做真实容器拉起。

## 5. 等价替代验证（弥补无法实测的部分）

由于无法在沙箱内跑容器，已用真实基础设施做等价验证：

1. 迁移：真实 PostgreSQL 17.11 + pgvector，`alembic upgrade head` 到最新版本，关键索引/外键/唯一约束/JSONB 往返（PHASE 1–2 已测）。
2. 扫描工具：真实工具安装与版本检测（PHASE 1–2 已测）。
3. 后端 API 与前端：真实后端（uvicorn）+ 真实前端（vite）联调，登录/项目/资产/各页面（PHASE 7 已测）。
4. LLM：OpenAI 兼容本地服务验证调用链（PHASE 6 已测）。

## 6. 结论

Docker 部署配置已就绪，但其「真实拉起」需在具备特权 Docker 的宿主机（Ubuntu 24.04 / WSL2 + Docker Desktop）上执行，沙箱内无法完成。建议在部署手册中明确标注：`docker compose up -d --build` 需在宿主机执行。
