# Aegis AI V1.1 — PHASE 7 数据迁移与兼容

> 基线：`9fc5730`（PHASE 6）
> 目标：V1 旧证据行回填、迁移链完整性、向后兼容。

---

## 1. 实际修改 / 新增的文件

| 文件 | 变更 |
|---|---|
| `backend/app/evidence/backfill.py` | **新增** `backfill_evidence(db)`：为 V1 旧证据行补哈希/等级/observation（不伪造数据） |
| `scripts/backfill_evidence.py` | **新增** 命令行回填脚本 |
| `backend/tests/test_evidence_backfill.py` | **新增** 2 项单测 |

---

## 2. 兼容性说明

V1 旧证据行在迁移后带有服务端默认值：`request_hash/response_hash/content_hash=""`、`evidence_level=E0`、`evidence_class=raw`、`observation={}`、`revision=1`。分析器与门控对空 observation 按中性处理，因此旧行不会导致崩溃或被误判为“支持”。

## 3. 回填逻辑（不伪造）

`backfill_evidence` 对 `content_hash==""` 的旧行：
- 从已存储的 `request_data/response_data` 计算 SHA-256（与采集器同一套规范序列化）；
- `evidence_level`：有 `response_data.status_code` → E2，否则 E1；
- `observation.outcome`：有状态码 → `response_received`，否则 `request_error`；
- 补齐 `schema_version=1.1`、`evidence_class=raw`。
幂等：第二次运行返回 0。

## 4. 迁移链验证

三迁移（`d9e34e83f8cb` → `b7c9e1d2a3f4` → `c1d2e3f4a5b6`）在 SQLite 上通过：
`upgrade head` → `downgrade base` → `upgrade head` 全流程成功。

## 5. 测试结果

- 新增 `test_evidence_backfill.py`：2 项（回填 + 幂等）。
- 后端全量回归：**107 passed**（原 105 + 新 2）。

## 6. 已知限制 / NOT VERIFIED

- 回填在应用内手动/脚本触发，未挂到自动迁移中（避免迁移内做数据回填的副作用）；生产可在 `alembic upgrade head` 后执行 `scripts/backfill_evidence.py`。
- Postgres 迁移链需生产环境复核。
