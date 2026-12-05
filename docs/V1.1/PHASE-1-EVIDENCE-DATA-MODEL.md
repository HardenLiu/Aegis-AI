# Aegis AI V1.1 — PHASE 1 证据数据模型与存储

> 基线：`97b738c`（PHASE 0 审查）
> 本阶段 Commit：见 git log
> 目标：Evidence Schema 升级、数据库迁移、Repository、原始证据存储、SHA-256 完整性校验、单元测试。

---

## 1. 实际修改 / 新增的文件

| 文件 | 变更 |
|---|---|
| `backend/app/models/enums.py` | 扩展 `EvidenceKind`（新增 `http_exchange/dns_evidence/tls_evidence/...`）；新增 `EvidenceClass`（raw/analysis）、`EvidenceLevel`（E0-E4）、`GateStatus`、`RelationType` |
| `backend/app/models/vulnerability.py` | `Evidence` 增加 `request_hash/response_hash/content_hash/evidence_level/evidence_class/schema_version/observation/revision/supersedes_id` |
| `backend/app/models/evidence.py` | **新增** `EvidenceRelation`、`EvidenceReview` 两个模型 |
| `backend/app/models/__init__.py` | 注册新模型 |
| `backend/app/evidence/integrity.py` | **新增** 规范化序列化 + SHA-256 计算/校验 |
| `backend/app/evidence/engine.py` | `record_evidence` 计算哈希与分类；新增 `record_evidence_revision`（不可变版本）、`verify_integrity` |
| `backend/app/schemas/evidence.py` | **新增** `EvidenceOut/EvidenceIntegrityOut/EvidenceRelationCreate/EvidenceRelationOut` |
| `backend/alembic/versions/b7c9e1d2a3f4_v11_evidence.py` | **新增** 增量迁移（evidence 加列 + 2 张新表） |
| `backend/tests/test_evidence_integrity.py` | **新增** 9 项单测 |

---

## 2. 设计决策

1. **复用现有 `evidence` 表**，不新建重复实体；通过加列扩展（可空/默认值，兼容历史行）。
2. **哈希基于规范化字节序列**：UTF-8 JSON、`sort_keys=True`、`ensure_ascii=False`、`(,)/(:)` 分隔符，字段顺序无关，避免 JSON 序列化差异导致哈希漂移。
3. **原始证据不可变**：修正/补充通过 `record_evidence_revision` 生成新行（`revision+1`、`supersedes_id` 指向旧行），原始行永不覆盖。
4. **原始 vs 分析分离**：`evidence_class ∈ {raw, analysis}`，AI 文本只能落 `analysis` 类，不得伪装成原始证据。
5. **门控状态与业务状态分离**：`GateStatus`（confirmed/likely/inconclusive/not_vulnerable/blocked/not_applicable）后续存入独立字段，不与 `VulnStatus` 冲突。

---

## 3. 数据库变更

- `evidence` 表新增 10 列（见上），全部带 `server_default`，对既有数据零破坏。
- 新增 `evidence_relations`（漏洞结论 ↔ 证据的 supporting/contradicting/derives_from 关联）。
- 新增 `evidence_reviews`（独立复核：decision/reasoning/supporting/contradicting/missing_evidence）。

---

## 4. 测试结果

- 新增 `test_evidence_integrity.py`：9 项（哈希计算、篡改检测、不可变版本、分类、关联/复核持久化、序列化确定性）。
- 后端全量回归：**76 passed**（原 67 + 新 9），无破坏。
- Alembic 迁移链在 SQLite 上 `upgrade head` / `downgrade -1` 双向验证通过；生产目标为 Postgres 17（`alembic upgrade head` 由 `deploy/Dockerfile.backend` 入口触发）。

---

## 5. 已知限制 / NOT VERIFIED

- **Postgres 真实迁移未在沙箱实测**（沙箱无 Postgres/Docker daemon）。迁移已用 batch 模式保证跨方言，并通过 SQLite 验证逻辑；生产需在真实 Postgres 上跑 `alembic upgrade head` 复核。
- 完整性哈希证明“数据与摘要一致”，**不单独证明数据真实来自目标服务器**（符合任务书语义），真实性由 PHASE 2 Collector 的采集链保证。
