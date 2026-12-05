# Aegis AI V1.1.1 — PHASE 1 PostgreSQL 17 真实迁移验证

> 环境：独立测试库 `aegis` @ `127.0.0.1:5432`（PostgreSQL 17.11 Debian 13 + pgvector 0.8.0），非生产库。
> 结论：**VERIFIED**

## 1. 环境搭建

```
sudo apt-get install postgresql-17 postgresql-17-pgvector postgresql-client-17
sudo pg_ctlcluster 17 main start
CREATE ROLE aegis LOGIN PASSWORD 'aegis';
CREATE DATABASE aegis OWNER aegis;
CREATE EXTENSION vector;
```

## 2. 验证项与结果（全部 PASS）

| # | 验证项 | 结果 | 说明 |
|---|---|---|---|
| 1 | 全新库 `upgrade head` | PASS | 三迁移 `d9e34e83f8cb`→`b7c9e1d2a3f4`→`c1d2e3f4a5b6` 全成功 |
| 2 | V1 基线库升级 | PASS | 在 V1 schema 插入 legacy evidence 后 `upgrade head`，数据保留 |
| 3 | 现有数据迁移兼容 | PASS | legacy 行获得服务端默认：hash=''、E0、raw、schema=1.1、observation={}、revision=1 |
| 4 | Evidence 写入 | PASS | ORM 完整链路 User→Project→Asset→Auth→Task→Vuln→Evidence 写入成功 |
| 5 | Evidence 读取 | PASS | `db.get(Evidence, id)` 读回一致 |
| 6 | JSONB 正常工作 | PASS | `request_data/response_data/observation` 往返一致；原生 `response_data->>'status_code'` = 500 |
| 7 | 外键约束有效 | PASS | 4 个 FK（vuln/scan_task/asset/supersedes）存在；悬空 `vulnerability_id=999999` 触发 IntegrityError |
| 8 | 索引创建成功 | PASS | `ix_users_username`、`ix_vulnerabilities_project_id`、`ix_evidence_relations_vulnerability_id`、`ix_evidence_reviews_vulnerability_id`、`ix_vulns_project_severity`、`ix_evidence_vulnerability_id` 均在 |
| 9 | 唯一约束有效 | PASS | 重复 `users.username` 触发 IntegrityError |
| 10 | downgrade + 重新 upgrade | PASS | `downgrade base` → `upgrade head` 全流程成功 |
| 11 | 迁移后数据一致性 | PASS | 回填脚本将 legacy 行补齐 hash/E2/outcome；`validate_postgres.py` 18/18 PASS |

## 3. 回填验证（真实数据）

```
$ python ../scripts/backfill_evidence.py
backfilled 2 evidence rows
-- legacy 行: has_rhash=t, evidence_level=E2, outcome=response_received
```

## 4. SQLite vs PostgreSQL 行为差异

| 维度 | SQLite | PostgreSQL | 影响 |
|---|---|---|---|
| JSON 类型 | TEXT（JSON 序列化） | JSONB（二进制） | PG 支持 `->>` 原生查询，验证通过 |
| 自引用 FK `supersedes_id` | batch 拷贝表 | 内联 ALTER | 两库迁移均通过 |
| `server_default` JSON | `'{}'` 文本 | `'{}'` JSONB | 均正确 |
| 唯一约束 | 唯一索引 | 唯一索引 | 语义一致（唯一索引而非 pg_constraint，已验证强制执行） |

## 5. 新增文件

- `scripts/validate_postgres.py`：幂等的 PostgreSQL 迁移/数据/约束验证脚本（18 项断言）。

## 6. 已知限制

- 生产库未触及（符合约束）。
- pgvector 扩展已安装并 `CREATE EXTENSION`，但当前 schema 未使用 Vector 列（知识库向量检索未接入 V1 表结构），属已知功能缺口，不影响本次迁移验证。
