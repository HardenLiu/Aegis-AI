# Aegis AI V1.1 — 最终交付报告

> 日期：2026-11-29
> 分支：`main`（本地，未 push，无 PR）
> 基线：V1 `05d4b00`

## 1. 完成内容

V1.1「Evidence Intelligence & Verification Upgrade」按「先审查、再设计、后实施、持续测试、最终交付」推进，共 8 个阶段：

| 阶段 | 交付 |
|---|---|
| PHASE 0 | 逐文件审查后端/前端/扫描/部署，产出架构审查报告 |
| PHASE 1 | 证据数据模型：完整性哈希、证据等级/类别、schema 版本、observation、修订号/替代关系、证据关系表、独立复核表 + Alembic 迁移 |
| PHASE 2 | 证据采集器：HTTP 全量采集（含重定向链/outcome 分类）、DNS/TLS 证据、工具执行证据落库 |
| PHASE 3 | 证据分析器（事实/推测、支持/反证/缺失）+ 证据门控状态机（6 态），接入扫描流水线 |
| PHASE 4 | 验证引擎重放（授权检查、重放原始请求、验证证据落库、多轮历史）+ 独立 Reviewer Agent |
| PHASE 5 | 插件证据能力矩阵（14 插件）、结构化证据传递、四模式统一接入 |
| PHASE 6 | 前端证据中心 + 证据详情页 + 门控状态 + 漏洞详情集成（真实接入后端） |
| PHASE 7 | V1 旧证据回填脚本 + 三迁移链 upgrade/downgrade/upgrade 验证 |
| PHASE 8 | 最终回归 + 交付文档（本报告） |

## 2. 修改文件（关键）

- 后端新增：`app/evidence/{integrity,engine,collector,analyzer,gate,plugin_matrix,backfill}.py`、`app/agents/reviewer_agent.py`
- 后端修改：`app/models/{vulnerability,evidence,enums}.py`、`app/scanners/http_client.py`、`app/scanners/plugin_base.py`、4 个插件、`app/services/scan_engine.py`、`app/verification/engine.py`、`app/api/v1/endpoints/{evidence,vulnerabilities,agents}.py`、`app/schemas/vulnerability.py`
- 迁移：`b7c9e1d2a3f4`、`c1d2e3f4a5b6`
- 前端：`EvidenceView/EvidenceDetailView/VulnerabilityDetailView`、`router`、`api/index.ts`、`utils/format.ts`
- 脚本：`scripts/backfill_evidence.py`
- 文档：`docs/V1.1/*`（8 篇）

## 3. 测试

- 后端全量回归：**107 passed**（V1.1 新增 31 项：证据完整性/采集器/门控/重放/矩阵/回填）。
- 迁移：三迁移链在 SQLite 上 `upgrade head → downgrade base → upgrade head` 全部通过。
- 前端：`npm run build` 成功。

## 4. 安全与真实性核查

- 硬编码密钥扫描：`backend/app`、`frontend/src` 未发现硬编码 API Key/密码/Token。
- Mock 结果伪装扫描：`backend/app` 未发现 fake/dummy/mock 伪装扫描结果。
- 证据门控只依据真实采集的 evidence 与确定性规则判定，不凭空确认漏洞。

## 5. NOT VERIFIED（如实声明，未虚报）

1. **外部工具真实执行**：subfinder/amass/dnsx/naabu/httpx/whatweb/katana/nuclei/zap/greenbone 未在沙箱真实运行；`run_tool_with_evidence` 以 stub 适配器单测验证，工具执行→证据落库路径代码就绪但未实跑外部二进制。
2. **Postgres/pgvector 生产迁移**：仅在 SQLite 验证 Alembic 链，未在 PostgreSQL 17 上实际 `alembic upgrade head`。
3. **真实 AI API 调用**：Reviewer Agent 的 LLM 意见分支依赖模型配置，沙箱未配置真实模型，决策路径为确定性（可离线运行）。
4. **前端浏览器 E2E 联调**：页面真实接入后端、编译通过，但未在浏览器端做端到端点击验证。
5. **Docker 镜像真实构建**：Dockerfile 变更尚未进行真实镜像构建验证（历史遗留阻塞项）。

## 6. 尚未解决 / 后续建议

- `captures_baseline` 能力标志已预留但未在 sql/command 注入插件开启基线证据采集。
- 证据列表的 kind/level 筛选目前在前端内存完成，后端未暴露对应查询参数。
- 若需生产落地，优先补齐：Postgres 迁移复核、外部工具镜像构建与实跑、真实模型接入。
