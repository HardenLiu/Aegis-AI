# Aegis AI V1.1 — PHASE 4 Validation 与 Independent Reviewer

> 基线：`324e2ac`（PHASE 3）
> 目标：验证记录、多轮历史、独立复核、授权检查、门控集成。

---

## 1. 实际修改 / 新增的文件

| 文件 | 变更 |
|---|---|
| `backend/app/verification/engine.py` | 重写：重放原始请求（method/headers/body）、授权检查、验证证据落库、verdict 扩充为 6 态、attempt 计数 |
| `backend/app/agents/reviewer_agent.py` | **新增** 独立复核 Agent（确定性门控 + 可选 LLM 意见） |
| `backend/app/agents/orchestrator.py` | 注册 `reviewer-agent` |
| `backend/app/services/scan_engine.py` | Agent 流水线新增“独立复核”步骤 |
| `backend/app/api/v1/endpoints/agents.py` | AGENT_CATALOG 增加 reviewer-agent |
| `backend/tests/test_verification_replay.py` | **新增** 4 项单测 |

---

## 2. 验证引擎（重放）

`verify_vulnerability(db, vuln, recheck=True)`：

1. **授权检查**：`recheck=True` 时先查 `asset_authorizations`，未授权则 `verdict=blocked`，不发起任何重放请求。
2. **重放原始请求**：从证据 `request_data` 恢复 method/headers/body（去掉 Host/Content-Length），重发原（变异）请求。
3. **验证证据落库**：重放事务写为 `kind=validation_evidence` 的证据。
4. **verdict 六态**：`confirmed / false_positive / likely / inconclusive / blocked / unverified`。
5. **多轮历史**：每次验证写一条 `VerificationRecord`，`raw_data.attempt` 记录轮次；历史由既有 `/vulnerabilities/{id}/verifications` 端点返回。

重放判定（`_interpret_replay`）：失败→blocked；未观察到响应→inconclusive；`raw_data.indicator` 复现或类别签名复现→confirmed；重放返回 404/403 且带 payload→false_positive；否则 likely。

## 3. 独立 Reviewer Agent

`ReviewerAgent` 对每个漏洞：
- 重新 `analyze_vulnerability` + `compute_gate_status`（独立于之前门控结果）；
- 决策保持确定性，LLM 仅作为追加意见文本（不得仅凭文本把结论翻转为 CONFIRMED）；
- 写 `EvidenceReview(reviewer="reviewer-agent")`。

## 4. 流水线

`run_scan` Agent 步骤现为：分析 → 验证 → **独立复核** → 报告；随后 Stage 4b 再跑确定性 `evidence-gate`。即每条漏洞有两类复核记录（reviewer-agent + evidence-gate）。

## 5. 测试结果

- 新增 `test_verification_replay.py`：4 项（重放确认、未授权阻止、多轮历史、独立复核）。
- 后端全量回归：**100 passed**（原 96 + 新 4）。

## 6. 已知限制 / NOT VERIFIED

- 重放确认依赖插件 `raw_data` 中是否存 `indicator`；多数插件未存，故重放多落入 `_category_signature_present`（SQL/命令/XSS/SSTI/路径/XXE 有签名）或 `likely`，如实反映证据强度。
- 未授权场景默认不重放，`verify_now` 端点复用同一逻辑，用户点击“重新验证”也会被授权检查拦住（符合任务书要求）。
- Postgres 迁移仍需生产环境复核。
