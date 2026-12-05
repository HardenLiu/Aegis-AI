# Aegis AI V1.1.1 — PHASE 3 Evidence Gate 对抗性测试

> 结论：新增 17 个对抗性测试；发现并修复 1 个确定性逻辑缺陷。全量测试 107 → 124 passed。

## 1. 新增测试（tests/test_evidence_gate_adversarial.py，17 项）

| # | 场景 | 期望门控结果 |
|---|---|---|
| 1 | 无证据 | NOT_APPLICABLE |
| 2 | 全部探测失败 | BLOCKED |
| 3 | 仅反证、无支持 | NOT_VULNERABLE |
| 4 | 支持 + 高置信 | CONFIRMED |
| 5 | 支持 + 缺失 + 中置信 | LIKELY |
| 6 | 支持 + 反证并存 | INCONCLUSIVE |
| 7 | 支持 + 低置信 + 无缺失 | INCONCLUSIVE |
| 8 | 已人工验证但存在反证 | INCONCLUSIVE（反证优先） |
| 9 | 空正文响应 | neutral（不支撑） |
| 10 | 分析证据非误报 | neutral（不支撑） |
| 11 | 工具输出证据 | neutral（不直接确认） |
| 12 | 缺失证据类型被报告 | missing_evidence 含 http_exchange |
| 13 | gate 幂等 | 不产生重复 relation |
| 14 | 仅分析证据（无原始探测） | 不判 BLOCKED |
| 15 | 直接状态机：反证优先于验证标志 | INCONCLUSIVE |
| 16 | 直接状态机：低置信无缺失 | INCONCLUSIVE |
| 17 | gate 持久化 review + 状态 | CONFIRMED + evidence_status 同步 |

## 2. 发现的确定性逻辑缺陷

**位置**：`app/evidence/analyzer.py` `all_probes_failed` 计算。

**问题**：`all(...)` 作用在「过滤后」的原始证据生成器上；当漏洞仅有分析类证据（无任何 RAW 探测）时，生成器为空，`all([])` 恒为 `True`，导致门控错误判定为 `BLOCKED`（语义为「探测未取得有效响应」），而实际根本没有发起探测。

**修复**：
```python
# 之前
all_probes_failed = bool(evidences) and not supporting and not contradicting and all(
    _outcome_of(ev) in _FAILED_OUTCOMES for ev in evidences if ev.evidence_class == EvidenceClass.RAW
)
# 之后：先要求存在至少一条 RAW 证据
raw_evidences = [ev for ev in evidences if ev.evidence_class == EvidenceClass.RAW]
all_probes_failed = bool(raw_evidences) and not supporting and not contradicting and all(
    _outcome_of(ev) in _FAILED_OUTCOMES for ev in raw_evidences
)
```

修复后「仅分析证据」场景从 `BLOCKED` 正确降为 `INCONCLUSIVE`（证据不足）。

## 3. 测试结果

- `test_evidence_gate_adversarial.py` + `test_evidence_gate.py`：28 passed。
- 全量后端：**124 passed**（原 107 + 新增 17）。

## 4. 已知设计取舍（不改，如实记录）

- 关系表 `evidence_relations` 保留历史 supports/contradicts（不删除陈旧关系），作为审计轨迹；`_write_relations` 只做幂等追加。
- 空正文响应（`body_length==0`）不支撑结论，属保守方向（宁可漏报不误报）。
