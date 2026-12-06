"""Reproduction package export (Markdown / JSON)."""
from __future__ import annotations

import json
from typing import Any

from app.models.reproduction import ReproductionPackage


def render_markdown(pkg: ReproductionPackage) -> str:
    lines: list[str] = []
    lines.append(f"# 复现包：{pkg.title}")
    lines.append("")
    lines.append(f"- **Finding ID**：{pkg.vulnerability_id}")
    lines.append(f"- **版本**：{pkg.version}")
    lines.append(f"- **验证结果**：{pkg.verification_result}")
    lines.append(f"- **完整性哈希**：`{pkg.integrity_hash}`")
    lines.append(f"- **证据**：{len(pkg.evidence_ids or [])} 条")
    lines.append("")
    lines.append("## 前置条件")
    lines.append(pkg.prerequisites or "-")
    lines.append("")
    lines.append("## 复现步骤")
    for s in pkg.reproduction_steps or []:
        lines.append(f"{s.get('step', '')}. **{s.get('action', '')}** — {s.get('detail', '')}")
    lines.append("")
    lines.append("## 请求（已脱敏）")
    lines.append("```json")
    lines.append(json.dumps(pkg.sanitized_request or {}, ensure_ascii=False, indent=2))
    lines.append("```")
    lines.append("")
    lines.append("## 响应（已脱敏）")
    lines.append("```json")
    lines.append(json.dumps(pkg.sanitized_response or {}, ensure_ascii=False, indent=2))
    lines.append("```")
    lines.append("")
    lines.append("## 预期 / 实际")
    lines.append(f"- 预期：{pkg.expected_behavior or '-'}")
    lines.append(f"- 实际：{pkg.observed_behavior or '-'}")
    lines.append("")
    lines.append("## 验证标准")
    lines.append("```json")
    lines.append(json.dumps(pkg.validation_criteria or {}, ensure_ascii=False, indent=2))
    lines.append("```")
    lines.append("")
    lines.append("## 限制说明")
    lines.append(pkg.limitations or "-")
    return "\n".join(lines)


def render_json(pkg: ReproductionPackage) -> dict[str, Any]:
    return {
        "reproduction_package_id": pkg.id,
        "finding_id": pkg.vulnerability_id,
        "version": pkg.version,
        "title": pkg.title,
        "prerequisites": pkg.prerequisites,
        "reproduction_steps": pkg.reproduction_steps,
        "sanitized_request": pkg.sanitized_request,
        "sanitized_response": pkg.sanitized_response,
        "expected_behavior": pkg.expected_behavior,
        "observed_behavior": pkg.observed_behavior,
        "validation_criteria": pkg.validation_criteria,
        "evidence_ids": pkg.evidence_ids,
        "execution_ids": pkg.execution_ids,
        "verification_result": pkg.verification_result,
        "integrity_hash": pkg.integrity_hash,
        "limitations": pkg.limitations,
    }
