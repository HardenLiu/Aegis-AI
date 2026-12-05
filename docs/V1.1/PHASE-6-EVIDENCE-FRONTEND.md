# Aegis AI V1.1 — PHASE 6 前端证据 UI

> 基线：`d503aa8`（PHASE 5）
> 目标：证据详情页、证据列表、门控状态展示、集成到漏洞详情。

---

## 1. 后端接口增强（前端支撑）

| 文件 | 变更 |
|---|---|
| `backend/app/api/v1/endpoints/evidence.py` | 列表返回完整字段（observation/evidence_class/evidence_level/三哈希/schema_version/revision）；新增 `GET /evidence/{id}` 详情 |
| `backend/app/api/v1/endpoints/vulnerabilities.py` | `/{id}/evidence` 复用完整序列化；新增 `GET /{id}/reviews`（门控 + 独立复核记录） |
| `backend/app/schemas/vulnerability.py` | `VulnerabilityOut` 新增 `evidence_status` |

## 2. 前端页面

| 文件 | 变更 |
|---|---|
| `frontend/src/views/EvidenceView.vue` | 重构为「证据中心」列表：漏洞/任务 ID 搜索、证据类型/等级筛选、分页、跳转详情 |
| `frontend/src/views/EvidenceDetailView.vue` | **新增** 证据详情页：元信息、SHA-256 完整性、observation（outcome/facts/limitations/redirect_chain）、请求/响应/Raw Data 三标签 |
| `frontend/src/views/VulnerabilityDetailView.vue` | 新增「证据门控」状态标签 +「证据门控/独立复核」表格；证据项跳转 `/evidence/:id` |
| `frontend/src/router/index.ts` | 新增 `/evidence/:id` 路由 |
| `frontend/src/api/index.ts` | 新增 `evidenceApi.get`、`vulnApi.reviews` |
| `frontend/src/utils/format.ts` | 新增门控状态/证据类别标签映射 |

## 3. 测试结果

- 后端全量回归：**105 passed**（接口字段扩展无破坏）。
- 前端 `npm run build`：成功（EvidenceView/EvidenceDetailView 均产出；chunk 大小告警为 ECharts 既有现象，非阻塞）。

## 4. 已知限制 / NOT VERIFIED

- 前端页面为真实接入后端（无静态 mock），但未在浏览器端做 E2E 联调；已通过 `vite build` 编译验证。
- 证据列表的「类型/等级」筛选在前端内存完成（后端 `kind`/`evidence_level` 查询参数暂未暴露），数据量较小时无影响；如需后端过滤可后续补充。
