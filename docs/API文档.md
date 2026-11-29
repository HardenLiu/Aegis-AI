# Aegis AI API 文档

在线交互式文档（Swagger UI）：`GET /api/docs`，OpenAPI 规范：`GET /api/openapi.json`。

## 认证

除 `POST /auth/login`、`POST /auth/register`、`GET /oob/{token}`、`GET /api/health` 外，所有接口需携带 `Authorization: Bearer <token>`。

### 登录

```
POST /api/v1/auth/login
{"username": "admin", "password": "admin123"}
→ {"access_token": "...", "token_type": "bearer", "user": {...}}
```

## 主要接口

| 方法 | 路径 | 说明 |
|------|------|------|
| GET | /dashboard | 仪表盘统计 |
| GET/POST | /projects | 项目列表/创建 |
| GET/PATCH | /projects/{id} | 项目详情/更新 |
| GET | /projects/{id}/stats | 项目统计 |
| GET/POST | /projects/{pid}/assets | 资产列表/录入 |
| GET/POST | /projects/{pid}/assets/{id}/authorizations | 授权查询/新增 |
| GET | /assets/{id} | 资产详情 |
| POST | /assets/{id}/authorizations | 新增资产授权 |
| GET/POST | /scan-tasks | 任务列表/创建 |
| POST | /scan-tasks/{id}/start · pause · resume · cancel | 任务控制 |
| GET | /scan-tasks/{id}/results | 任务结果 |
| GET/PATCH | /vulnerabilities | 漏洞列表/更新 |
| GET | /vulnerabilities/{id}/evidence | 漏洞证据 |
| GET/POST | /vulnerabilities/{id}/verify | 漏洞验证 |
| GET | /evidence | 证据检索 |
| GET/PATCH | /tools | 工具配置 |
| POST | /tools/{name}/detect | 工具版本检测 |
| GET/POST | /models | 模型配置 |
| POST | /models/{id}/test | 模型连通测试 |
| GET | /agents/catalog | Agent 目录 |
| GET | /agents/runs | Agent 运行记录 |
| GET | /agents/runs/{id}/messages | Agent 结构化消息 |
| GET/POST | /reports | 报告列表/生成 |
| GET/POST | /knowledge | 知识库 |
| GET | /knowledge/search?q= | 知识库语义检索 |
| GET | /audit-logs | 操作审计 |
| GET/POST | /settings | 系统设置 |
| WS | /ws/tasks/{id} | 任务实时状态（WebSocket） |

## 分页

列表接口统一支持 `page`（默认 1）、`page_size`（默认 20），返回 `{items, total, page, page_size}`。
