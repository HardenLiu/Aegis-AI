# Aegis AI V1.1.1 — PHASE 4 Validation Engine 安全审计

> 结论：发现并修复 1 个高危 SSRF 缺陷；确认无命令注入/文件读取面；2 项残余风险如实记录。

## 1. 审计范围

`app/verification/engine.py`（主动验证引擎）+ `app/scanners/http_client.py`（HTTP 客户端）。

## 2. 发现项

### 2.1 【高危·已修复】验证重放 SSRF

**位置**：`_replay_from_evidence`

**问题**：重放 URL 直接取自存储证据 `request_data.url`，只校验「资产授权记录存在」，未校验 URL 是否落在授权资产范围内。攻击者若能影响证据 URL（如 SSRF 插件回填、重定向链、或篡改证据），可诱导验证引擎向云元数据（169.254.169.254）、内网（10.x/172.16-31.x/192.168.x）或任意外部主机发起请求。

**修复**：新增 `_url_in_scope(url, asset)`，按资产类型（ip/cidr/domain/subdomain/host/url）做主机级白名单匹配；`_replay_from_evidence` 跳过越权 URL，若唯一候选 URL 越权则返回拒绝原因，`verify_vulnerability` 以 `BLOCKED`（method=`scope-check`）拒绝并记录。域名后缀匹配使用 `host.endswith("." + value)`，杜绝 `example.com.evil.com` 类后缀混淆。

### 2.2 【低危·记录不改】原方法/原体重放

重放沿用原始 `method`/`body`（V1.1 特性：非 GET 也重放）。对破坏性方法（POST/PUT/DELETE）重放可能重复触发写操作。当前由 `authorization-check` + `allow_destructive` 策略在上层约束，但验证引擎自身无「仅幂等方法」开关。**本轮不修改**（避免回退 V1.1「原请求重放」能力），建议后续加 `allow_destructive` 门槛。

### 2.3 【低危·记录不改】重放前未校验证据完整性

重放前未调用 `verify_integrity` 校验证据哈希，理论上被篡改的证据仍会被重放。已由 2.1 的范围白名单缓解（即使 URL 被篡改，也必须是授权范围内主机）。建议后续在重放前加哈希校验。

### 2.4 【无风险】命令注入 / 文件读取

验证引擎仅通过 `ScanHttpClient`（Python `httpx` 库）发起 HTTP 请求，全程无 `subprocess`/`os.system`/文件读取；证据字段以 `httpx` 参数传递，无 shell 拼接。**确认无命令注入、无本地文件读取面。**

## 3. 新增测试

`tests/test_verification_security.py`（11 项）：`_url_in_scope` 单元测试（ip/cidr/domain 后缀混淆/url 主机匹配）+ 端到端越权重放阻断（元数据 IP、内网 IP、跨域）与授权范围内放行。

## 4. 既有测试夹具修正（断言未动）

`tests/test_verification_replay.py::_make_authorized_asset` 增加 `value` 参数；`test_verification_replay_confirms` 传入真实匹配的资产值 `f"{vuln_server}/"`。**所有断言保持不变**，仅修正原夹具中占位值 `http://x/` 与真实目标不一致的问题，使其在新增范围校验下仍反映真实语义。

## 5. 测试结果

- 新增安全测试 11 项 + 既有验证测试：全通过。
- 全量后端：**135 passed**（原 124 + 新增 11）。
