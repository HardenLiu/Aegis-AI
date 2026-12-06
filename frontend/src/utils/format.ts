export const severityLabel: Record<string, string> = {
  critical: "严重", high: "高危", medium: "中危", low: "低危", info: "信息"
};
export const severityClass: Record<string, string> = {
  critical: "sev-critical", high: "sev-high", medium: "sev-medium", low: "sev-low", info: "sev-info"
};
export const taskStatusLabel: Record<string, string> = {
  pending: "待处理", queued: "排队中", running: "运行中", paused: "已暂停",
  completed: "已完成", failed: "失败", cancelled: "已取消"
};
export const assetTypeLabel: Record<string, string> = {
  domain: "域名", subdomain: "子域名", ip: "IP", cidr: "网段", url: "URL", host: "主机"
};
export function fmtTime(t?: string) {
  if (!t) return "-";
  return new Date(t).toLocaleString("zh-CN");
}
export function pct(v?: number) {
  if (v == null) return "-";
  return `${(v * 100).toFixed(0)}%`;
}

export const gateStatusLabel: Record<string, string> = {
  confirmed: "已确认", likely: "疑似", inconclusive: "证据不足",
  not_vulnerable: "非漏洞", blocked: "受阻", not_applicable: "不适用", unassessed: "未评估"
};
export const gateStatusType: Record<string, string> = {
  confirmed: "success", likely: "warning", inconclusive: "info",
  not_vulnerable: "danger", blocked: "info", not_applicable: "info", unassessed: "info"
};

export const evidenceClassLabel: Record<string, string> = {
  raw: "原始证据", analysis: "分析证据"
};

export const findingStatusLabel: Record<string, string> = {
  confirmed: "已确认", likely: "疑似", needs_verification: "待验证",
  inconclusive: "证据不足", false_positive: "误报", not_reproduced: "未复现"
};
export const findingStatusType: Record<string, string> = {
  confirmed: "success", likely: "warning", needs_verification: "warning",
  inconclusive: "info", false_positive: "danger", not_reproduced: "info"
};

export const endpointStatusLabel: Record<string, string> = {
  discovered: "已发现", probed: "已探测", parameterized: "已参数化", detected: "已检测"
};
