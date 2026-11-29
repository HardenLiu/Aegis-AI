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
