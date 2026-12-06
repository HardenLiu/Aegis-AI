import { createRouter, createWebHistory } from "vue-router";

const routes = [
  { path: "/login", name: "login", component: () => import("@/views/LoginView.vue"), meta: { public: true } },
  {
    path: "/",
    component: () => import("@/layout/MainLayout.vue"),
    children: [
      { path: "", redirect: "/dashboard" },
      { path: "dashboard", name: "dashboard", component: () => import("@/views/DashboardView.vue"), meta: { title: "仪表盘" } },
      { path: "projects", name: "projects", component: () => import("@/views/ProjectsView.vue"), meta: { title: "项目" } },
      { path: "projects/:id", name: "project-detail", component: () => import("@/views/ProjectDetailView.vue"), meta: { title: "项目详情" } },
      { path: "scan/new", name: "new-scan", component: () => import("@/views/NewScanTaskView.vue"), meta: { title: "新建扫描" } },
      { path: "scan-center", name: "scan-center", component: () => import("@/views/ScanCenterView.vue"), meta: { title: "扫描中心" } },
      { path: "assets", name: "assets", component: () => import("@/views/AssetsView.vue"), meta: { title: "资产" } },
      { path: "assets/:id", name: "asset-detail", component: () => import("@/views/AssetDetailView.vue"), meta: { title: "资产详情" } },
      { path: "attack-surface", name: "attack-surface", component: () => import("@/views/AttackSurfaceView.vue"), meta: { title: "攻击面" } },
      { path: "vulnerabilities", name: "vulnerabilities", component: () => import("@/views/VulnerabilitiesView.vue"), meta: { title: "漏洞中心" } },
      { path: "vulnerabilities/:id", name: "vuln-detail", component: () => import("@/views/VulnerabilityDetailView.vue"), meta: { title: "漏洞详情" } },
      { path: "evidence", name: "evidence", component: () => import("@/views/EvidenceView.vue"), meta: { title: "证据中心" } },
      { path: "evidence/:id", name: "evidence-detail", component: () => import("@/views/EvidenceDetailView.vue"), meta: { title: "证据详情" } },
      { path: "analysis", name: "analysis", component: () => import("@/views/AnalysisView.vue"), meta: { title: "AI 分析" } },
      { path: "agents", name: "agents", component: () => import("@/views/AgentsView.vue"), meta: { title: "Agent 监控" } },
      { path: "reports", name: "reports", component: () => import("@/views/ReportsView.vue"), meta: { title: "报告中心" } },
      { path: "tools", name: "tools", component: () => import("@/views/ToolsView.vue"), meta: { title: "工具配置" } },
      { path: "models", name: "models", component: () => import("@/views/ModelsView.vue"), meta: { title: "模型配置" } },
      { path: "settings", name: "settings", component: () => import("@/views/SettingsView.vue"), meta: { title: "系统设置" } }
    ]
  }
];

const router = createRouter({ history: createWebHistory(), routes });

router.beforeEach((to) => {
  const token = localStorage.getItem("aegis_token");
  if (!to.meta.public && !token) return "/login";
  if (to.path === "/login" && token) return "/dashboard";
  return true;
});

export default router;
