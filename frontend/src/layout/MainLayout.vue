<template>
  <el-container class="layout">
    <el-aside width="220px" class="aside">
      <div class="brand">
        <span class="brand-icon">🛡️</span>
        <span class="brand-name">Aegis AI</span>
      </div>
      <el-menu :default-active="$route.path" router background-color="transparent" text-color="#8b98ad" active-text-color="#2dd4bf">
        <el-menu-item index="/dashboard"><el-icon><DataAnalysis /></el-icon><span>仪表盘</span></el-menu-item>
        <el-menu-item index="/projects"><el-icon><Folder /></el-icon><span>项目</span></el-menu-item>
        <el-menu-item index="/assets"><el-icon><Monitor /></el-icon><span>资产管理</span></el-menu-item>
        <el-menu-item index="/attack-surface"><el-icon><Grid /></el-icon><span>攻击面</span></el-menu-item>
        <el-menu-item index="/scan/new"><el-icon><Plus /></el-icon><span>新建扫描</span></el-menu-item>
        <el-menu-item index="/scan-center"><el-icon><Aim /></el-icon><span>扫描中心</span></el-menu-item>
        <el-menu-item index="/vulnerabilities"><el-icon><Warning /></el-icon><span>漏洞中心</span></el-menu-item>
        <el-menu-item index="/analysis"><el-icon><MagicStick /></el-icon><span>AI 分析</span></el-menu-item>
        <el-menu-item index="/agents"><el-icon><Cpu /></el-icon><span>Agent 监控</span></el-menu-item>
        <el-menu-item index="/evidence"><el-icon><Files /></el-icon><span>证据详情</span></el-menu-item>
        <el-menu-item index="/reports"><el-icon><Document /></el-icon><span>报告中心</span></el-menu-item>
        <el-menu-item index="/tools"><el-icon><SetUp /></el-icon><span>工具配置</span></el-menu-item>
        <el-menu-item index="/models"><el-icon><Connection /></el-icon><span>模型配置</span></el-menu-item>
        <el-menu-item index="/settings"><el-icon><Setting /></el-icon><span>系统设置</span></el-menu-item>
      </el-menu>
    </el-aside>
    <el-container>
      <el-header class="header">
        <span class="page-title">{{ $route.meta.title || "Aegis AI" }}</span>
        <div class="header-right">
          <span class="text-dim">{{ auth.user?.username }}</span>
          <el-button link @click="logout">退出</el-button>
        </div>
      </el-header>
      <el-main class="main">
        <router-view />
      </el-main>
    </el-container>
  </el-container>
</template>

<script setup lang="ts">
import { useRouter } from "vue-router";
import { useAuthStore } from "@/stores/auth";

const auth = useAuthStore();
const router = useRouter();

function logout() {
  auth.logout();
  router.push("/login");
}
</script>

<style scoped>
.layout { height: 100vh; }
.aside { background: #0d1626; border-right: 1px solid #1f2d44; }
.brand { display: flex; align-items: center; gap: 10px; padding: 18px 16px; }
.brand-icon { font-size: 22px; }
.brand-name { font-size: 18px; font-weight: 700; color: #2dd4bf; letter-spacing: 1px; }
.header { display: flex; align-items: center; justify-content: space-between; border-bottom: 1px solid #1f2d44; background: #0d1626; }
.header-right { display: flex; align-items: center; gap: 12px; }
.main { background: #0b1220; padding: 0; }
</style>
