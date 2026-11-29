<template>
  <div class="page-container" v-loading="loading">
    <el-page-header @back="$router.push('/projects')" :content="project.name || ''" style="margin-bottom:16px" />
    <div class="stat-grid">
      <el-card><div class="s-label">资产</div><div class="s-value">{{ stats.assets }}</div></el-card>
      <el-card><div class="s-label">漏洞</div><div class="s-value">{{ stats.vulnerabilities }}</div></el-card>
      <el-card><div class="s-label">任务</div><div class="s-value">{{ stats.scan_tasks }}</div></el-card>
    </div>
    <el-card style="margin-top:16px">
      <template #header>风险分布</template>
      <div class="sev-row">
        <span v-for="(v, k) in stats.by_severity" :key="k" class="sev-chip" :class="sevClass(k)">{{ sevLabel(k) }}: {{ v }}</span>
      </div>
    </el-card>
    <div style="margin-top:16px;display:flex;gap:12px">
      <el-button type="primary" @click="$router.push({ path: '/scan/new', query: { project_id: $route.params.id } })">新建扫描</el-button>
      <el-button @click="$router.push('/assets?project_id=' + $route.params.id)">资产管理</el-button>
      <el-button @click="$router.push('/vulnerabilities?project_id=' + $route.params.id)">漏洞中心</el-button>
    </div>
  </div>
</template>

<script setup lang="ts">
import { ref, onMounted } from "vue";
import { useRoute } from "vue-router";
import { projectApi } from "@/api";
import { severityClass, severityLabel } from "@/utils/format";

const route = useRoute();
const loading = ref(false);
const project = ref<any>({});
const stats = ref<any>({ by_severity: {} });
const sevLabel = (s: string) => severityLabel[s] || s;
const sevClass = (s: string) => severityClass[s] || "";

onMounted(async () => {
  loading.value = true;
  try {
    const id = Number(route.params.id);
    project.value = (await projectApi.get(id)).data;
    stats.value = (await projectApi.stats(id)).data;
  } finally { loading.value = false; }
});
</script>

<style scoped>
.stat-grid { display: grid; grid-template-columns: repeat(3, 1fr); gap: 16px; }
.s-label { color: #8b98ad; font-size: 13px; }
.s-value { font-size: 30px; font-weight: 700; margin-top: 6px; }
.sev-row { display: flex; gap: 16px; flex-wrap: wrap; }
.sev-chip { padding: 4px 12px; border: 1px solid #1f2d44; border-radius: 6px; }
</style>
