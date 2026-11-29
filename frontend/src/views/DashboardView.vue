<template>
  <div class="page-container" v-loading="loading">
    <div class="stat-grid">
      <el-card v-for="s in stats" :key="s.label" class="stat-card">
        <div class="stat-label">{{ s.label }}</div>
        <div class="stat-value" :style="{ color: s.color }">{{ s.value }}</div>
      </el-card>
    </div>

    <div class="grid-2">
      <el-card>
        <template #header>风险分布</template>
        <div ref="pieRef" style="height:300px"></div>
      </el-card>
      <el-card>
        <template #header>最近任务</template>
        <el-table :data="data.recent_tasks || []" size="small" empty-text="暂无任务">
          <el-table-column prop="id" label="ID" width="60" />
          <el-table-column prop="name" label="名称" />
          <el-table-column label="状态"><template #default="{ row }"><el-tag size="small">{{ statusLabel(row.status) }}</el-tag></template></el-table-column>
          <el-table-column label="进度" width="100"><template #default="{ row }"><el-progress :percentage="row.progress" :stroke-width="8" /></template></el-table-column>
        </el-table>
      </el-card>
    </div>

    <el-card style="margin-top:16px">
      <template #header>最近漏洞</template>
      <el-table :data="data.recent_vulns || []" size="small" empty-text="暂无漏洞">
        <el-table-column prop="title" label="标题" />
        <el-table-column prop="url" label="URL" show-overflow-tooltip />
        <el-table-column label="严重度" width="100"><template #default="{ row }"><span :class="sevClass(row.severity)">{{ sevLabel(row.severity) }}</span></template></el-table-column>
      </el-table>
    </el-card>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, ref, nextTick } from "vue";
import * as echarts from "echarts";
import { dashboardApi } from "@/api";
import { severityClass, severityLabel, taskStatusLabel } from "@/utils/format";

const loading = ref(false);
const data = ref<any>({});
const pieRef = ref<HTMLElement>();
const stats = computed(() => [
  { label: "项目", value: data.value.projects ?? 0, color: "#2dd4bf" },
  { label: "资产", value: data.value.assets ?? 0, color: "#60a5fa" },
  { label: "漏洞", value: data.value.vulnerabilities ?? 0, color: "#fb923c" },
  { label: "任务", value: data.value.tasks ?? 0, color: "#a3e635" },
  { label: "运行中", value: data.value.running_tasks ?? 0, color: "#fbbf24" }
]);

const sevLabel = (s: string) => severityLabel[s] || s;
const sevClass = (s: string) => severityClass[s] || "";
const statusLabel = (s: string) => taskStatusLabel[s] || s;

async function load() {
  loading.value = true;
  try {
    const { data: d } = await dashboardApi.get();
    data.value = d;
    await nextTick();
    renderPie();
  } finally {
    loading.value = false;
  }
}

function renderPie() {
  if (!pieRef.value) return;
  const by = data.value.by_severity || {};
  const chart = echarts.init(pieRef.value);
  chart.setOption({
    backgroundColor: "transparent",
    tooltip: { trigger: "item" },
    series: [{
      type: "pie", radius: ["40%", "70%"],
      data: Object.entries(by).map(([k, v]) => ({ name: severityLabel[k] || k, value: v })),
      label: { color: "#e6edf3" }
    }]
  });
}

onMounted(load);
</script>

<style scoped>
.stat-grid { display: grid; grid-template-columns: repeat(5, 1fr); gap: 16px; margin-bottom: 16px; }
.stat-card { text-align: center; }
.stat-label { color: #8b98ad; font-size: 13px; }
.stat-value { font-size: 32px; font-weight: 700; margin-top: 8px; }
.grid-2 { display: grid; grid-template-columns: 1fr 1fr; gap: 16px; }
</style>
