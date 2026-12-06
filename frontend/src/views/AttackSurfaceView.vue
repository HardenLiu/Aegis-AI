<template>
  <div class="page-container">
    <div class="page-header">
      <span class="page-title">攻击面</span>
      <span class="hint">端点清单（Endpoint Inventory）</span>
    </div>

    <el-row :gutter="16" style="margin-bottom:16px">
      <el-col :span="5"><el-card shadow="never"><div class="metric"><div class="metric-num">{{ metrics.total_endpoints ?? "-" }}</div><div class="metric-label">端点总数</div></div></el-card></el-col>
      <el-col :span="5"><el-card shadow="never"><div class="metric"><div class="metric-num">{{ metrics.parameterized_endpoints ?? "-" }}</div><div class="metric-label">已参数化</div></div></el-card></el-col>
      <el-col :span="5"><el-card shadow="never"><div class="metric"><div class="metric-num">{{ metrics.detected_endpoints ?? "-" }}</div><div class="metric-label">已检测</div></div></el-card></el-col>
      <el-col :span="5"><el-card shadow="never"><div class="metric"><div class="metric-num">{{ metrics.total_parameters ?? "-" }}</div><div class="metric-label">参数总数</div></div></el-card></el-col>
      <el-col :span="4"><el-card shadow="never"><div class="metric"><div class="metric-num">{{ pct(metrics.coverage_ratio) }}</div><div class="metric-label">覆盖比</div></div></el-card></el-col>
    </el-row>

    <div class="toolbar">
      <el-select v-model="projectId" placeholder="选择项目" clearable filterable style="width:220px" @change="load">
        <el-option v-for="p in projects" :key="p.id" :label="p.name" :value="p.id" />
      </el-select>
      <el-select v-model="statusFilter" placeholder="状态" clearable style="width:140px" @change="load">
        <el-option v-for="(v, k) in endpointStatusLabel" :key="k" :label="v" :value="k" />
      </el-select>
      <el-button @click="load">查询</el-button>
    </div>

    <el-table :data="items" v-loading="loading" empty-text="暂无端点，请先对项目执行扫描">
      <el-table-column prop="id" label="ID" width="70" />
      <el-table-column prop="method" label="方法" width="90" />
      <el-table-column prop="url" label="URL" show-overflow-tooltip />
      <el-table-column label="参数" width="90"><template #default="{ row }">{{ (row.params || []).length }}</template></el-table-column>
      <el-table-column prop="source" label="来源" width="110" />
      <el-table-column label="状态" width="110"><template #default="{ row }"><el-tag size="small">{{ endpointStatusLabel[row.exploration_status] || row.exploration_status }}</el-tag></template></el-table-column>
      <el-table-column label="授权内" width="90"><template #default="{ row }">{{ row.in_scope ? "是" : "否" }}</template></el-table-column>
    </el-table>
    <el-pagination style="margin-top:16px;justify-content:flex-end" layout="total, prev, pager, next" :total="total" :page-size="pageSize" v-model:current-page="page" @current-change="load" />
  </div>
</template>

<script setup lang="ts">
import { ref, onMounted } from "vue";
import { projectApi, attackSurfaceApi } from "@/api";
import { endpointStatusLabel, pct } from "@/utils/format";

const projects = ref<any[]>([]);
const projectId = ref<number | null>(null);
const statusFilter = ref("");
const items = ref<any[]>([]);
const total = ref(0);
const page = ref(1);
const pageSize = 50;
const loading = ref(false);
const metrics = ref<any>({});

async function loadProjects() {
  const { data } = await projectApi.list({ page: 1, page_size: 100 });
  projects.value = data.items;
  const q = new URLSearchParams(location.search).get("project_id");
  if (q) { projectId.value = Number(q); }
}
async function load() {
  loading.value = true;
  try {
    const params: any = { page: page.value, page_size: pageSize };
    if (projectId.value) params.project_id = projectId.value;
    if (statusFilter.value) params.status = statusFilter.value;
    const { data } = await attackSurfaceApi.list(params);
    items.value = data.items;
    total.value = data.total;
    if (projectId.value) {
      const m = await attackSurfaceApi.metrics(projectId.value);
      metrics.value = m.data ?? {};
    } else {
      metrics.value = {};
    }
  } finally {
    loading.value = false;
  }
}
onMounted(async () => { await loadProjects(); await load(); });
</script>

<style scoped>
.hint { color: #6b7a90; font-size: 13px; }
.metric { text-align: center; }
.metric-num { font-size: 24px; font-weight: 700; color: #2dd4bf; }
.metric-label { color: #8b98ad; font-size: 12px; margin-top: 4px; }
</style>
