<template>
  <div class="page-container">
    <div class="page-header">
      <span class="page-title">攻击面</span>
      <span class="hint">端点清单 · 攻击面图 · 研究智能</span>
      <div style="margin-left:auto;display:flex;gap:8px">
        <el-button size="small" @click="mode = mode === 'list' ? 'graph' : 'list'">{{ mode === 'list' ? '查看图' : '查看列表' }}</el-button>
        <el-button size="small" type="primary" @click="rebuildGraph" :loading="building">重建图</el-button>
      </div>
    </div>

    <el-row :gutter="16" style="margin-bottom:16px">
      <el-col :span="5"><el-card shadow="never"><div class="metric"><div class="metric-num">{{ metrics.total_endpoints ?? "-" }}</div><div class="metric-label">端点总数</div></div></el-card></el-col>
      <el-col :span="5"><el-card shadow="never"><div class="metric"><div class="metric-num">{{ metrics.parameterized_endpoints ?? "-" }}</div><div class="metric-label">已参数化</div></div></el-card></el-col>
      <el-col :span="5"><el-card shadow="never"><div class="metric"><div class="metric-num">{{ metrics.detected_endpoints ?? "-" }}</div><div class="metric-label">已检测</div></div></el-card></el-col>
      <el-col :span="5"><el-card shadow="never"><div class="metric"><div class="metric-num">{{ pct(intel?.summary?.coverage_ratio) }}</div><div class="metric-label">检测覆盖率</div></div></el-card></el-col>
      <el-col :span="4"><el-card shadow="never"><div class="metric"><div class="metric-num">{{ intel?.summary?.total_findings ?? "-" }}</div><div class="metric-label">发现数</div></div></el-card></el-col>
    </el-row>

    <div class="toolbar">
      <el-select v-model="projectId" placeholder="选择项目" clearable filterable style="width:220px" @change="onProjectChange">
        <el-option v-for="p in projects" :key="p.id" :label="p.name" :value="p.id" />
      </el-select>
      <el-select v-model="statusFilter" placeholder="状态" clearable style="width:140px" @change="load">
        <el-option v-for="(v, k) in endpointStatusLabel" :key="k" :label="v" :value="k" />
      </el-select>
      <el-button @click="load">查询</el-button>
    </div>

    <el-card v-if="mode === 'graph'" shadow="never" v-loading="graphLoading">
      <el-empty v-if="!projectId" description="请先选择项目" :image-size="60" />
      <el-empty v-else-if="!graphData.nodes?.length" description="暂无图数据，请先执行扫描或点击「重建图」" :image-size="60" />
      <div v-else ref="graphRef" style="width:100%;height:520px"></div>
    </el-card>

    <el-table v-else :data="items" v-loading="loading" empty-text="暂无端点，请先对项目执行扫描">
      <el-table-column prop="id" label="ID" width="70" />
      <el-table-column prop="method" label="方法" width="90" />
      <el-table-column prop="url" label="URL" show-overflow-tooltip />
      <el-table-column label="参数" width="90"><template #default="{ row }">{{ (row.params || []).length }}</template></el-table-column>
      <el-table-column prop="source" label="来源" width="110" />
      <el-table-column label="状态" width="110"><template #default="{ row }"><el-tag size="small">{{ endpointStatusLabel[row.exploration_status] || row.exploration_status }}</el-tag></template></el-table-column>
      <el-table-column label="授权内" width="90"><template #default="{ row }">{{ row.in_scope ? "是" : "否" }}</template></el-table-column>
    </el-table>
    <el-pagination v-if="mode === 'list'" style="margin-top:16px;justify-content:flex-end" layout="total, prev, pager, next" :total="total" :page-size="pageSize" v-model:current-page="page" @current-change="load" />

    <el-card style="margin-top:16px" shadow="never">
      <template #header>研究智能（覆盖缺口与建议）</template>
      <el-empty v-if="!projectId" description="请先选择项目" :image-size="60" />
      <template v-else>
        <el-descriptions :column="4" border style="margin-bottom:12px">
          <el-descriptions-item label="端点/参数化">{{ intel?.summary?.total_endpoints ?? "-" }} / {{ intel?.summary?.parameterized_endpoints ?? "-" }}</el-descriptions-item>
          <el-descriptions-item label="覆盖单元格">{{ intel?.summary?.covered_cells ?? "-" }} / {{ intel?.summary?.total_plugin_cells ?? "-" }}</el-descriptions-item>
          <el-descriptions-item label="覆盖率">{{ pct(intel?.summary?.coverage_ratio) }}</el-descriptions-item>
          <el-descriptions-item label="使用插件数">{{ intel?.summary?.distinct_plugins_used ?? "-" }}</el-descriptions-item>
        </el-descriptions>
        <el-table :data="intel?.recommendations || []" empty-text="无待办建议（覆盖已收敛）" max-height="300">
          <el-table-column prop="plugin_id" label="插件" width="170" />
          <el-table-column prop="reason" label="建议" show-overflow-tooltip />
          <el-table-column label="优先级" width="100"><template #default="{ row }"><el-tag size="small" :type="row.priority >= 4 ? 'danger' : row.priority >= 2 ? 'warning' : 'info'">P{{ row.priority }}</el-tag></template></el-table-column>
        </el-table>
      </template>
    </el-card>
  </div>
</template>

<script setup lang="ts">
import { ref, onMounted, nextTick, watch } from "vue";
import * as echarts from "echarts";
import { ElMessage } from "element-plus";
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
const intel = ref<any>(null);
const mode = ref<"list" | "graph">("list");
const graphData = ref<any>({ nodes: [], edges: [], categories: [] });
const graphRef = ref<HTMLElement | null>(null);
const graphLoading = ref(false);
const building = ref(false);
let chart: echarts.ECharts | null = null;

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
      intel.value = (await projectApi.researchIntelligence(projectId.value)).data;
    } else {
      metrics.value = {}; intel.value = null;
    }
  } finally { loading.value = false; }
}
async function onProjectChange() { await load(); if (mode.value === "graph") await loadGraph(); }
async function loadGraph() {
  if (!projectId.value) return;
  graphLoading.value = true;
  try {
    graphData.value = (await attackSurfaceApi.graph(projectId.value)).data;
    await nextTick();
    renderGraph();
  } finally { graphLoading.value = false; }
}
async function rebuildGraph() {
  if (!projectId.value) { ElMessage.warning("请先选择项目"); return; }
  building.value = true;
  try {
    const r = await attackSurfaceApi.buildGraph(projectId.value);
    ElMessage.success(`已重建：${r.data.nodes} 节点 / ${r.data.edges} 边`);
    await loadGraph();
  } finally { building.value = false; }
}
function renderGraph() {
  if (!graphRef.value || !graphData.value.nodes?.length) return;
  chart?.dispose();
  chart = echarts.init(graphRef.value);
  const nodes = graphData.value.nodes.map((n: any) => ({
    ...n,
    symbolSize: n.symbolSize || 22,
    itemStyle: { color: ["#2dd4bf", "#22d3ee", "#8b98ad", "#fb923c"][n.category] || "#8b98ad" },
    label: { show: true, color: "#e6edf3", fontSize: 11 },
  }));
  chart.setOption({
    backgroundColor: "transparent",
    tooltip: { formatter: (p: any) => p.dataType === "node" ? `${p.data.name}<br/>类型: ${p.data.node_type}` : `${p.data.edge_type}` },
    legend: [{ data: (graphData.value.categories || []).map((c: any) => c.name), textStyle: { color: "#e6edf3" } }],
    series: [{
      type: "graph", layout: "force", data: nodes,
      links: graphData.value.edges,
      categories: graphData.value.categories,
      roam: true, draggable: true,
      force: { repulsion: 260, edgeLength: [60, 140] },
      lineStyle: { color: "#334155", width: 1.2, curveness: 0.1 },
      emphasis: { focus: "adjacency", lineStyle: { width: 2.5 } },
    }],
  });
}
watch(mode, (m) => { if (m === "graph") loadGraph(); });
onMounted(async () => { await loadProjects(); await load(); });
</script>

<style scoped>
.hint { color: #6b7a90; font-size: 13px; }
.metric { text-align: center; }
.metric-num { font-size: 24px; font-weight: 700; color: #2dd4bf; }
.metric-label { color: #8b98ad; font-size: 12px; margin-top: 4px; }
</style>
