<template>
  <div class="page-container">
    <div class="page-header"><span class="page-title">漏洞中心</span></div>
    <div class="toolbar">
      <el-select v-model="projectId" placeholder="项目" clearable filterable style="width:200px" @change="load">
        <el-option v-for="p in projects" :key="p.id" :label="p.name" :value="p.id" />
      </el-select>
      <el-select v-model="severity" placeholder="严重度" clearable style="width:130px" @change="load">
        <el-option v-for="(v,k) in severityLabel" :key="k" :label="v" :value="k" />
      </el-select>
      <el-select v-model="status" placeholder="状态" clearable style="width:130px" @change="load">
        <el-option value="open" label="未处理" /><el-option value="confirmed" label="已确认" /><el-option value="false_positive" label="误报" /><el-option value="fixed" label="已修复" /><el-option value="accepted" label="已接受" />
      </el-select>
      <el-input v-model="search" placeholder="搜索标题/URL" clearable style="width:220px" @change="load" />
      <el-button @click="load">查询</el-button>
    </div>
    <el-table :data="items" v-loading="loading" empty-text="暂无漏洞" @row-click="(r: any) => $router.push(`/vulnerabilities/${r.id}`)" style="cursor:pointer">
      <el-table-column prop="id" label="ID" width="70" />
      <el-table-column label="严重度" width="90"><template #default="{ row }"><span :class="sevClass(row.severity)">{{ sevLabel(row.severity) }}</span></template></el-table-column>
      <el-table-column prop="title" label="标题" show-overflow-tooltip />
      <el-table-column prop="category" label="分类" width="130" />
      <el-table-column prop="url" label="URL" show-overflow-tooltip />
      <el-table-column label="置信度" width="90"><template #default="{ row }">{{ pct(row.confidence) }}</template></el-table-column>
      <el-table-column label="状态" width="100"><template #default="{ row }"><el-tag size="small">{{ row.status }}</el-tag></template></el-table-column>
    </el-table>
    <el-pagination style="margin-top:16px;justify-content:flex-end" layout="total, prev, pager, next" :total="total" :page-size="pageSize" v-model:current-page="page" @current-change="load" />
  </div>
</template>

<script setup lang="ts">
import { ref, onMounted } from "vue";
import { projectApi, vulnApi } from "@/api";
import { severityClass, severityLabel, pct } from "@/utils/format";

const projects = ref<any[]>([]);
const projectId = ref<number | null>(null);
const severity = ref("");
const status = ref("");
const search = ref("");
const items = ref<any[]>([]);
const total = ref(0);
const page = ref(1);
const pageSize = 20;
const loading = ref(false);
const sevLabel = (s: string) => severityLabel[s] || s;
const sevClass = (s: string) => severityClass[s] || "";

async function load() {
  loading.value = true;
  try {
    const { data } = await vulnApi.list({ page: page.value, page_size: pageSize, project_id: projectId.value || undefined, severity: severity.value || undefined, status: status.value || undefined, search: search.value || undefined });
    items.value = data.items; total.value = data.total;
  } finally { loading.value = false; }
}
onMounted(async () => {
  const { data } = await projectApi.list({ page: 1, page_size: 100 });
  projects.value = data.items;
  const q = new URLSearchParams(location.search).get("project_id");
  if (q) projectId.value = Number(q);
  load();
});
</script>
