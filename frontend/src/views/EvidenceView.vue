<template>
  <div class="page-container">
    <div class="page-header"><span class="page-title">证据中心</span></div>
    <div class="toolbar">
      <el-input v-model="vulnId" placeholder="漏洞 ID" style="width:130px" @keyup.enter="search" clearable />
      <el-input v-model="taskId" placeholder="任务 ID" style="width:130px" @keyup.enter="search" clearable />
      <el-select v-model="kind" placeholder="证据类型" style="width:160px" clearable @change="search">
        <el-option v-for="k in kinds" :key="k" :label="k" :value="k" />
      </el-select>
      <el-select v-model="level" placeholder="证据等级" style="width:130px" clearable @change="search">
        <el-option v-for="l in ['E0','E1','E2','E3']" :key="l" :label="l" :value="l" />
      </el-select>
      <el-button type="primary" @click="search">查询</el-button>
    </div>

    <el-table :data="items" v-loading="loading" empty-text="暂无证据">
      <el-table-column prop="id" label="ID" width="70" />
      <el-table-column prop="vulnerability_id" label="漏洞" width="80" />
      <el-table-column prop="kind" label="类型" width="130" show-overflow-tooltip />
      <el-table-column prop="source" label="来源" width="120" />
      <el-table-column label="等级" width="80"><template #default="{ row }"><el-tag size="small" :type="row.evidence_level === 'E2' || row.evidence_level === 'E3' ? 'success' : 'info'">{{ row.evidence_level }}</el-tag></template></el-table-column>
      <el-table-column label="类别" width="100"><template #default="{ row }">{{ evidenceClassLabel[row.evidence_class] || row.evidence_class }}</template></el-table-column>
      <el-table-column prop="url" label="URL" show-overflow-tooltip />
      <el-table-column prop="parameter" label="参数" width="110" show-overflow-tooltip />
      <el-table-column label="时间" width="170"><template #default="{ row }">{{ fmtTime(row.captured_at) }}</template></el-table-column>
      <el-table-column label="操作" width="90" fixed="right"><template #default="{ row }"><el-button size="small" @click="$router.push(`/evidence/${row.id}`)">详情</el-button></template></el-table-column>
    </el-table>
    <el-pagination style="margin-top:16px;justify-content:flex-end" layout="total, prev, pager, next" :total="total" :page-size="pageSize" v-model:current-page="page" @current-change="load" />
  </div>
</template>

<script setup lang="ts">
import { ref, onMounted } from "vue";
import { evidenceApi } from "@/api";
import { fmtTime, evidenceClassLabel } from "@/utils/format";

const items = ref<any[]>([]);
const total = ref(0);
const page = ref(1);
const pageSize = 20;
const loading = ref(false);
const vulnId = ref("");
const taskId = ref("");
const kind = ref("");
const level = ref("");
const kinds = ["http_request", "http_response", "http_exchange", "tool_output", "dns_evidence", "tls_evidence", "validation_evidence", "analysis_evidence"];

async function load() {
  loading.value = true;
  try {
    const { data } = await evidenceApi.list({
      page: page.value, page_size: pageSize,
      vulnerability_id: vulnId.value || undefined,
      scan_task_id: taskId.value || undefined,
    });
    let list = data.items || [];
    if (kind.value) list = list.filter((e: any) => e.kind === kind.value);
    if (level.value) list = list.filter((e: any) => e.evidence_level === level.value);
    items.value = list;
    total.value = data.total;
  } finally { loading.value = false; }
}
function search() { page.value = 1; load(); }
onMounted(load);
</script>

<style scoped>
.toolbar { display: flex; gap: 8px; margin-bottom: 16px; flex-wrap: wrap; }
</style>
