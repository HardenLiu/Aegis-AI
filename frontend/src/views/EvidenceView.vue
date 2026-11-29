<template>
  <div class="page-container">
    <div class="page-header"><span class="page-title">证据详情</span></div>
    <div class="toolbar">
      <el-input v-model="vulnId" placeholder="漏洞 ID" style="width:140px" @change="load" />
      <el-input v-model="taskId" placeholder="任务 ID" style="width:140px" @change="load" />
      <el-button @click="load">查询</el-button>
    </div>
    <el-table :data="items" v-loading="loading" empty-text="暂无证据">
      <el-table-column prop="id" label="ID" width="70" />
      <el-table-column prop="vulnerability_id" label="漏洞" width="90" />
      <el-table-column prop="kind" label="类型" width="120" />
      <el-table-column prop="source" label="来源" width="130" />
      <el-table-column prop="url" label="URL" show-overflow-tooltip />
      <el-table-column prop="parameter" label="参数" width="120" />
      <el-table-column label="操作" width="90"><template #default="{ row }"><el-button size="small" @click="view(row)">查看</el-button></template></el-table-column>
    </el-table>
    <el-pagination style="margin-top:16px;justify-content:flex-end" layout="total, prev, pager, next" :total="total" :page-size="pageSize" v-model:current-page="page" @current-change="load" />

    <el-dialog v-model="dialog" title="证据详情" width="70%" top="5vh">
      <div class="mono ev-box">
        <div><b>Request:</b></div><pre>{{ JSON.stringify(current.request_data, null, 2) }}</pre>
        <div><b>Response:</b></div><pre>{{ JSON.stringify(current.response_data, null, 2) }}</pre>
      </div>
    </el-dialog>
  </div>
</template>

<script setup lang="ts">
import { ref } from "vue";
import { evidenceApi } from "@/api";

const items = ref<any[]>([]);
const total = ref(0);
const page = ref(1);
const pageSize = 20;
const loading = ref(false);
const vulnId = ref("");
const taskId = ref("");
const dialog = ref(false);
const current = ref<any>({});

async function load() {
  loading.value = true;
  try {
    const { data } = await evidenceApi.list({ page: page.value, page_size: pageSize, vulnerability_id: vulnId.value || undefined, scan_task_id: taskId.value || undefined });
    items.value = data.items; total.value = data.total;
  } finally { loading.value = false; }
}
function view(r: any) { current.value = r; dialog.value = true; }
load();
</script>

<style scoped>
.ev-box { background: #0a0f1a; border: 1px solid #1f2d44; border-radius: 6px; padding: 10px; max-height: 65vh; overflow: auto; font-size: 12px; }
.ev-box pre { white-space: pre-wrap; word-break: break-all; }
</style>
