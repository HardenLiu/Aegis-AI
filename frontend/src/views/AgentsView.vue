<template>
  <div class="page-container">
    <div class="page-header"><span class="page-title">Agent 运行监控</span></div>
    <div class="stat-grid">
      <el-card v-for="a in catalog" :key="a.name" class="agent-card">
        <div class="agent-name">{{ a.name }}</div>
        <div class="text-dim">{{ a.role }}</div>
      </el-card>
    </div>
    <el-card style="margin-top:16px">
      <template #header>运行记录</template>
      <div class="toolbar">
        <el-select v-model="agentName" placeholder="Agent" clearable style="width:180px" @change="load">
          <el-option v-for="a in catalog" :key="a.name" :label="a.name" :value="a.name" />
        </el-select>
        <el-button @click="load">刷新</el-button>
      </div>
      <el-table :data="runs" v-loading="loading" empty-text="暂无运行记录">
        <el-table-column prop="id" label="ID" width="70" />
        <el-table-column prop="agent_name" label="Agent" width="160" />
        <el-table-column prop="scan_task_id" label="任务" width="90" />
        <el-table-column label="状态" width="110"><template #default="{ row }"><el-tag size="small" :type="row.status==='succeeded'?'success':row.status==='failed'?'danger':'warning'">{{ row.status }}</el-tag></template></el-table-column>
        <el-table-column prop="attempts" label="尝试" width="70" />
        <el-table-column prop="error_message" label="错误" show-overflow-tooltip />
        <el-table-column label="消息" width="90"><template #default="{ row }"><el-button size="small" @click="viewMessages(row)">查看</el-button></template></el-table-column>
      </el-table>
      <el-pagination style="margin-top:16px;justify-content:flex-end" layout="total, prev, pager, next" :total="total" :page-size="pageSize" v-model:current-page="page" @current-change="load" />
    </el-card>

    <el-dialog v-model="msgDialog" title="Agent 消息" width="640px">
      <el-timeline>
        <el-timeline-item v-for="m in messages" :key="m.id" :timestamp="fmtTime(m.created_at)" placement="top">
          <b>{{ m.sender }}</b> → {{ m.recipient }} <span class="text-dim">({{ m.message_type }})</span>
          <div class="mono" style="margin-top:4px">{{ m.text || JSON.stringify(m.content) }}</div>
        </el-timeline-item>
      </el-timeline>
    </el-dialog>
  </div>
</template>

<script setup lang="ts">
import { ref, onMounted } from "vue";
import { agentApi } from "@/api";
import { fmtTime } from "@/utils/format";

const catalog = ref<any[]>([]);
const runs = ref<any[]>([]);
const total = ref(0);
const page = ref(1);
const pageSize = 20;
const agentName = ref("");
const loading = ref(false);
const msgDialog = ref(false);
const messages = ref<any[]>([]);

async function load() {
  loading.value = true;
  try {
    const { data } = await agentApi.runs({ page: page.value, page_size: pageSize, agent_name: agentName.value || undefined });
    runs.value = data.items; total.value = data.total;
  } finally { loading.value = false; }
}
async function viewMessages(r: any) {
  messages.value = (await agentApi.messages(r.id)).data;
  msgDialog.value = true;
}
onMounted(async () => {
  catalog.value = (await agentApi.catalog()).data;
  load();
});
</script>

<style scoped>
.stat-grid { display: grid; grid-template-columns: repeat(3, 1fr); gap: 16px; margin-bottom: 16px; }
.agent-name { font-weight: 700; color: #2dd4bf; }
</style>
