<template>
  <div class="page-container">
    <div class="page-header"><span class="page-title">AI 分析中心</span></div>

    <el-card style="margin-bottom:16px">
      <template #header>知识库检索</template>
      <div class="toolbar">
        <el-input v-model="q" placeholder="输入漏洞关键词，如 SQL 注入" style="width:320px" @keyup.enter="searchKb" />
        <el-button type="primary" @click="searchKb">检索</el-button>
      </div>
      <el-table :data="kbResults" empty-text="输入关键词进行检索">
        <el-table-column prop="title" label="标题" />
        <el-table-column prop="category" label="分类" width="140" />
        <el-table-column prop="content" label="内容" show-overflow-tooltip />
        <el-table-column prop="score" label="相似度" width="100" />
      </el-table>
    </el-card>

    <el-card>
      <template #header>Agent 分析运行记录</template>
      <el-table :data="runs" v-loading="loading" empty-text="暂无分析记录">
        <el-table-column prop="id" label="ID" width="70" />
        <el-table-column prop="agent_name" label="Agent" width="160" />
        <el-table-column prop="status" label="状态" width="110"><template #default="{ row }"><el-tag size="small">{{ row.status }}</el-tag></template></el-table-column>
        <el-table-column label="输出" show-overflow-tooltip><template #default="{ row }">{{ JSON.stringify(row.output_payload) }}</template></el-table-column>
        <el-table-column label="时间" width="180"><template #default="{ row }">{{ fmtTime(row.started_at) }}</template></el-table-column>
        <el-table-column label="消息" width="90"><template #default="{ row }"><el-button size="small" @click="viewMessages(row)">查看</el-button></template></el-table-column>
      </el-table>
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
import { agentApi, knowledgeApi } from "@/api";
import { fmtTime } from "@/utils/format";

const q = ref("");
const kbResults = ref<any[]>([]);
const runs = ref<any[]>([]);
const loading = ref(false);
const msgDialog = ref(false);
const messages = ref<any[]>([]);

async function searchKb() {
  if (!q.value) return;
  kbResults.value = (await knowledgeApi.search(q.value)).data;
}
async function loadRuns() {
  loading.value = true;
  try {
    runs.value = (await agentApi.runs({ agent_name: "analysis-agent", page_size: 50 })).data.items;
  } finally { loading.value = false; }
}
async function viewMessages(r: any) {
  messages.value = (await agentApi.messages(r.id)).data;
  msgDialog.value = true;
}
onMounted(loadRuns);
</script>
