<template>
  <div class="page-container">
    <div class="page-header">
      <span class="page-title">扫描中心</span>
      <el-button type="primary" @click="$router.push('/scan/new')">新建扫描</el-button>
    </div>
    <div class="toolbar">
      <el-select v-model="filterStatus" placeholder="状态" clearable style="width:140px" @change="load">
        <el-option v-for="(v, k) in statusMap" :key="k" :label="v" :value="k" />
      </el-select>
      <el-button @click="load">刷新</el-button>
    </div>
    <el-table :data="items" v-loading="loading" empty-text="暂无任务" @row-click="(r: any) => selectTask(r)" style="cursor:pointer">
      <el-table-column prop="id" label="ID" width="70" />
      <el-table-column prop="name" label="名称" />
      <el-table-column label="模式" width="90"><template #default="{ row }">{{ row.mode }}</template></el-table-column>
      <el-table-column label="状态" width="100"><template #default="{ row }"><el-tag size="small" :type="statusType(row.status)">{{ statusMap[row.status] || row.status }}</el-tag></template></el-table-column>
      <el-table-column label="进度" width="140"><template #default="{ row }"><el-progress :percentage="Math.round(row.progress)" :stroke-width="8" /></template></el-table-column>
      <el-table-column label="操作" width="280">
        <template #default="{ row }">
          <el-button v-if="['pending','failed','paused'].includes(row.status)" size="small" type="primary" @click.stop="start(row)">启动</el-button>
          <el-button v-if="row.status==='running'" size="small" @click.stop="pause(row)">暂停</el-button>
          <el-button v-if="row.status==='paused'" size="small" @click.stop="resume(row)">恢复</el-button>
          <el-button v-if="!['completed','cancelled'].includes(row.status)" size="small" type="danger" @click.stop="cancel(row)">取消</el-button>
        </template>
      </el-table-column>
    </el-table>
    <el-pagination style="margin-top:16px;justify-content:flex-end" layout="total, prev, pager, next" :total="total" :page-size="pageSize" v-model:current-page="page" @current-change="load" />

    <el-drawer v-model="monitorOpen" title="实时监控" size="480px">
      <div v-if="current">
        <div class="mono">任务 #{{ current.id }} {{ current.name }}</div>
        <el-progress :percentage="Math.round(current.progress)" style="margin:12px 0" />
        <div class="log-box mono" ref="logRef">
          <div v-for="(l, i) in logs" :key="i" class="log-line">{{ l }}</div>
        </div>
      </div>
    </el-drawer>
  </div>
</template>

<script setup lang="ts">
import { ref, onMounted, onUnmounted } from "vue";
import { ElMessage } from "element-plus";
import { taskApi } from "@/api";

const statusMap: Record<string, string> = { pending: "待处理", queued: "排队中", running: "运行中", paused: "已暂停", completed: "已完成", failed: "失败", cancelled: "已取消" };
const items = ref<any[]>([]);
const total = ref(0);
const page = ref(1);
const pageSize = 20;
const filterStatus = ref("");
const loading = ref(false);
const monitorOpen = ref(false);
const current = ref<any>(null);
const logs = ref<string[]>([]);
let ws: WebSocket | null = null;
let timer: any = null;

function statusType(s: string) {
  return s === "completed" ? "success" : s === "failed" ? "danger" : s === "running" ? "primary" : s === "cancelled" ? "info" : "warning";
}

async function load() {
  loading.value = true;
  try {
    const { data } = await taskApi.list({ page: page.value, page_size: pageSize, status: filterStatus.value || undefined });
    items.value = data.items; total.value = data.total;
  } finally { loading.value = false; }
}

async function start(r: any) { await taskApi.start(r.id); ElMessage.success("已启动"); load(); }
async function pause(r: any) { await taskApi.pause(r.id); ElMessage.success("已暂停"); load(); }
async function resume(r: any) { await taskApi.resume(r.id); ElMessage.success("已恢复"); load(); }
async function cancel(r: any) { await taskApi.cancel(r.id); ElMessage.success("已取消"); load(); }

function selectTask(r: any) {
  current.value = r;
  logs.value = [];
  monitorOpen.value = true;
  connectWs(r.id);
}

function connectWs(taskId: number) {
  if (ws) ws.close();
  const proto = location.protocol === "https:" ? "wss" : "ws";
  ws = new WebSocket(`${proto}://${location.host}/api/v1/ws/tasks/${taskId}`);
  ws.onmessage = (e) => {
    const msg = JSON.parse(e.data);
    const stage = msg.stage || msg.event || "";
    logs.value.push(`[${new Date().toLocaleTimeString()}] ${stage}${msg.progress != null ? " " + msg.progress + "%" : ""} ${msg.error || ""}`);
    if (msg.status) { current.value = { ...current.value, status: msg.status, progress: msg.progress ?? current.value.progress }; }
    if (msg.status === "completed" || msg.status === "failed" || msg.status === "cancelled") { load(); }
  };
  ws.onerror = () => { logs.value.push("WebSocket 连接失败"); };
}

onMounted(() => { load(); timer = setInterval(() => { if (!monitorOpen.value) load(); }, 5000); });
onUnmounted(() => { clearInterval(timer); if (ws) ws.close(); });
</script>

<style scoped>
.log-box { background: #0a0f1a; border: 1px solid #1f2d44; border-radius: 6px; height: 60vh; overflow-y: auto; padding: 10px; }
.log-line { color: #a5f3fc; font-size: 12px; line-height: 1.6; }
</style>
