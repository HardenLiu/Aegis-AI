<template>
  <div class="page-container">
    <div class="page-header">
      <span class="page-title">报告中心</span>
      <el-button type="primary" @click="openCreate">生成报告</el-button>
    </div>
    <el-table :data="items" v-loading="loading" empty-text="暂无报告">
      <el-table-column prop="id" label="ID" width="70" />
      <el-table-column prop="title" label="标题" show-overflow-tooltip />
      <el-table-column prop="format" label="格式" width="90" />
      <el-table-column prop="status" label="状态" width="100" />
      <el-table-column label="漏洞数" width="90"><template #default="{ row }">{{ row.summary?.total || 0 }}</template></el-table-column>
      <el-table-column label="生成时间" width="180"><template #default="{ row }">{{ fmtTime(row.created_at) }}</template></el-table-column>
      <el-table-column label="操作" width="160">
        <template #default="{ row }">
          <el-button size="small" @click="view(row)">查看</el-button>
          <el-button size="small" type="primary" @click="exportReport(row, 'markdown')">导出 MD</el-button>
          <el-button size="small" @click="exportReport(row, 'json')">JSON</el-button>
          <el-button size="small" type="danger" @click="remove(row)">删除</el-button>
        </template>
      </el-table-column>
    </el-table>
    <el-pagination style="margin-top:16px;justify-content:flex-end" layout="total, prev, pager, next" :total="total" :page-size="pageSize" v-model:current-page="page" @current-change="load" />

    <el-dialog v-model="dialog" title="生成报告" width="480px">
      <el-form :model="form" label-width="80px">
        <el-form-item label="项目"><el-select v-model="form.project_id" style="width:100%"><el-option v-for="p in projects" :key="p.id" :label="p.name" :value="p.id" /></el-select></el-form-item>
        <el-form-item label="标题"><el-input v-model="form.title" /></el-form-item>
        <el-form-item label="格式"><el-radio-group v-model="form.format"><el-radio-button value="html">HTML</el-radio-button><el-radio-button value="markdown">Markdown</el-radio-button></el-radio-group></el-form-item>
      </el-form>
      <template #footer><el-button @click="dialog=false">取消</el-button><el-button type="primary" @click="submit">生成</el-button></template>
    </el-dialog>

    <el-dialog v-model="viewDialog" :title="viewReport.title || '报告'" width="80%" top="5vh">
      <div class="report-body" v-html="viewReport.content"></div>
    </el-dialog>
  </div>
</template>

<script setup lang="ts">
import { ref, reactive, onMounted } from "vue";
import { ElMessage } from "element-plus";
import { projectApi, reportApi } from "@/api";
import { fmtTime } from "@/utils/format";

const items = ref<any[]>([]);
const total = ref(0);
const page = ref(1);
const pageSize = 20;
const loading = ref(false);
const dialog = ref(false);
const viewDialog = ref(false);
const viewReport = ref<any>({});
const projects = ref<any[]>([]);
const form = reactive({ project_id: null as number | null, title: "", format: "html" });

async function load() {
  loading.value = true;
  try {
    const { data } = await reportApi.list({ page: page.value, page_size: pageSize });
    items.value = data.items; total.value = data.total;
  } finally { loading.value = false; }
}
async function openCreate() { dialog.value = true; }
async function submit() {
  if (!form.project_id) { ElMessage.warning("请选择项目"); return; }
  await reportApi.create(form);
  ElMessage.success("报告已生成");
  dialog.value = false;
  load();
}
function view(r: any) { viewReport.value = r; viewDialog.value = true; }
async function exportReport(r: any, fmt: string) {
  const { data } = await reportApi.export(r.id, fmt);
  if (fmt === "json") {
    download(JSON.stringify(data, null, 2), `report-${r.id}.json`, "application/json");
  } else {
    download(data.content, `report-${r.id}.md`, "text/markdown");
  }
}
function download(text: string, name: string, type: string) {
  const blob = new Blob([text], { type });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url; a.download = name; a.click();
  URL.revokeObjectURL(url);
}
async function remove(r: any) {
  await reportApi.remove(r.id);
  ElMessage.success("已删除");
  load();
}
onMounted(async () => {
  const { data } = await projectApi.list({ page: 1, page_size: 100 });
  projects.value = data.items;
  load();
});
</script>

<style scoped>
.report-body { background: #fff; color: #111; padding: 20px; border-radius: 6px; max-height: 70vh; overflow: auto; }
</style>
