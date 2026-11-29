<template>
  <div class="page-container">
    <div class="page-header">
      <span class="page-title">资产管理</span>
      <el-button type="primary" @click="openCreate">录入资产</el-button>
    </div>
    <div class="toolbar">
      <el-select v-model="projectId" placeholder="选择项目" clearable filterable style="width:220px" @change="load">
        <el-option v-for="p in projects" :key="p.id" :label="p.name" :value="p.id" />
      </el-select>
      <el-select v-model="assetType" placeholder="资产类型" clearable style="width:140px" @change="load">
        <el-option v-for="(v, k) in assetTypeLabel" :key="k" :label="v" :value="k" />
      </el-select>
      <el-input v-model="search" placeholder="搜索" clearable style="width:220px" @change="load" />
      <el-button @click="load">查询</el-button>
    </div>
    <el-table :data="items" v-loading="loading" empty-text="暂无资产，请先选择项目并录入" @row-click="(r: any) => $router.push(`/assets/${r.id}`)" style="cursor:pointer">
      <el-table-column prop="id" label="ID" width="70" />
      <el-table-column label="类型" width="100"><template #default="{ row }">{{ assetTypeLabel[row.asset_type] || row.asset_type }}</template></el-table-column>
      <el-table-column prop="value" label="值" show-overflow-tooltip />
      <el-table-column prop="source" label="来源" width="100" />
      <el-table-column prop="status" label="状态" width="100" />
      <el-table-column label="最后发现" width="180"><template #default="{ row }">{{ fmtTime(row.last_seen) }}</template></el-table-column>
    </el-table>
    <el-pagination style="margin-top:16px;justify-content:flex-end" layout="total, prev, pager, next" :total="total" :page-size="pageSize" v-model:current-page="page" @current-change="load" />

    <el-dialog v-model="dialog" title="录入资产" width="480px">
      <el-form :model="form" label-width="80px">
        <el-form-item label="类型"><el-select v-model="form.asset_type" style="width:100%"><el-option v-for="(v,k) in assetTypeLabel" :key="k" :label="v" :value="k" /></el-select></el-form-item>
        <el-form-item label="值"><el-input v-model="form.value" placeholder="如 example.com / 1.2.3.4 / https://..." /></el-form-item>
        <el-form-item label="标签"><el-input v-model="tagStr" placeholder="逗号分隔" /></el-form-item>
      </el-form>
      <template #footer><el-button @click="dialog=false">取消</el-button><el-button type="primary" @click="submit">保存</el-button></template>
    </el-dialog>
  </div>
</template>

<script setup lang="ts">
import { ref, reactive, onMounted } from "vue";
import { ElMessage } from "element-plus";
import { projectApi, assetApi } from "@/api";
import { assetTypeLabel, fmtTime } from "@/utils/format";

const projects = ref<any[]>([]);
const projectId = ref<number | null>(null);
const assetType = ref("");
const search = ref("");
const items = ref<any[]>([]);
const total = ref(0);
const page = ref(1);
const pageSize = 20;
const loading = ref(false);
const dialog = ref(false);
const tagStr = ref("");
const form = reactive({ asset_type: "domain", value: "" });

async function loadProjects() {
  const { data } = await projectApi.list({ page: 1, page_size: 100 });
  projects.value = data.items;
  const q = new URLSearchParams(location.search).get("project_id");
  if (q) { projectId.value = Number(q); }
}

async function load() {
  if (!projectId.value) { items.value = []; total.value = 0; return; }
  loading.value = true;
  try {
    const { data } = await assetApi.list(projectId.value, { page: page.value, page_size: pageSize, search: search.value || undefined, asset_type: assetType.value || undefined });
    items.value = data.items; total.value = data.total;
  } finally { loading.value = false; }
}
function openCreate() { if (!projectId.value) { ElMessage.warning("请先选择项目"); return; } dialog.value = true; form.value = ""; tagStr.value = ""; }
async function submit() {
  await assetApi.create(projectId.value!, { ...form, tags: tagStr.value.split(",").map(s => s.trim()).filter(Boolean) });
  ElMessage.success("已保存");
  dialog.value = false;
  load();
}
onMounted(async () => { await loadProjects(); await load(); });
</script>
