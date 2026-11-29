<template>
  <div class="page-container">
    <div class="page-header">
      <span class="page-title">项目</span>
      <el-button type="primary" @click="openCreate">新建项目</el-button>
    </div>
    <div class="toolbar">
      <el-input v-model="search" placeholder="搜索名称/代号" clearable style="width:260px" @change="load" />
      <el-button @click="load">查询</el-button>
    </div>
    <el-table :data="items" v-loading="loading" empty-text="暂无项目" @row-click="(r: any) => $router.push(`/projects/${r.id}`)" style="cursor:pointer">
      <el-table-column prop="id" label="ID" width="70" />
      <el-table-column prop="name" label="名称" />
      <el-table-column prop="code" label="代号" />
      <el-table-column prop="description" label="描述" show-overflow-tooltip />
      <el-table-column prop="status" label="状态" width="100" />
      <el-table-column label="创建时间" width="180"><template #default="{ row }">{{ fmtTime(row.created_at) }}</template></el-table-column>
    </el-table>
    <el-pagination style="margin-top:16px;justify-content:flex-end" layout="total, prev, pager, next" :total="total" :page-size="pageSize" v-model:current-page="page" @current-change="load" />

    <el-dialog v-model="dialog" title="新建项目" width="480px">
      <el-form :model="form" label-width="80px">
        <el-form-item label="名称"><el-input v-model="form.name" /></el-form-item>
        <el-form-item label="代号"><el-input v-model="form.code" placeholder="留空自动生成" /></el-form-item>
        <el-form-item label="描述"><el-input v-model="form.description" type="textarea" /></el-form-item>
      </el-form>
      <template #footer><el-button @click="dialog=false">取消</el-button><el-button type="primary" @click="submit">创建</el-button></template>
    </el-dialog>
  </div>
</template>

<script setup lang="ts">
import { ref, reactive } from "vue";
import { ElMessage } from "element-plus";
import { projectApi } from "@/api";
import { fmtTime } from "@/utils/format";

const items = ref<any[]>([]);
const total = ref(0);
const page = ref(1);
const pageSize = 20;
const search = ref("");
const loading = ref(false);
const dialog = ref(false);
const form = reactive({ name: "", code: "", description: "" });

async function load() {
  loading.value = true;
  try {
    const { data } = await projectApi.list({ page: page.value, page_size: pageSize, search: search.value || undefined });
    items.value = data.items; total.value = data.total;
  } finally { loading.value = false; }
}
function openCreate() { dialog.value = true; form.name = ""; form.code = ""; form.description = ""; }
async function submit() {
  await projectApi.create(form);
  ElMessage.success("已创建");
  dialog.value = false;
  load();
}
load();
</script>
