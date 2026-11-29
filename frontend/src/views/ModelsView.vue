<template>
  <div class="page-container">
    <div class="page-header">
      <span class="page-title">模型配置</span>
      <el-button type="primary" @click="openCreate">新增模型</el-button>
    </div>
    <el-table :data="items" v-loading="loading" empty-text="暂无模型">
      <el-table-column prop="name" label="名称" width="160" />
      <el-table-column prop="provider" label="提供商" width="150" />
      <el-table-column prop="model_name" label="模型" width="180" />
      <el-table-column prop="base_url" label="Base URL" show-overflow-tooltip />
      <el-table-column label="默认" width="80"><template #default="{ row }"><el-tag v-if="row.is_default" size="small" type="success">默认</el-tag></template></el-table-column>
      <el-table-column label="API Key" width="100"><template #default="{ row }"><el-tag size="small" :type="row.has_api_key ? 'success' : 'info'">{{ row.has_api_key ? "已配置" : "未配置" }}</el-tag></template></el-table-column>
      <el-table-column label="操作" width="220">
        <template #default="{ row }">
          <el-button size="small" @click="test(row)">测试</el-button>
          <el-button size="small" @click="edit(row)">编辑</el-button>
          <el-button size="small" type="danger" @click="remove(row)">删除</el-button>
        </template>
      </el-table-column>
    </el-table>

    <el-dialog v-model="dialog" :title="form.id ? '编辑模型' : '新增模型'" width="520px">
      <el-form :model="form" label-width="100px">
        <el-form-item label="名称"><el-input v-model="form.name" /></el-form-item>
        <el-form-item label="提供商"><el-input v-model="form.provider" /></el-form-item>
        <el-form-item label="Base URL"><el-input v-model="form.base_url" placeholder="https://api.deepseek.com/v1" /></el-form-item>
        <el-form-item label="API Key"><el-input v-model="form.api_key" type="password" show-password placeholder="留空表示不修改" /></el-form-item>
        <el-form-item label="模型名"><el-input v-model="form.model_name" placeholder="deepseek-chat" /></el-form-item>
        <el-form-item label="设为默认"><el-switch v-model="form.is_default" /></el-form-item>
      </el-form>
      <template #footer><el-button @click="dialog=false">取消</el-button><el-button type="primary" @click="submit">保存</el-button></template>
    </el-dialog>
  </div>
</template>

<script setup lang="ts">
import { ref, reactive, onMounted } from "vue";
import { ElMessage } from "element-plus";
import { modelApi } from "@/api";

const items = ref<any[]>([]);
const loading = ref(false);
const dialog = ref(false);
const form = reactive<any>({ id: null, name: "", provider: "openai-compatible", base_url: "", api_key: "", model_name: "", is_default: false });

async function load() {
  loading.value = true;
  try { items.value = (await modelApi.list()).data; } finally { loading.value = false; }
}
function openCreate() { Object.assign(form, { id: null, name: "", provider: "openai-compatible", base_url: "", api_key: "", model_name: "", is_default: false }); dialog.value = true; }
function edit(r: any) { Object.assign(form, { id: r.id, name: r.name, provider: r.provider, base_url: r.base_url, api_key: "", model_name: r.model_name, is_default: r.is_default }); dialog.value = true; }
async function submit() {
  const payload: any = { provider: form.provider, base_url: form.base_url, model_name: form.model_name, is_default: form.is_default };
  if (form.api_key) payload.api_key = form.api_key;
  if (form.id) await modelApi.update(form.id, payload);
  else await modelApi.create({ ...payload, name: form.name });
  ElMessage.success("已保存");
  dialog.value = false;
  load();
}
async function test(r: any) {
  const res = await modelApi.test(r.id);
  if (res.data.ok) ElMessage.success(`调用成功: ${res.data.reply}`);
  else ElMessage.error(`调用失败: ${res.data.error}`);
}
async function remove(r: any) { await modelApi.remove(r.id); ElMessage.success("已删除"); load(); }
onMounted(load);
</script>
