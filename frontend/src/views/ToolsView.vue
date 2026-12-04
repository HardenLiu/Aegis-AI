<template>
  <div class="page-container">
    <div class="page-header">
      <span class="page-title">扫描工具配置</span>
      <el-button type="primary" size="small" :loading="detectingAll" @click="detectAll">全部检测</el-button>
    </div>
    <el-table :data="items" v-loading="loading" empty-text="暂无工具">
      <el-table-column prop="name" label="工具" width="140" />
      <el-table-column prop="category" label="分类" width="120" />
      <el-table-column prop="description" label="说明" show-overflow-tooltip />
      <el-table-column label="安装状态" width="120"><template #default="{ row }"><el-tag size="small" :type="row.installed ? 'success' : 'danger'">{{ row.installed ? "已安装" : "未安装" }}</el-tag></template></el-table-column>
      <el-table-column prop="version" label="版本" width="140" />
      <el-table-column label="操作" width="220">
        <template #default="{ row }">
          <el-button size="small" @click="detect(row)">检测</el-button>
          <el-button size="small" @click="edit(row)">配置</el-button>
        </template>
      </el-table-column>
    </el-table>

    <el-dialog v-model="dialog" :title="`配置 ${form.name}`" width="480px">
      <el-form :model="form" label-width="90px">
        <el-form-item label="二进制路径"><el-input v-model="form.binary_path" /></el-form-item>
        <el-form-item label="启用"><el-switch v-model="form.enabled" /></el-form-item>
        <el-form-item label="说明"><el-input v-model="form.description" type="textarea" /></el-form-item>
      </el-form>
      <template #footer><el-button @click="dialog=false">取消</el-button><el-button type="primary" @click="submit">保存</el-button></template>
    </el-dialog>
  </div>
</template>

<script setup lang="ts">
import { ref, reactive, onMounted } from "vue";
import { ElMessage } from "element-plus";
import { toolApi } from "@/api";

const items = ref<any[]>([]);
const loading = ref(false);
const detectingAll = ref(false);
const dialog = ref(false);
const form = reactive<any>({ name: "", binary_path: "", enabled: true, description: "" });

async function load() {
  loading.value = true;
  try { items.value = (await toolApi.list()).data; } finally { loading.value = false; }
}
async function detect(r: any) {
  const res = await toolApi.detect(r.name);
  if (res.data.installed) ElMessage.success(`已安装，版本 ${res.data.version}`);
  else ElMessage.warning("未安装（工具不可用，扫描将使用内置实现或明确报告缺失）");
  load();
}
async function detectAll() {
  detectingAll.value = true;
  try {
    const res = await toolApi.detectAll();
    const installed = res.data.filter((x: any) => x.installed).length;
    ElMessage.success(`检测完成：${installed}/${res.data.length} 个工具可用`);
    load();
  } finally { detectingAll.value = false; }
}
function edit(r: any) { Object.assign(form, { name: r.name, binary_path: r.binary_path, enabled: r.enabled, description: r.description }); dialog.value = true; }
async function submit() {
  await toolApi.update(form.name, { binary_path: form.binary_path, enabled: form.enabled, description: form.description });
  ElMessage.success("已保存");
  dialog.value = false;
  load();
}
onMounted(async () => {
  await load();
  // 首次进入且从未检测过时，自动在 Worker 环境触发一次全量检测。
  if (items.value.length && !items.value.some((x) => x.installed)) await detectAll();
});
</script>
