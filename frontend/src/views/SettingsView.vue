<template>
  <div class="page-container">
    <div class="page-header"><span class="page-title">系统设置</span></div>
    <el-card style="margin-bottom:16px">
      <template #header>应用信息</template>
      <el-descriptions :column="2" border>
        <el-descriptions-item label="名称">{{ info.app?.name }}</el-descriptions-item>
        <el-descriptions-item label="版本">{{ info.app?.version }}</el-descriptions-item>
        <el-descriptions-item label="环境">{{ info.app?.environment }}</el-descriptions-item>
        <el-descriptions-item label="AI 已配置">{{ info.ai_configured ? "是" : "否" }}</el-descriptions-item>
      </el-descriptions>
    </el-card>
    <el-card style="margin-bottom:16px">
      <template #header>扫描器配置</template>
      <el-descriptions :column="2" border>
        <el-descriptions-item label="最大并发">{{ info.scanner?.max_concurrency }}</el-descriptions-item>
        <el-descriptions-item label="默认超时">{{ info.scanner?.default_timeout }}s</el-descriptions-item>
        <el-descriptions-item label="速率限制">{{ info.scanner?.rate_limit_rps }} req/s</el-descriptions-item>
        <el-descriptions-item label="OOB 回调">{{ info.scanner?.oob_callback_base_url || "未配置" }}</el-descriptions-item>
      </el-descriptions>
    </el-card>
    <el-card>
      <template #header>自定义设置</template>
      <div class="toolbar">
        <el-input v-model="key" placeholder="键" style="width:200px" />
        <el-input v-model="value" placeholder="值" style="width:260px" />
        <el-button type="primary" @click="save">保存</el-button>
      </div>
      <el-table :data="customList" empty-text="暂无自定义设置">
        <el-table-column prop="key" label="键" />
        <el-table-column prop="value" label="值" />
      </el-table>
    </el-card>
  </div>
</template>

<script setup lang="ts">
import { ref, computed, onMounted } from "vue";
import { ElMessage } from "element-plus";
import { settingsApi } from "@/api";

const info = ref<any>({});
const key = ref("");
const value = ref("");
const customList = computed(() => Object.entries(info.value.custom || {}).map(([k, v]) => ({ key: k, value: v })));

async function load() { info.value = (await settingsApi.get()).data; }
async function save() {
  if (!key.value) { ElMessage.warning("请输入键"); return; }
  await settingsApi.set(key.value, value.value);
  ElMessage.success("已保存");
  load();
}
onMounted(load);
</script>
