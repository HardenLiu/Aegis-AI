<template>
  <div class="page-container" v-loading="loading">
    <el-page-header @back="$router.push('/scan-center')" content="新建扫描任务" style="margin-bottom:16px" />
    <el-card style="max-width:720px">
      <el-form :model="form" label-width="100px">
        <el-form-item label="项目" required>
          <el-select v-model="form.project_id" placeholder="选择项目" style="width:100%" @change="loadAssets">
            <el-option v-for="p in projects" :key="p.id" :label="p.name" :value="p.id" />
          </el-select>
        </el-form-item>
        <el-form-item label="任务名称"><el-input v-model="form.name" placeholder="如：目标授权扫描" /></el-form-item>
        <el-form-item label="扫描模式">
          <el-radio-group v-model="form.mode">
            <el-radio-button value="passive">被动</el-radio-button>
            <el-radio-button value="balanced">标准</el-radio-button>
            <el-radio-button value="deep">深度</el-radio-button>
            <el-radio-button value="research">研究</el-radio-button>
          </el-radio-group>
        </el-form-item>
        <el-form-item label="目标资产">
          <el-select v-model="form.target_assets" multiple filterable placeholder="选择要扫描的资产（留空=全部）" style="width:100%">
            <el-option v-for="a in assets" :key="a.id" :label="`${a.asset_type}: ${a.value}`" :value="a.id" />
          </el-select>
        </el-form-item>
        <el-form-item>
          <el-button type="primary" :loading="submitting" @click="submit">创建任务</el-button>
        </el-form-item>
      </el-form>
    </el-card>
  </div>
</template>

<script setup lang="ts">
import { ref, reactive, onMounted } from "vue";
import { useRoute, useRouter } from "vue-router";
import { ElMessage } from "element-plus";
import { projectApi, assetApi, taskApi } from "@/api";

const route = useRoute();
const router = useRouter();
const loading = ref(false);
const submitting = ref(false);
const projects = ref<any[]>([]);
const assets = ref<any[]>([]);
const form = reactive({ project_id: null as number | null, name: "", mode: "balanced", target_assets: [] as number[] });

async function loadProjects() {
  loading.value = true;
  try {
    const { data } = await projectApi.list({ page: 1, page_size: 100 });
    projects.value = data.items;
    const pid = route.query.project_id;
    if (pid) { form.project_id = Number(pid); await loadAssets(); }
  } finally { loading.value = false; }
}

async function loadAssets() {
  if (!form.project_id) return;
  const { data } = await assetApi.list(form.project_id, { page: 1, page_size: 100 });
  assets.value = data.items;
}

async function submit() {
  if (!form.project_id) { ElMessage.warning("请选择项目"); return; }
  submitting.value = true;
  try {
    const { data } = await taskApi.create({ ...form });
    ElMessage.success("任务已创建");
    router.push("/scan-center");
  } finally { submitting.value = false; }
}

onMounted(loadProjects);
</script>
