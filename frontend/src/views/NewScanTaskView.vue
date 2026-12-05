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
          <el-select v-model="form.target_assets" multiple filterable placeholder="从已有资产中选择（可留空）" style="width:100%">
            <el-option v-for="a in assets" :key="a.id" :label="`${a.asset_type}: ${a.value}`" :value="a.id" />
          </el-select>
          <div class="field-hint">也可直接输入域名 / IP / CIDR / URL，回车加入目标；直接输入的目标会自动加入本项目资产。</div>
          <div class="target-input">
            <el-input
              v-model="targetDraft"
              placeholder="直接输入目标，如 example.com、10.0.0.5、10.0.0.0/24"
              clearable
              @keyup.enter="addTarget"
              @blur="addTarget"
            />
            <el-button @click="addTarget">加入</el-button>
          </div>
          <div v-if="targetError" class="target-error">{{ targetError }}</div>
          <div v-if="form.targets.length" class="target-tags">
            <el-tag v-for="t in form.targets" :key="t" closable type="success" @close="removeTarget(t)">{{ t }}</el-tag>
          </div>
        </el-form-item>
        <el-form-item label="测试授权">
          <div class="auth-block">
            <el-checkbox v-model="form.authorization.confirmed">
              我确认对上述目标拥有书面测试授权，允许进行主动漏洞检测
            </el-checkbox>
            <div class="field-hint">
              未确认时仅执行被动检测（指纹、信息泄露等），SQL 注入、命令注入等主动验证会被跳过，
              因为系统只对已授权资产发起主动请求。确认后会为本次目标写入授权记录并计入审计日志。
            </div>
            <el-input
              v-if="form.authorization.confirmed"
              v-model="form.authorization.authorized_by"
              placeholder="授权确认人（留空则使用当前登录账号）"
              style="max-width:360px"
            />
            <el-input
              v-if="form.authorization.confirmed"
              v-model="form.authorization.scope"
              placeholder="授权范围说明，如：某公司生产环境 Web 资产，2026 Q1 渗透测试"
              style="max-width:560px;margin-top:8px"
            />
          </div>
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
const targetDraft = ref("");
const targetError = ref("");
const form = reactive({
  project_id: null as number | null,
  name: "",
  mode: "balanced",
  target_assets: [] as number[],
  targets: [] as string[],
  authorization: { confirmed: false, authorized_by: "", scope: "" },
});

// Mirrors backend classify_target so invalid input is rejected before a round
// trip; the backend stays authoritative and re-validates.
const HOSTNAME = /^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))*$/;

function normalizeTarget(raw: string): string {
  const value = raw.trim();
  if (!value) throw new Error("目标不能为空");
  if (value.includes("://")) {
    let url: URL;
    try {
      url = new URL(value);
    } catch {
      throw new Error(`无效的 URL: ${value}`);
    }
    if (!["http:", "https:"].includes(url.protocol) || !url.hostname) {
      throw new Error(`无效的 URL: ${value}`);
    }
    return value;
  }
  if (/[\s/?#]/.test(value)) {
    throw new Error(`无效的目标: ${value}`);
  }
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(value) || value.includes(":")) {
    return value;
  }
  const host = value.toLowerCase().replace(/\.$/, "");
  if (!HOSTNAME.test(host)) throw new Error(`无效的域名或 IP: ${value}`);
  return host;
}

function addTarget() {
  targetError.value = "";
  const raw = targetDraft.value.trim();
  if (!raw) return;
  // Support pasting several targets separated by newlines, commas or
  // semicolons. Splitting on spaces is deliberately avoided: a typo like
  // "not a domain" would become three "valid" single-label hostnames instead
  // of being rejected.
  const parts = raw.split(/[,;\n]+/).map((p) => p.trim()).filter(Boolean);
  const rejected: string[] = [];
  for (const part of parts) {
    try {
      const value = normalizeTarget(part);
      if (!form.targets.includes(value)) form.targets.push(value);
    } catch {
      rejected.push(part);
    }
  }
  targetDraft.value = rejected.join(" ");
  if (rejected.length) {
    targetError.value = `无法识别: ${rejected.join(", ")}`;
  }
}

function removeTarget(t: string) {
  form.targets = form.targets.filter((x) => x !== t);
}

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
    await taskApi.create({ ...form });
    ElMessage.success("任务已创建");
    router.push("/scan-center");
  } catch (e: any) {
    const detail = e?.response?.data?.detail;
    ElMessage.error(typeof detail === "string" ? detail : "创建任务失败，请检查目标与项目");
  } finally { submitting.value = false; }
}

onMounted(loadProjects);
</script>

<style scoped>
.auth-block {
  display: flex;
  flex-direction: column;
  gap: 4px;
  width: 100%;
}
.field-hint {
  width: 100%;
  margin: 6px 0 8px;
  font-size: 12px;
  line-height: 1.5;
  color: var(--el-text-color-secondary);
}
.target-input {
  display: flex;
  gap: 8px;
  width: 100%;
}
.target-error {
  width: 100%;
  margin-top: 6px;
  font-size: 12px;
  color: var(--el-color-danger);
}
.target-tags {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  width: 100%;
  margin-top: 10px;
}
</style>
