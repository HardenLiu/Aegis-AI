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

    <el-card style="margin-top:16px">
      <template #header>
        <div style="display:flex;justify-content:space-between;align-items:center">
          <span>扫描策略（授权范围 · 排除规则 · 预算 · 风险门禁）</span>
          <el-button size="small" type="primary" @click="openPolicy">新建策略</el-button>
        </div>
      </template>
      <el-table :data="policies" v-loading="policyLoading" empty-text="暂无扫描策略">
        <el-table-column prop="id" label="ID" width="70" />
        <el-table-column prop="name" label="名称" show-overflow-tooltip />
        <el-table-column prop="mode" label="模式" width="100" />
        <el-table-column label="排除规则" width="90"><template #default="{ row }">{{ (row.exclusions || []).length }}</template></el-table-column>
        <el-table-column label="预算(轮/请求)" width="130"><template #default="{ row }">{{ row.budget?.max_rounds ?? "-" }} / {{ row.budget?.max_requests ?? "-" }}</template></el-table-column>
        <el-table-column label="风险上限" width="100"><template #default="{ row }">{{ row.risk_gate?.max_risk_level || "critical" }}</template></el-table-column>
        <el-table-column label="破坏性" width="90"><template #default="{ row }">{{ row.allow_destructive ? "允许" : "禁止" }}</template></el-table-column>
        <el-table-column label="操作" width="120"><template #default="{ row }"><el-button size="small" @click="openPolicy(row)">编辑</el-button></template></el-table-column>
      </el-table>

      <el-dialog v-model="policyDialog" :title="policyForm.id ? '编辑策略' : '新建策略'" width="640px">
        <el-form :model="policyForm" label-width="110px">
          <el-form-item label="名称"><el-input v-model="policyForm.name" /></el-form-item>
          <el-form-item label="模式"><el-select v-model="policyForm.mode" style="width:100%"><el-option v-for="m in ['passive','balanced','deep','research']" :key="m" :label="m" :value="m" /></el-select></el-form-item>
          <el-form-item label="排除规则(JSON)"><el-input v-model="policyExclusions" type="textarea" :rows="3" placeholder='[{"type":"host","value":"internal.example.com"}]' /></el-form-item>
          <el-form-item label="预算(JSON)"><el-input v-model="policyBudget" type="textarea" :rows="2" placeholder='{"max_rounds":3,"max_requests":1000}' /></el-form-item>
          <el-form-item label="风险门禁(JSON)"><el-input v-model="policyRiskGate" type="textarea" :rows="2" placeholder='{"max_risk_level":"critical"}' /></el-form-item>
          <el-form-item label="允许破坏性"><el-switch v-model="policyForm.allow_destructive" /></el-form-item>
        </el-form>
        <template #footer><el-button @click="policyDialog=false">取消</el-button><el-button type="primary" @click="savePolicy">保存</el-button></template>
      </el-dialog>
    </el-card>
  </div>
</template>

<script setup lang="ts">
import { ref, computed, onMounted } from "vue";
import { ElMessage } from "element-plus";
import { settingsApi, policyApi } from "@/api";

const info = ref<any>({});
const key = ref("");
const value = ref("");
const customList = computed(() => Object.entries(info.value.custom || {}).map(([k, v]) => ({ key: k, value: v })));

const policies = ref<any[]>([]);
const policyLoading = ref(false);
const policyDialog = ref(false);
const policyForm = ref<any>({});
const policyExclusions = ref("[]");
const policyBudget = ref("{}");
const policyRiskGate = ref("{}");

async function load() { info.value = (await settingsApi.get()).data; loadPolicies(); }
async function save() {
  if (!key.value) { ElMessage.warning("请输入键"); return; }
  await settingsApi.set(key.value, value.value);
  ElMessage.success("已保存");
  load();
}
async function loadPolicies() {
  policyLoading.value = true;
  try { policies.value = (await policyApi.list({ page: 1, page_size: 100 })).data.items; }
  finally { policyLoading.value = false; }
}
function openPolicy(row?: any) {
  policyForm.value = row ? { ...row } : { name: "", mode: "balanced", allow_destructive: false };
  policyExclusions.value = JSON.stringify(policyForm.value.exclusions || [], null, 2);
  policyBudget.value = JSON.stringify(policyForm.value.budget || {}, null, 2);
  policyRiskGate.value = JSON.stringify(policyForm.value.risk_gate || {}, null, 2);
  policyDialog.value = true;
}
async function savePolicy() {
  const parse = (s: string, fallback: any) => { try { return JSON.parse(s); } catch { return fallback; } };
  const payload = {
    name: policyForm.value.name,
    mode: policyForm.value.mode,
    allow_destructive: !!policyForm.value.allow_destructive,
    exclusions: parse(policyExclusions.value, []),
    budget: parse(policyBudget.value, {}),
    risk_gate: parse(policyRiskGate.value, {}),
  };
  if (!payload.name) { ElMessage.warning("请输入名称"); return; }
  if (policyForm.value.id) await policyApi.update(policyForm.value.id, payload);
  else await policyApi.create(payload);
  ElMessage.success("已保存");
  policyDialog.value = false;
  loadPolicies();
}
onMounted(load);
</script>
