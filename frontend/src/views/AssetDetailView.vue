<template>
  <div class="page-container" v-loading="loading">
    <el-page-header @back="$router.push('/assets')" :content="asset.value || ''" style="margin-bottom:16px" />
    <el-card style="margin-bottom:16px">
      <el-descriptions :column="2" border>
        <el-descriptions-item label="类型">{{ assetTypeLabel[asset.asset_type] || asset.asset_type }}</el-descriptions-item>
        <el-descriptions-item label="值">{{ asset.value }}</el-descriptions-item>
        <el-descriptions-item label="来源">{{ asset.source }}</el-descriptions-item>
        <el-descriptions-item label="状态">{{ asset.status }}</el-descriptions-item>
        <el-descriptions-item label="标签">{{ (asset.tags || []).join(", ") || "-" }}</el-descriptions-item>
        <el-descriptions-item label="属性"><span class="mono">{{ JSON.stringify(asset.attributes || {}) }}</span></el-descriptions-item>
      </el-descriptions>
    </el-card>

    <el-card>
      <template #header>
        <div style="display:flex;justify-content:space-between;align-items:center">
          <span>授权记录</span>
          <el-button type="primary" size="small" @click="openAuth">新增授权</el-button>
        </div>
      </template>
      <el-table :data="auths" empty-text="暂无授权记录">
        <el-table-column label="状态" width="120"><template #default="{ row }"><el-tag size="small" :type="row.status==='authorized' ? 'success' : 'warning'">{{ row.status }}</el-tag></template></el-table-column>
        <el-table-column prop="authorized_by" label="授权人" />
        <el-table-column prop="authorization_scope" label="授权范围" show-overflow-tooltip />
        <el-table-column label="有效期" width="200"><template #default="{ row }">{{ fmtTime(row.start_date) }} ~ {{ fmtTime(row.end_date) }}</template></el-table-column>
      </el-table>
    </el-card>

    <el-dialog v-model="dialog" title="新增授权" width="520px">
      <el-form :model="form" label-width="90px">
        <el-form-item label="状态"><el-select v-model="form.status"><el-option value="authorized" /><el-option value="pending" /><el-option value="expired" /><el-option value="revoked" /></el-select></el-form-item>
        <el-form-item label="授权人"><el-input v-model="form.authorized_by" /></el-form-item>
        <el-form-item label="授权范围"><el-input v-model="form.authorization_scope" type="textarea" /></el-form-item>
        <el-form-item label="证据"><el-input v-model="form.evidence_ref" placeholder="授权文件/邮件编号" /></el-form-item>
      </el-form>
      <template #footer><el-button @click="dialog=false">取消</el-button><el-button type="primary" @click="submit">保存</el-button></template>
    </el-dialog>
  </div>
</template>

<script setup lang="ts">
import { ref, reactive, onMounted } from "vue";
import { useRoute } from "vue-router";
import { ElMessage } from "element-plus";
import { assetApi } from "@/api";
import { assetTypeLabel, fmtTime } from "@/utils/format";

const route = useRoute();
const loading = ref(false);
const asset = ref<any>({});
const auths = ref<any[]>([]);
const dialog = ref(false);
const form = reactive({ status: "authorized", authorized_by: "", authorization_scope: "", evidence_ref: "" });

async function load() {
  loading.value = true;
  const id = Number(route.params.id);
  try {
    asset.value = (await assetApi.get(id)).data;
    auths.value = (await assetApi.auths(id)).data;
  } finally { loading.value = false; }
}
function openAuth() { dialog.value = true; }
async function submit() {
  await assetApi.createAuthGlobal(Number(route.params.id), form);
  ElMessage.success("已保存");
  dialog.value = false;
  load();
}
onMounted(load);
</script>
