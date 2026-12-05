<template>
  <div class="page-container" v-loading="loading">
    <el-page-header @back="$router.push('/evidence')" :content="`证据 #${e.id || ''}`" style="margin-bottom:16px" />

    <el-card style="margin-bottom:16px">
      <el-descriptions :column="3" border>
        <el-descriptions-item label="证据类型">{{ e.kind }}</el-descriptions-item>
        <el-descriptions-item label="来源">{{ e.source }}</el-descriptions-item>
        <el-descriptions-item label="等级"><el-tag size="small" :type="e.evidence_level === 'E2' || e.evidence_level === 'E3' ? 'success' : 'info'">{{ e.evidence_level }}</el-tag></el-descriptions-item>
        <el-descriptions-item label="证据类别">{{ evidenceClassLabel[e.evidence_class] || e.evidence_class }}</el-descriptions-item>
        <el-descriptions-item label="Schema 版本">v{{ e.schema_version }}</el-descriptions-item>
        <el-descriptions-item label="修订号">#{{ e.revision }}</el-descriptions-item>
        <el-descriptions-item label="关联漏洞">#{{ e.vulnerability_id || "-" }}</el-descriptions-item>
        <el-descriptions-item label="关联任务">#{{ e.scan_task_id || "-" }}</el-descriptions-item>
        <el-descriptions-item label="采集时间">{{ fmtTime(e.captured_at) }}</el-descriptions-item>
      </el-descriptions>
    </el-card>

    <el-card style="margin-bottom:16px">
      <template #header>完整性校验（SHA-256）</template>
      <el-table :data="integrity" border>
        <el-table-column prop="label" label="字段" width="140" />
        <el-table-column prop="value" label="哈希" show-overflow-tooltip><template #default="{ row }"><span class="mono">{{ row.value || "-" }}</span></template></el-table-column>
      </el-table>
    </el-card>

    <el-card style="margin-bottom:16px">
      <template #header>观测记录（Observation）</template>
      <el-empty v-if="!hasObservation" description="无观测记录" :image-size="60" />
      <el-descriptions v-else :column="1" border>
        <el-descriptions-item label="outcome">{{ e.observation?.outcome || "-" }}</el-descriptions-item>
        <el-descriptions-item label="facts"><div class="mono">{{ JSON.stringify(e.observation?.facts, null, 2) }}</div></el-descriptions-item>
        <el-descriptions-item label="limitations"><div class="mono">{{ JSON.stringify(e.observation?.limitations, null, 2) }}</div></el-descriptions-item>
        <el-descriptions-item label="redirect_chain"><div class="mono">{{ JSON.stringify(e.observation?.redirect_chain, null, 2) }}</div></el-descriptions-item>
      </el-descriptions>
    </el-card>

    <el-card style="margin-bottom:16px">
      <template #header>原始请求 / 响应</template>
      <el-tabs>
        <el-tab-pane label="请求"><pre class="code">{{ JSON.stringify(e.request_data, null, 2) }}</pre></el-tab-pane>
        <el-tab-pane label="响应"><pre class="code">{{ JSON.stringify(e.response_data, null, 2) }}</pre></el-tab-pane>
        <el-tab-pane label="Raw Data"><pre class="code">{{ JSON.stringify(e.raw_data, null, 2) }}</pre></el-tab-pane>
      </el-tabs>
    </el-card>
  </div>
</template>

<script setup lang="ts">
import { ref, computed, onMounted } from "vue";
import { useRoute } from "vue-router";
import { evidenceApi } from "@/api";
import { fmtTime, evidenceClassLabel } from "@/utils/format";

const route = useRoute();
const loading = ref(false);
const e = ref<any>({});

const integrity = computed(() => [
  { label: "request_hash", value: e.value.request_hash },
  { label: "response_hash", value: e.value.response_hash },
  { label: "content_hash", value: e.value.content_hash },
]);
const hasObservation = computed(() => e.value.observation && Object.keys(e.value.observation || {}).length > 0);

async function load() {
  loading.value = true;
  try {
    e.value = (await evidenceApi.get(Number(route.params.id))).data;
  } finally { loading.value = false; }
}
onMounted(load);
</script>

<style scoped>
.code { background: #0a0f1a; border: 1px solid #1f2d44; border-radius: 6px; padding: 12px; font-size: 12px; white-space: pre-wrap; word-break: break-all; max-height: 420px; overflow: auto; }
.mono { font-family: monospace; font-size: 12px; white-space: pre-wrap; word-break: break-all; }
</style>
