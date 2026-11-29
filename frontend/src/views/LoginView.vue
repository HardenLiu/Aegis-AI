<template>
  <div class="login-wrap">
    <el-card class="login-card">
      <div class="brand">🛡️ Aegis AI</div>
      <div class="sub">AI 漏洞研究平台</div>
      <el-form :model="form" @submit.prevent="submit">
        <el-form-item><el-input v-model="form.username" placeholder="用户名" size="large" /></el-form-item>
        <el-form-item><el-input v-model="form.password" type="password" placeholder="密码" size="large" show-password @keyup.enter="submit" /></el-form-item>
        <el-button type="primary" size="large" style="width:100%" :loading="loading" @click="submit">登录</el-button>
      </el-form>
    </el-card>
  </div>
</template>

<script setup lang="ts">
import { reactive, ref } from "vue";
import { useRouter } from "vue-router";
import { ElMessage } from "element-plus";
import { useAuthStore } from "@/stores/auth";

const auth = useAuthStore();
const router = useRouter();
const loading = ref(false);
const form = reactive({ username: "", password: "" });

async function submit() {
  if (!form.username || !form.password) { ElMessage.warning("请输入用户名和密码"); return; }
  loading.value = true;
  try {
    await auth.login(form.username, form.password);
    router.push("/dashboard");
  } catch (e) {
    /* handled by interceptor */
  } finally {
    loading.value = false;
  }
}
</script>

<style scoped>
.login-wrap { height: 100vh; display: flex; align-items: center; justify-content: center; background: radial-gradient(circle at 30% 20%, #0f2b33, #0b1220 60%); }
.login-card { width: 380px; padding: 20px; }
.brand { font-size: 26px; font-weight: 700; color: #2dd4bf; text-align: center; }
.sub { color: #8b98ad; text-align: center; margin: 8px 0 28px; }
</style>
