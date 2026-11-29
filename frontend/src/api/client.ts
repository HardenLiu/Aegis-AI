import axios from "axios";
import { ElMessage } from "element-plus";
import router from "@/router";

const client = axios.create({
  baseURL: "/api/v1",
  timeout: 30000
});

client.interceptors.request.use((config) => {
  const token = localStorage.getItem("aegis_token");
  if (token) config.headers.Authorization = `Bearer ${token}`;
  return config;
});

client.interceptors.response.use(
  (resp) => resp,
  (error) => {
    const status = error.response?.status;
    if (status === 401) {
      localStorage.removeItem("aegis_token");
      localStorage.removeItem("aegis_user");
      router.push("/login");
    } else {
      const detail = error.response?.data?.detail;
      ElMessage.error(typeof detail === "string" ? detail : "请求失败");
    }
    return Promise.reject(error);
  }
);

export default client;
