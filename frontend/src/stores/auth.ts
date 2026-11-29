import { defineStore } from "pinia";
import { authApi } from "@/api";

interface User { id: number; username: string; role: string; email: string; full_name: string; }

export const useAuthStore = defineStore("auth", {
  state: () => ({
    token: localStorage.getItem("aegis_token") || "",
    user: JSON.parse(localStorage.getItem("aegis_user") || "null") as User | null
  }),
  getters: {
    isLoggedIn: (s) => !!s.token,
    isAdmin: (s) => s.user?.role === "admin"
  },
  actions: {
    async login(username: string, password: string) {
      const { data } = await authApi.login(username, password);
      this.token = data.access_token;
      this.user = data.user;
      localStorage.setItem("aegis_token", data.access_token);
      localStorage.setItem("aegis_user", JSON.stringify(data.user));
    },
    logout() {
      this.token = "";
      this.user = null;
      localStorage.removeItem("aegis_token");
      localStorage.removeItem("aegis_user");
    }
  }
});
