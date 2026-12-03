import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

export default defineConfig({
  plugins: [react()],
  // `npm run dev` forwards API calls to a running hermes-web.
  server: { proxy: { "/api": "http://127.0.0.1:7878" } },
});
