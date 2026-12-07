import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// /api calls are proxied to the FastAPI server (default port 8765; override with CRYPTOBOM_API=http://127.0.0.1:PORT).
const api = process.env.CRYPTOBOM_API || "http://127.0.0.1:8765";
export default defineConfig({
  plugins: [react()],
  server: { port: 5173, proxy: { "/api": api } },
});
