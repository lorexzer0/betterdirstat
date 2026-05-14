import { defineConfig } from "vite";

// Tauri expects the dev server on a fixed port so the webview can
// connect. Failing fast (strictPort) is better than silently picking
// a different one.
export default defineConfig({
  clearScreen: false,
  server: {
    port: 1420,
    strictPort: true,
    host: "127.0.0.1",
  },
  envPrefix: ["VITE_", "TAURI_"],
  build: {
    target: "chrome120",
    minify: "esbuild",
    sourcemap: false,
  },
});
