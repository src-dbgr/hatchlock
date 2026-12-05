import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import { mockApi } from "./mock/plugin.ts";

// The mock API is a dev-server middleware only (apply: "serve"); it is never part of the build.
export default defineConfig({
  base: "/",
  plugins: [react(), mockApi()],
  build: {
    outDir: "dist",
    emptyOutDir: true,
    sourcemap: false,
    // The CSP allows only 'self' scripts and styles: no inline polyfill, no inlined assets.
    modulePreload: { polyfill: false },
    assetsInlineLimit: 0,
    cssCodeSplit: false,
    // The zxcvbn dictionaries (src/lib/strength.ts) are large on purpose; they are separate
    // chunks, loaded only by the screens that ask for a new master passphrase.
    chunkSizeWarningLimit: 1300,
  },
  server: {
    host: "127.0.0.1",
    port: 5173,
    strictPort: true,
    // Like the real server: no CORS headers, OPTIONS is answered by the mock with 403.
    cors: false,
  },
});
