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
    modulePreload: false,
    assetsInlineLimit: 0,
    cssCodeSplit: false,
    // One script, dynamic imports included: a script loaded later would come from whatever answers
    // at the address by then, and run in the open tab without a page proof (src/lib/instanceProof.ts,
    // checked by src/test/bundle.test.ts). import() still delays running the code: the German
    // catalog and zxcvbn run only when they are needed.
    rolldownOptions: { output: { codeSplitting: false } },
    // The zxcvbn dictionaries (src/lib/strength.ts) are large on purpose.
    chunkSizeWarningLimit: 4000,
  },
  server: {
    host: "localhost", // as the app: passkeys need this name
    port: 5173,
    strictPort: true,
    // Like the real server: no CORS headers, OPTIONS is answered by the mock with 403.
    cors: false,
  },
});
