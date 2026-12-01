import { defineConfig } from "vitest/config";

// Separate from vite.config.ts so the dev mock plugin is never loaded by tests.
// Unit tests run in node; component tests (*.test.tsx) opt into jsdom with a
// `@vitest-environment jsdom` docblock and drive the mock server (mock/server.ts)
// through a stubbed fetch.
export default defineConfig({
  test: {
    environment: "node",
    include: ["src/**/*.test.ts", "src/**/*.test.tsx"],
    setupFiles: ["src/test/setup.ts"],
  },
});
