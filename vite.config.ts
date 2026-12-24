/// <reference types="vitest/config" />
import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

export default defineConfig({
  plugins: [react()],
  clearScreen: false,
  server: {
    port: 1420,
    strictPort: true,
    host: "localhost",
    watch: { ignored: ["**/src-tauri/**", "**/crates/**", "**/target/**"] },
  },
  build: {
    target: "es2022",
    sourcemap: false,
  },
  test: {
    environment: "jsdom",
    globals: true,
    setupFiles: ["./src/test/setup.ts"],
    include: ["src/**/*.test.{ts,tsx}"],
    passWithNoTests: true,
    // Shared CI runners sometimes stall every worker for several seconds.
    // A test cut off at the 5 s default keeps running and clicks into the
    // next test's DOM, so one stall fails two tests. A hung test still fails.
    testTimeout: 30_000,
    // Tests that check a rule of the app's own styles read them (`?raw`); others stay empty.
    css: { include: /app\.css/ },
    // Only with `--coverage` (npm run test:coverage, coverage.yml). Report only, no thresholds.
    coverage: {
      provider: "v8",
      include: ["src/**/*.{ts,tsx}"],
      exclude: ["src/**/*.test.{ts,tsx}", "src/test/**", "src/**/*.d.ts"],
      reporter: ["text-summary", "json-summary", "lcov", "html"],
      reportsDirectory: "coverage/vitest",
    },
  },
});
