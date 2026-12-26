import { playwright } from "@vitest/browser-playwright";
import type { ViteUserConfig } from "vitest/config";

const config: ViteUserConfig = {
  // The vectors live at the repository root.
  server: { fs: { allow: ["../.."] } },
  test: {
    projects: [
      {
        extends: true,
        test: {
          name: "node",
          include: ["test/**/*.test.ts"],
          exclude: ["test/**/*.browser.test.ts"],
        },
      },
      {
        extends: true,
        optimizeDeps: { include: ["fflate"] },
        test: {
          name: "browser",
          include: ["test/**/*.test.ts"],
          // These read and write the vector files through node:fs.
          exclude: ["test/golden-*.test.ts"],
          browser: {
            enabled: true,
            headless: true,
            provider: playwright(),
            instances: [{ browser: "chromium" }],
          },
        },
      },
    ],
  },
};

export default config;
