import type { UserConfig } from "tsdown";

const config: UserConfig = {
  entry: {
    index: "src/index.ts",
    "web-crypto": "src/web-crypto.ts",
    "device-signature": "src/device-signature.ts",
    limits: "src/limits.ts",
    conformance: "src/conformance/index.ts",
  },
  outDir: "dist",
  format: "esm",
  platform: "neutral",
  target: "es2022",
  dts: true,
  fixedExtension: false,
  clean: true,
};

export default config;
