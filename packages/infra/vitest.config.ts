import { join } from "node:path";
import { defineConfig } from "vitest/config";

// CDK stages assets into os.tmpdir() and never removes them. Point it at a
// throwaway directory inside node_modules so test runs do not fill /tmp.
const tmpDir = join(import.meta.dirname, "node_modules/.cache/cdk-test");

export default defineConfig({
  test: {
    env: { TMPDIR: tmpDir },
    globalSetup: [join(import.meta.dirname, "test/global-setup.ts")],
  },
});

