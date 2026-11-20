import { mkdirSync, rmSync } from "node:fs";
import { join } from "node:path";

const tmpDir = join(import.meta.dirname, "../node_modules/.cache/cdk-test");

export function setup() {
  rmSync(tmpDir, { recursive: true, force: true });
  mkdirSync(tmpDir, { recursive: true });
}

export function teardown() {
  rmSync(tmpDir, { recursive: true, force: true });
}
