import { afterEach, describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "fs";
import { join } from "path";
import { tmpdir } from "os";
import { resetAllowedRoots, resolveSafePath, setAllowedRoots } from "../../src/utils/safe-path.js";
import { walkDirectory } from "../../src/utils/walk-directory.js";
import { walkJsFiles } from "../../src/utils/safe-walk.js";

const tempDirs: string[] = [];

function tempDir(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

describe("safe path boundaries", () => {
  afterEach(() => {
    resetAllowedRoots();
    while (tempDirs.length > 0) {
      rmSync(tempDirs.pop()!, { recursive: true, force: true });
    }
  });

  it("allows paths inside the configured root", () => {
    const root = tempDir("gv-root-");
    writeFileSync(join(root, "app.ts"), "export const x = 1;\n");
    setAllowedRoots([root]);
    const result = resolveSafePath(join(root, "app.ts"));
    assert.equal(result.ok, true);
  });

  it("rejects paths outside the configured root", () => {
    const root = tempDir("gv-root-");
    const outside = tempDir("gv-outside-");
    writeFileSync(join(outside, "secret.env"), "TOKEN=abc\n");
    setAllowedRoots([root]);
    const result = resolveSafePath(join(outside, "secret.env"));
    assert.equal(result.ok, false);
    assert.match(result.error ?? "", /outside the allowed project roots/);
    assert.equal((result.error ?? "").includes(outside), false);
  });

  it("rejects a symlink that escapes the root", () => {
    const root = tempDir("gv-root-");
    const outside = tempDir("gv-outside-");
    writeFileSync(join(outside, "secret.ts"), "export const leaked = true;\n");
    symlinkSync(join(outside, "secret.ts"), join(root, "alias.ts"));
    setAllowedRoots([root]);
    const result = resolveSafePath(join(root, "alias.ts"));
    assert.equal(result.ok, false);
  });

  it("walkDirectory skips symlink directories that escape the tree", () => {
    const root = tempDir("gv-walk-");
    const outside = tempDir("gv-walk-out-");
    mkdirSync(join(root, "src"));
    writeFileSync(join(root, "src", "app.ts"), "export const x = 1;\n");
    writeFileSync(join(outside, "leak.ts"), "export const leaked = true;\n");
    symlinkSync(outside, join(root, "escape"));

    const results: string[] = [];
    walkDirectory(root, true, new Set(), results);
    assert.equal(results.some((file) => file.includes("leak.ts")), false);
    assert.equal(results.some((file) => file.endsWith("app.ts")), true);
  });

  it("walkJsFiles skips symlink files and directories", () => {
    const root = tempDir("gv-js-");
    const outside = tempDir("gv-js-out-");
    writeFileSync(join(root, "app.ts"), "export const x = 1;\n");
    writeFileSync(join(outside, "leak.ts"), "export const leaked = true;\n");
    symlinkSync(outside, join(root, "escape"));
    symlinkSync(join(outside, "leak.ts"), join(root, "alias.ts"));

    const files = walkJsFiles(root);
    assert.equal(files.some((file) => file.path.includes("leak") || file.content.includes("leaked")), false);
    assert.equal(files.some((file) => file.path === "app.ts"), true);
  });
});
