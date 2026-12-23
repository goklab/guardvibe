import { afterEach, describe, it } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "fs";
import { join } from "path";
import { tmpdir } from "os";
import { detectConfigDrift, loadConfig, resetConfigCache } from "../../src/utils/config.js";
import { analyzeCode } from "../../src/tools/check-code.js";
import type { SecurityRule } from "../../src/data/rules/types.js";

const tempDirs: string[] = [];

function tempDir(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

describe("config traversal and CI base config", () => {
  afterEach(() => {
    resetConfigCache();
    while (tempDirs.length > 0) {
      rmSync(tempDirs.pop()!, { recursive: true, force: true });
    }
  });

  it("does not walk above a non-git start directory outside HOME", () => {
    const parent = tempDir("gv-parent-");
    const child = join(parent, "child");
    mkdirSync(child);
    writeFileSync(join(parent, ".guardviberc"), JSON.stringify({ rules: { disable: ["VG001"] } }));

    const config = loadConfig(child);
    assert.deepEqual(config.rules.disable, []);
  });

  it("stops at the repository root even when a parent config exists", () => {
    const parent = tempDir("gv-repo-parent-");
    const repo = join(parent, "repo");
    mkdirSync(repo);
    writeFileSync(join(parent, ".guardviberc"), JSON.stringify({ rules: { disable: ["VG001"] } }));
    execFileSync("git", ["init"], { cwd: repo });
    writeFileSync(join(repo, ".guardviberc"), JSON.stringify({ rules: { disable: ["VG030"] } }));

    const config = loadConfig(repo);
    assert.deepEqual(config.rules.disable, ["VG030"]);
  });

  it("uses the base-branch config in CI-safe mode and reports drift", () => {
    const repo = tempDir("gv-ci-config-");
    execFileSync("git", ["init"], { cwd: repo });
    execFileSync("git", ["config", "user.email", "test@test.com"], { cwd: repo });
    execFileSync("git", ["config", "user.name", "Test"], { cwd: repo });
    writeFileSync(join(repo, ".guardviberc"), JSON.stringify({ rules: { disable: [] } }));
    writeFileSync(join(repo, "app.ts"), "export const x = 1;\n");
    execFileSync("git", ["add", "."], { cwd: repo });
    execFileSync("git", ["commit", "-m", "init"], { cwd: repo });
    execFileSync("git", ["branch", "-M", "main"], { cwd: repo });
    writeFileSync(join(repo, ".guardviberc"), JSON.stringify({ rules: { disable: ["VG001"] } }));

    const previousCwd = process.cwd();
    const previousSafe = process.env.GUARDVIBE_CI_SAFE_CONFIG;
    const previousBase = process.env.GUARDVIBE_CI_BASE;
    try {
      process.chdir(repo);
      process.env.GUARDVIBE_CI_SAFE_CONFIG = "1";
      process.env.GUARDVIBE_CI_BASE = "main";
      resetConfigCache();
      const config = loadConfig(repo);
      assert.deepEqual(config.rules.disable, []);
      const drift = detectConfigDrift(repo);
      assert.equal(drift.changed, true);
    } finally {
      process.chdir(previousCwd);
      if (previousSafe === undefined) delete process.env.GUARDVIBE_CI_SAFE_CONFIG;
      else process.env.GUARDVIBE_CI_SAFE_CONFIG = previousSafe;
      if (previousBase === undefined) delete process.env.GUARDVIBE_CI_BASE;
      else process.env.GUARDVIBE_CI_BASE = previousBase;
      resetConfigCache();
    }
  });
});

describe("regex loop protection", () => {
  it("does not hang on a zero-length global match", () => {
    const rule: SecurityRule = {
      id: "TESTZERO",
      name: "Zero length",
      severity: "low",
      owasp: "A05:2025",
      description: "zero",
      pattern: /(?:)/g,
      languages: ["javascript"],
      fix: "n/a",
    };
    const started = Date.now();
    const findings = analyzeCode("abc", "javascript", undefined, "zero.ts", undefined, [rule]);
    assert.ok(Date.now() - started < 1000);
    assert.ok(Array.isArray(findings));
  });
});
