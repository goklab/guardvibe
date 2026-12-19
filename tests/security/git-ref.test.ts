import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "child_process";
import { mkdtempSync, rmSync, writeFileSync, existsSync } from "fs";
import { join } from "path";
import { tmpdir } from "os";
import { isSafeGitRef, resolveGitBase } from "../../src/tools/diff-aware.js";
import { reviewPr } from "../../src/tools/review-pr.js";

describe("git ref validation", () => {
  it("rejects option-like and control-character refs", () => {
    assert.equal(isSafeGitRef("--output=/tmp/pwned"), false);
    assert.equal(isSafeGitRef("-n"), false);
    assert.equal(isSafeGitRef("main\n--output=x"), false);
    assert.equal(isSafeGitRef("main; rm -rf /"), false);
    assert.equal(isSafeGitRef("main"), true);
    assert.equal(isSafeGitRef("HEAD~1"), true);
    assert.equal(isSafeGitRef("origin/main"), true);
  });

  it("review_pr does not treat an injected base as a git option", () => {
    const dir = mkdtempSync(join(tmpdir(), "gv-pr-inject-"));
    const victim = join(dir, "victim.txt");
    try {
      execFileSync("git", ["init"], { cwd: dir });
      execFileSync("git", ["config", "user.email", "test@test.com"], { cwd: dir });
      execFileSync("git", ["config", "user.name", "Test"], { cwd: dir });
      writeFileSync(join(dir, "app.ts"), "export const x = 1;\n");
      writeFileSync(victim, "original\n");
      execFileSync("git", ["add", "."], { cwd: dir });
      execFileSync("git", ["commit", "-m", "init"], { cwd: dir });
      execFileSync("git", ["branch", "-M", "main"], { cwd: dir });

      const result = reviewPr(dir, `--output=${victim}`, "json");
      const parsed = JSON.parse(result);
      assert.equal(parsed.error, "Invalid base ref.");
      assert.equal(existsSync(victim), true);
      assert.equal(execFileSync("cat", [victim], { encoding: "utf-8" }), "original\n");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("resolveGitBase rejects unsafe requested refs", () => {
    const dir = mkdtempSync(join(tmpdir(), "gv-base-"));
    try {
      execFileSync("git", ["init"], { cwd: dir });
      execFileSync("git", ["config", "user.email", "test@test.com"], { cwd: dir });
      execFileSync("git", ["config", "user.name", "Test"], { cwd: dir });
      writeFileSync(join(dir, "app.ts"), "export const x = 1;\n");
      execFileSync("git", ["add", "."], { cwd: dir });
      execFileSync("git", ["commit", "-m", "init"], { cwd: dir });

      const resolution = resolveGitBase(dir, "--output=/tmp/x", { strict: true });
      assert.equal(resolution.ok, false);
      assert.equal(resolution.error, "Invalid base ref.");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
