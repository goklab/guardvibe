import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, symlinkSync, rmSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { isIgnored } from "../../src/utils/ignore.js";
import { resolveSafePath, setAllowedRoots, resetAllowedRoots } from "../../src/utils/safe-path.js";
import { walkDirectory } from "../../src/utils/walk-directory.js";
import { analyzeCode } from "../../src/tools/check-code.js";

function measureMs(fn: () => void): number {
  const t0 = process.hrtime.bigint();
  fn();
  return Number(process.hrtime.bigint() - t0) / 1e6;
}

describe("Security hardening regressions (2026-12-28)", () => {
  it("ignore.ts matchGlob stays linear on adversarial multi-star patterns (no ReDoS)", () => {
    const evilEntries = [
      { ruleId: "VG001", filePattern: "**a**a**a**a**a**a**a**a**a**a**a**a**b" },
      { ruleId: "VG002", filePattern: "*a*a*a*a*a*a*a*a*a*a*a*a*b" },
    ];
    const longPath = "src/" + "a".repeat(200) + "/file.ts";
    const ms = measureMs(() => {
      assert.equal(isIgnored(evilEntries, "VG001", longPath), false);
      assert.equal(isIgnored(evilEntries, "VG002", longPath), false);
    });
    assert.ok(ms < 100, `matchGlob took ${ms.toFixed(1)}ms on adversarial input`);
  });

  it("ignore.ts matchGlob preserves normal glob matching", () => {
    const entries = [
      { ruleId: "VG001", filePattern: "tests/**/*.test.ts" },
      { ruleId: "VG002", filePattern: "src/*.js" },
    ];
    assert.equal(isIgnored(entries, "VG001", "tests/unit/foo.test.ts"), true);
    assert.equal(isIgnored(entries, "VG001", "tests/foo.test.ts"), true);
    assert.equal(isIgnored(entries, "VG001", "src/foo.ts"), false);
    assert.equal(isIgnored(entries, "VG002", "src/app.js"), true);
    assert.equal(isIgnored(entries, "VG002", "src/nested/app.js"), false);
  });

  it("safe-path.ts rejects multi-level non-existent paths under an escaping symlink", () => {
    const root = mkdtempSync(join(tmpdir(), "gv-safe-root-"));
    const outside = mkdtempSync(join(tmpdir(), "gv-safe-out-"));
    try {
      setAllowedRoots([root]);
      symlinkSync(outside, join(root, "escape-link"));
      const deepTarget = join(root, "escape-link", "nonexistent-dir", "deep", "secret.txt");
      const res = resolveSafePath(deepTarget);
      assert.equal(res.ok, false, "Multi-level nonexistent path through escaping symlink must be rejected");
    } finally {
      resetAllowedRoots();
      rmSync(root, { recursive: true, force: true });
      rmSync(outside, { recursive: true, force: true });
    }
  });

  it("walk-directory.ts enforces maxDepth without stack overflow", () => {
    const root = mkdtempSync(join(tmpdir(), "gv-depth-"));
    try {
      let cur = root;
      for (let i = 0; i < 80; i++) {
        cur = join(cur, "d");
        mkdirSync(cur);
      }
      const results: string[] = [];
      walkDirectory(root, true, new Set(), results);
      assert.ok(Array.isArray(results));
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("hardened builtin rules stay linear on targeted adversarial inputs", () => {
    const cases: Array<[string, string]> = [
      ["javascript", "res.setHeader('x', " + " ".repeat(15000) + "y)"],
      ["html", "<script " + " ".repeat(15000) + "x>"],
      ["javascript", "const r = /" + "(".repeat(15000) + "/;"],
      ["javascript", "Handlebars.compile(" + " ".repeat(15000) + "x)"],
      ["javascript", "$('#a').html(" + " ".repeat(15000) + "x)"],
      ["shell", "curl " + " ".repeat(15000) + "http://example.com"],
      ["dockerfile", "FROM node:20\nRUN " + " ".repeat(15000) + "echo ok"],
      ["sql", "UPDATE users SET " + " ".repeat(15000) + "a=1"],
    ];
    for (const [lang, code] of cases) {
      const ms = measureMs(() => {
        analyzeCode(code, lang);
      });
      assert.ok(ms < 250, `Targeted ReDoS check for ${lang} took ${ms.toFixed(1)}ms`);
    }
  });
});
