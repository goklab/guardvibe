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

  it("ignore.ts matchGlob matches a pattern that starts in the middle of the path", () => {
    const entries = [
      { ruleId: "VG001", filePattern: "admin/*.ts" },
      { ruleId: "VG002", filePattern: "**/secret?.env" },
      { ruleId: "VG003", filePattern: "b?d" },
    ];
    assert.equal(isIgnored(entries, "VG001", "packages/app/admin/panel.ts"), true);
    assert.equal(isIgnored(entries, "VG001", "packages/app/admin/nested/panel.ts"), false);
    assert.equal(isIgnored(entries, "VG002", "srv/config/deep/secret1.env"), true);
    assert.equal(isIgnored(entries, "VG002", "srv/config/deep/secret12.env"), false);
    assert.equal(isIgnored(entries, "VG003", "xxabcdeyy"), true);
    assert.equal(isIgnored(entries, "VG003", "xxab/deyy"), false);
  });

  it("ignore.ts matchGlob lets '**' followed by '/' match zero directories", () => {
    const entries = [
      { ruleId: "VG001", filePattern: "**/api/route.ts" },
      { ruleId: "VG002", filePattern: "src/**/index.ts" },
      { ruleId: "VG003", filePattern: "**/" },
    ];
    assert.equal(isIgnored(entries, "VG001", "api/route.ts"), true);
    assert.equal(isIgnored(entries, "VG001", "src/app/api/route.ts"), true);
    assert.equal(isIgnored(entries, "VG001", "src/app/apix/route.ts"), false);
    assert.equal(isIgnored(entries, "VG002", "src/index.ts"), true);
    assert.equal(isIgnored(entries, "VG002", "src/a/b/index.ts"), true);
    assert.equal(isIgnored(entries, "VG002", "lib/index.ts"), false);
    // '**/' on its own matches any path, including one with no directory at all.
    assert.equal(isIgnored(entries, "VG003", "file.ts"), true);
    assert.equal(isIgnored(entries, "VG003", "a/b/file.ts"), true);
  });

  it("ignore.ts matchGlob stays fast on a 2000-character path with multi-star patterns", () => {
    const evilEntries = [
      { ruleId: "VG001", filePattern: "**a**a**a**a**a**a**a**a**a**a**a**a**b" },
      { ruleId: "VG002", filePattern: "*a*a*a*a*a*a*a*a*a*a*a*a*b" },
    ];
    const matchEntry = [{ ruleId: "VG004", filePattern: "**/aaaa/*.ts" }];
    const shortPath = "src/" + "a/".repeat(250) + "aaaa/file.ts";
    const longPath = "src/" + "a/".repeat(995) + "aaaa/file.ts";
    assert.ok(longPath.length >= 2000, `path length ${longPath.length}`);

    const bestOf = (targetPath: string): number => {
      const run = (): number =>
        measureMs(() => {
          assert.equal(isIgnored(evilEntries, "VG001", targetPath), false);
          assert.equal(isIgnored(evilEntries, "VG002", targetPath), false);
          assert.equal(isIgnored(matchEntry, "VG004", targetPath), true);
        });
      // Warm up so JIT compilation is not counted, then take the fastest of 5
      // runs so transient runner load does not fail a linear matcher.
      run();
      let best = Infinity;
      for (let k = 0; k < 5; k++) best = Math.min(best, run());
      return best;
    };

    const bestShort = bestOf(shortPath);
    const bestLong = bestOf(longPath);
    // V8 precise coverage (c8) adds ~10x overhead to tight character loops;
    // linear takes ~0.7ms plain / ~8-17ms under c8, while quadratic takes ~800ms plain / >8000ms under c8.
    const budgetMs = process.env.NODE_V8_COVERAGE ? 100 : 20;
    assert.ok(
      bestLong < budgetMs,
      `matchGlob took ${bestLong.toFixed(2)}ms on a ${longPath.length}-char path (limit ${budgetMs}ms)`,
    );
    // 4x longer input (~2006 vs ~516 chars): linear scales ~4x, quadratic scales ~15x.
    const scalingRatio = bestLong / Math.max(bestShort, 0.05);
    assert.ok(
      scalingRatio < 9,
      `matchGlob scaling ratio ${scalingRatio.toFixed(2)}x (${bestShort.toFixed(2)}ms -> ${bestLong.toFixed(2)}ms) suggests super-linear complexity`,
    );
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
