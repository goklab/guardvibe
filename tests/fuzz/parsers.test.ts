import { describe, it } from "node:test";
import assert from "node:assert/strict";
import * as fc from "fast-check";
import { mkdtempSync, writeFileSync, rmSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";

import {
  authExceptionToRegex,
  customAuthGuardPattern,
  filePathToUrlPath,
  parseMiddlewareMatchers,
  parseProtectedRouteMatchers,
  routeMatchesMatcher,
} from "../../src/tools/auth-coverage.js";
import { encodePackageName } from "../../scripts/intel-check.mjs";
import {
  isPathInside,
  resolveSafePath,
  rootsFromFileUris,
  isSensitiveHomePath,
} from "../../src/utils/safe-path.js";
import { isIgnored } from "../../src/utils/ignore.js";
import { loadConfig, resetConfigCache } from "../../src/utils/config.js";
import { parseManifest } from "../../src/utils/manifest-parser.js";
import { redactSecret, redactSecretAssignment } from "../../src/utils/redact-secret.js";
import { checkCommand } from "../../src/tools/check-command.js";
import { securePrompt } from "../../src/tools/secure-prompt.js";
import { analyzeCode, formatFindingsJson, renderFindings } from "../../src/tools/check-code.js";

const NUM_RUNS = process.env.CI ? 50 : 100;
const LIMIT_MS = process.env.NODE_V8_COVERAGE ? 300 : 75;

function measureMs(fn: () => void): number {
  const t0 = process.hrtime.bigint();
  fn();
  return Number(process.hrtime.bigint() - t0) / 1e6;
}

describe("fuzz / property tests — input parsers and matchers", () => {
  it("authExceptionToRegex never throws, escapes literals, and stays linear", async () => {
    await fc.assert(
      fc.property(fc.string({ maxLength: 200 }), (raw) => {
        const re = authExceptionToRegex(raw);
        assert.ok(re instanceof RegExp);
        re.test(raw);
        re.test("/api/health");
      }),
      { numRuns: NUM_RUNS },
    );

    await fc.assert(
      fc.property(
        fc.string({ maxLength: 60 }).filter((s) => !s.includes("[") && !s.includes("]") && !s.includes("*")),
        (literal) => {
          const re = authExceptionToRegex(literal);
          assert.equal(re.test(literal), true);
          assert.equal(re.test(literal + "/unexpected-extra"), false);
          if (literal.includes(".")) {
            const mutated = literal.replace(".", "X");
            if (mutated !== literal) {
              assert.equal(re.test(mutated), false);
            }
          }
        },
      ),
      { numRuns: NUM_RUNS },
    );

    const hugePath = "/" + "a.b+c?".repeat(2000) + "/[id]";
    const hugeInput = "/" + "a.b+c?".repeat(2000) + "/12345";
    const ms = measureMs(() => {
      const re = authExceptionToRegex(hugePath);
      re.test(hugeInput);
      re.test(hugeInput + "!");
    });
    assert.ok(ms < LIMIT_MS, `authExceptionToRegex took ${ms.toFixed(1)}ms (limit ${LIMIT_MS}ms)`);
  });

  it("auth-coverage helpers never throw on arbitrary input", async () => {
    await fc.assert(
      fc.property(
        fc.array(fc.string({ maxLength: 40 }), { maxLength: 10 }),
        fc.string({ maxLength: 120 }),
        (fns, sample) => {
          const pat = customAuthGuardPattern(fns);
          if (pat) pat.test(sample);
          filePathToUrlPath(sample);
          const m1 = parseMiddlewareMatchers(sample);
          const m2 = parseProtectedRouteMatchers(sample);
          routeMatchesMatcher(sample, [...m1, ...m2]);
        },
      ),
      { numRuns: NUM_RUNS },
    );
  });

  it("encodePackageName never leaves raw slashes and preserves scoped names", async () => {
    await fc.assert(
      fc.property(fc.string({ maxLength: 120 }), (name) => {
        const encoded = encodePackageName(name);
        assert.equal(typeof encoded, "string");
        assert.equal(encoded.includes("/"), false);
      }),
      { numRuns: NUM_RUNS },
    );

    await fc.assert(
      fc.property(
        fc.string({ maxLength: 80 }).filter((s) => !s.includes("%")),
        (name) => {
          const encoded = encodePackageName(name);
          assert.equal(encoded.replaceAll("%2f", "/"), name);
        },
      ),
      { numRuns: NUM_RUNS },
    );
  });

  it("safe-path helpers never throw and never resolve outside allowed roots", async () => {
    const root = mkdtempSync(join(tmpdir(), "guardvibe-fuzz-root-"));
    try {
      await fc.assert(
        fc.property(fc.string({ maxLength: 150 }), (candidate) => {
          isPathInside(candidate, root);
          isSensitiveHomePath(candidate);
          rootsFromFileUris([candidate]);
          const res = resolveSafePath(candidate, [root]);
          if (res.ok) {
            assert.equal(isPathInside(res.resolved, root), true);
          }
        }),
        { numRuns: NUM_RUNS },
      );
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("ignore glob matcher never throws and stays within time budget", async () => {
    await fc.assert(
      fc.property(
        fc.string({ maxLength: 60 }),
        fc.string({ maxLength: 30 }),
        fc.string({ maxLength: 80 }),
        (glob, ruleId, filePath) => {
          const entries = [{ rule: ruleId || "*", file: glob || undefined }];
          const res = isIgnored(entries, ruleId || "VG001", filePath);
          assert.equal(typeof res, "boolean");
        },
      ),
      { numRuns: NUM_RUNS },
    );

    const ms = measureMs(() => {
      const entries = [{ rule: "*", file: "*".repeat(30) + "target.ts" }];
      isIgnored(entries, "VG001", "a/".repeat(500) + "other.js");
    });
    assert.ok(ms < LIMIT_MS, `isIgnored glob took ${ms.toFixed(1)}ms (limit ${LIMIT_MS}ms)`);
  });

  it("loadConfig tolerates malformed or arbitrary .guardviberc content", async () => {
    const dir = mkdtempSync(join(tmpdir(), "guardvibe-fuzz-cfg-"));
    const origWarn = console.warn;
    const origError = console.error;
    console.warn = () => {};
    console.error = () => {};
    try {
      await fc.assert(
        fc.property(fc.string({ maxLength: 400 }), (raw) => {
          resetConfigCache();
          writeFileSync(join(dir, ".guardviberc"), raw);
          const cfg = loadConfig(dir);
          assert.ok(cfg && typeof cfg === "object");
        }),
        { numRuns: Math.min(NUM_RUNS, 40) },
      );
    } finally {
      console.warn = origWarn;
      console.error = origError;
      resetConfigCache();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("parseManifest handles arbitrary content with controlled errors only", async () => {
    const filenames = [
      "package.json",
      "package-lock.json",
      "yarn.lock",
      "pnpm-lock.yaml",
      "requirements.txt",
      "go.mod",
    ];
    await fc.assert(
      fc.property(
        fc.constantFrom(...filenames),
        fc.string({ maxLength: 500 }),
        (filename, content) => {
          try {
            const pkgs = parseManifest(content, filename);
            assert.ok(Array.isArray(pkgs));
          } catch (err) {
            // JSON manifests may throw SyntaxError on invalid JSON, never TypeError
            assert.ok(
              err instanceof SyntaxError && (filename === "package.json" || filename === "package-lock.json"),
              `Unexpected error for ${filename}: ${err}`,
            );
          }
        },
      ),
      { numRuns: NUM_RUNS },
    );

    // Valid JSON primitives must not crash with TypeError
    for (const primitive of ["null", "true", "false", "123", '"str"', "[]"]) {
      assert.deepStrictEqual(parseManifest(primitive, "package.json"), []);
      assert.deepStrictEqual(parseManifest(primitive, "package-lock.json"), []);
    }
  });

  it("redactSecret and redactSecretAssignment never leak long secrets and stay linear", async () => {
    await fc.assert(
      fc.property(fc.string({ maxLength: 150 }), (raw) => {
        const r1 = redactSecret(raw);
        assert.equal(typeof r1, "string");
        if (raw.length >= 12) {
          assert.equal(r1.includes(raw), false);
        }
        const r2 = redactSecretAssignment(raw);
        assert.equal(typeof r2, "string");
      }),
      { numRuns: NUM_RUNS },
    );

    const hugeLine = "API_KEY = " + " ".repeat(20000) + "secret_value_1234567890" + " ".repeat(5000);
    const ms = measureMs(() => {
      redactSecretAssignment(hugeLine);
    });
    assert.ok(ms < LIMIT_MS, `redactSecretAssignment took ${ms.toFixed(1)}ms (limit ${LIMIT_MS}ms)`);
  });

  it("checkCommand never throws and stays linear on adversarial long commands", async () => {
    await fc.assert(
      fc.property(fc.string({ maxLength: 200 }), (cmd) => {
        const raw = checkCommand(cmd);
        const parsed = JSON.parse(raw);
        assert.ok(["allow", "ask", "deny"].includes(parsed.verdict));
      }),
      { numRuns: NUM_RUNS },
    );

    const adversarial = [
      "rm -" + "r".repeat(20000) + " /tmp",
      "rm -" + "f".repeat(20000) + " /tmp",
      "curl " + " ".repeat(20000) + "https://example.com",
      "git push " + " ".repeat(20000) + "origin main",
      "cat " + " ".repeat(20000) + "README.md",
    ];
    for (const cmd of adversarial) {
      const ms = measureMs(() => {
        checkCommand(cmd);
      });
      assert.ok(ms < LIMIT_MS, `checkCommand took ${ms.toFixed(1)}ms on adversarial input (limit ${LIMIT_MS}ms)`);
    }
  });

  it("securePrompt never throws and returns structured guidance", async () => {
    await fc.assert(
      fc.property(fc.string({ maxLength: 200 }), fc.string({ maxLength: 100 }), (prompt, ctx) => {
        const out = securePrompt(prompt, ctx);
        assert.ok(out && typeof out.markdown === "string");
      }),
      { numRuns: Math.min(NUM_RUNS, 40) },
    );
  });

  it("analyzeCode, formatFindingsJson, and renderFindings handle arbitrary input safely", async () => {
    await fc.assert(
      fc.property(
        fc.string({ maxLength: 300 }),
        fc.constantFrom("app.ts", "route.js", "main.py", "Dockerfile", "ci.yml", "query.sql"),
        (code, filename) => {
          const findings = analyzeCode(code, filename);
          assert.ok(Array.isArray(findings));
          const json = formatFindingsJson(findings);
          assert.doesNotThrow(() => JSON.parse(json));
          const md = renderFindings(findings, filename);
          assert.equal(typeof md, "string");
        },
      ),
      { numRuns: Math.min(NUM_RUNS, 30) },
    );
  });
});
