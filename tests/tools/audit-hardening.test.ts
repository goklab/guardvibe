import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync, rmSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";

import { analyzeCode } from "../../src/tools/check-code.js";
import { routeMatchesMatcher, analyzeAuthCoverage } from "../../src/tools/auth-coverage.js";
import { fixCode } from "../../src/tools/fix-code.js";
import { resetConfigCache } from "../../src/utils/config.js";

const LIMIT_MS = process.env.NODE_V8_COVERAGE ? 300 : 100;

function measureMs(fn: () => void): number {
  const t0 = process.hrtime.bigint();
  fn();
  return Number(process.hrtime.bigint() - t0) / 1e6;
}

describe("audit hardening — ReDoS & RegExp injection regression tests", () => {
  it("MEDIUM #1: check-code safely ignores malicious/unescaped .guardviberc authFunctions", () => {
    const dir = mkdtempSync(join(tmpdir(), "guardvibe-authfn-"));
    try {
      resetConfigCache();
      writeFileSync(
        join(dir, ".guardviberc"),
        JSON.stringify({ authFunctions: ["(a+)+$", "[unclosed", "verifyCustomAuth"] }),
      );
      const code = [
        "export async function POST(req: Request) {",
        `  const x = "${"a".repeat(5000)}!";`,
        "  await verifyCustomAuth(req);",
        "  return Response.json({ ok: true, x });",
        "}",
      ].join("\n");
      const ms = measureMs(() => {
        analyzeCode(code, join(dir, "route.ts"));
      });
      assert.ok(ms < LIMIT_MS, `analyzeCode with hostile authFunctions took ${ms.toFixed(1)}ms (limit ${LIMIT_MS}ms)`);
    } finally {
      resetConfigCache();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("MEDIUM #2: check-code .map() placeholder regex stays linear on 5k+ spaces/commas", () => {
    const code = "const q = db.query(`SELECT * FROM t WHERE id IN (${ids.map(" + " ,".repeat(3000) + " => \"x\")})`);";
    const ms = measureMs(() => {
      analyzeCode(code, "query.ts");
    });
    assert.ok(ms < LIMIT_MS, `.map placeholder check took ${ms.toFixed(1)}ms (limit ${LIMIT_MS}ms)`);
  });

  it("MEDIUM #3: check-code admin-guard regex stays linear on 5k+ dotted segments", () => {
    const code = "export async function POST() {\n  await " + "a.".repeat(3000) + "notAdmin()\n  if (x) {}\n}";
    const ms = measureMs(() => {
      analyzeCode(code, "admin.ts");
    });
    assert.ok(ms < LIMIT_MS, `admin-guard check took ${ms.toFixed(1)}ms (limit ${LIMIT_MS}ms)`);
  });

  it("MEDIUM #4: check-code dynamic type-annotation regexes (VG409 & VG1021) stay linear on 20k whitespace", () => {
    const vg409Code = "const target: " + " ".repeat(20000) + "string = req.query.next; res.redirect(target);";
    const ms1 = measureMs(() => {
      analyzeCode(vg409Code, "redirect.ts");
    });
    assert.ok(ms1 < LIMIT_MS, `VG409 type-annotation check took ${ms1.toFixed(1)}ms (limit ${LIMIT_MS}ms)`);

    const vg1021Code = "const actions: " + " ".repeat(20000) + "string[] = getActions(); z.enum(actions);";
    const ms2 = measureMs(() => {
      analyzeCode(vg1021Code, "schema.ts");
    });
    assert.ok(ms2 < LIMIT_MS, `VG1021 type-annotation check took ${ms2.toFixed(1)}ms (limit ${LIMIT_MS}ms)`);
  });

  it("LOW #5: auth-coverage middleware matcher rejects >256 char and nested-quantifier patterns", () => {
    const nestedReDoS = ["/", "((a+)+", ")$"].join("");
    const overlong = "/" + "a".repeat(300);
    const ms = measureMs(() => {
      assert.equal(routeMatchesMatcher("/" + "a".repeat(50) + "!", [nestedReDoS]), false);
      assert.equal(routeMatchesMatcher(overlong, [overlong]), false);
      assert.equal(routeMatchesMatcher("/api/users/42", ["/api/users/:id"]), true);
    });
    assert.ok(ms < LIMIT_MS, `matcherToRegex took ${ms.toFixed(1)}ms (limit ${LIMIT_MS}ms)`);
  });

  it("LOW #6a: auth-coverage hasAuthCheck stays linear on 20k dotted segments", () => {
    const routeCode = "export async function GET() { await " + "a.".repeat(10000) + "doWork(); }";
    const ms = measureMs(() => {
      analyzeAuthCoverage([{ path: "src/app/api/test/route.ts", content: routeCode }], "");
    });
    assert.ok(ms < LIMIT_MS, `analyzeAuthCoverage took ${ms.toFixed(1)}ms (limit ${LIMIT_MS}ms)`);
  });

  it("LOW #6b: fix-code hardcoded secret patcher stays linear on 20k-char lines", () => {
    const hugeSecretLine = "const " + "a".repeat(20000) + " = \"dummy_placeholder_secret_1234567890\";";
    const ms = measureMs(() => {
      fixCode(hugeSecretLine, "secrets.ts");
    });
    assert.ok(ms < LIMIT_MS, `fixCode took ${ms.toFixed(1)}ms (limit ${LIMIT_MS}ms)`);
  });

  it("Hygiene: VG120 escapes $ in variable names like $url", () => {
    const code = [
      "const $url = \"https://api.example.com/data\";",
      "export async function run() {",
      "  return fetch($url);",
      "}",
    ].join("\n");
    const findings = analyzeCode(code, "client.ts");
    const vg120 = findings.filter((f) => f.rule.id === "VG120");
    assert.equal(vg120.length, 0, "Expected $url assigned to https:// literal not to trigger VG120");
  });
});
