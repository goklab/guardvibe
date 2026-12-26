import { describe, it } from "node:test";
import assert from "node:assert/strict";
import * as fc from "fast-check";
import { builtinRules } from "../../src/data/rules/index.js";

const PER_RULE_BUDGET_MS = process.env.NODE_V8_COVERAGE ? 500 : 150;

const PATHOLOGICAL_INPUTS: string[] = [
  "a".repeat(50000),
  "x".repeat(50000) + "!",
  "(".repeat(25000) + ")".repeat(25000),
  "(".repeat(50000),
  "{".repeat(25000) + "}".repeat(25000),
  " ".repeat(50000),
  "\t \n".repeat(15000),
  "a=".repeat(25000) + "!",
  "'".repeat(50000),
  '"'.repeat(50000),
  "\\".repeat(50000),
  "//".repeat(25000) + "\n",
  "import " + " ".repeat(20000) + "from 'x'",
  "SELECT " + "a ".repeat(15000) + "FROM users",
  "<script " + "a ".repeat(15000) + ">",
  "run: " + " ".repeat(20000) + "echo hi",
  "rm -" + "r".repeat(20000) + " /tmp",
  "document.write(" + " ".repeat(20000) + "x)",
];

function worstMs(source: string, flags: string, inputs: string[]): number {
  let worst = 0;
  for (const input of inputs) {
    const re = new RegExp(source, flags);
    const t0 = process.hrtime.bigint();
    re.lastIndex = 0;
    re.test(input);
    const ms = Number(process.hrtime.bigint() - t0) / 1e6;
    if (ms > worst) worst = ms;
  }
  return worst;
}

describe("fuzz ReDoS guard — all builtin rule regexes", () => {
  it(
    "every builtin rule stays within time budget on 50k pathological inputs",
    { timeout: 120000 },
    async () => {
      const pairs = await fc.sample(
        fc.tuple(
          fc.constantFrom("a", " ", "(", "{", '"', "'", "/", ".", "-", ":", "=", ";"),
          fc.constantFrom("!", "x", ")", "}", "\n"),
        ),
        { seed: 20261224, numRuns: 8 },
      );
      const generated = pairs.map(([ch, tail]) => ch.repeat(20000) + tail);
      const corpus = [...PATHOLOGICAL_INPUTS, ...generated];
      const offenders: string[] = [];

      for (const rule of builtinRules) {
        if (!(rule.pattern instanceof RegExp)) continue;
        const flags = rule.pattern.flags.includes("g")
          ? rule.pattern.flags
          : rule.pattern.flags + "g";

        const first = worstMs(rule.pattern.source, flags, corpus);
        if (first < PER_RULE_BUDGET_MS) continue;

        const best = Math.min(
          worstMs(rule.pattern.source, flags, corpus),
          worstMs(rule.pattern.source, flags, corpus),
          worstMs(rule.pattern.source, flags, corpus),
        );
        if (best >= PER_RULE_BUDGET_MS) {
          offenders.push(`${rule.id} (${Math.round(best)}ms)`);
        }
      }

      assert.deepStrictEqual(
        offenders,
        [],
        `Rule(s) exceeded ${PER_RULE_BUDGET_MS}ms on pathological input: ${offenders.join(", ")}`,
      );
    },
  );
});

describe("VG1080 document.write scaling", () => {
  it("VG1080 stays linear on a 40k whitespace document.write argument", () => {
    const rule = builtinRules.find((r) => r.id === "VG1080");
    assert.ok(rule && rule.pattern instanceof RegExp, "VG1080 rule is missing");
    const pattern = rule.pattern as RegExp;
    const flags = pattern.flags.includes("g") ? pattern.flags : pattern.flags + "g";
    const input = "document.write(" + " ".repeat(40000) + "x)";
    const elapsed = worstMs(pattern.source, flags, [input]);
    assert.ok(
      elapsed < 50,
      `VG1080 took ${elapsed.toFixed(1)}ms on a 40k whitespace argument`,
    );

    const positives = [
      "document.write(location.hash)",
      'document.write(  "<div>" + x)',
      "document.write(  `hello ${x}`)",
      "document.writeln('a' + b)",
    ];
    for (const sample of positives) {
      const re = new RegExp(pattern.source, flags);
      assert.ok(re.test(sample), `VG1080 should match ${sample}`);
    }
    for (const sample of ['document.write("static")', "document.write(safeVar)"]) {
      const re = new RegExp(pattern.source, flags);
      assert.ok(!re.test(sample), `VG1080 should not match ${sample}`);
    }
  });
});
