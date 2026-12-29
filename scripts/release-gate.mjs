#!/usr/bin/env node
/**
 * Release gate — the single "nothing untested or inconsistent ships" command.
 *
 * Runs every pre-ship guarantee in order and fails fast:
 *   1. build           — TypeScript compiles
 *   2. lint            — eslint (errors fail; warnings allowed)
 *   3. test            — full suite, including the metadata-consistency guard
 *   4. self-audit      — GuardVibe scans itself; must be PASS / grade A / 0 findings
 *
 * Usage: npm run gate   (run before every `git tag` / release)
 * Exit code 0 = safe to ship; non-zero = do not ship.
 */
import { spawnSync } from "node:child_process";
import { runSecurityAlertsCheck } from "./security-alerts.mjs";

const steps = [
  { name: "build", cmd: "npm run build" },
  { name: "lint", cmd: "npm run lint" },
  { name: "test", cmd: "npm test" },
];

const MAX_BUFFER = 64 * 1024 * 1024;

function run(cmd) {
  const result = spawnSync(cmd, {
    cwd: process.cwd(),
    encoding: "utf-8",
    shell: true,
    maxBuffer: MAX_BUFFER,
    stdio: ["ignore", "pipe", "pipe"],
  });
  if (result.error) throw result.error;
  if (result.status !== 0) {
    const err = new Error(`Command failed: ${cmd}`);
    err.stdout = result.stdout ?? "";
    err.stderr = result.stderr ?? "";
    throw err;
  }
  return result.stdout ?? "";
}

const results = [];
let failed = false;

for (const step of steps) {
  process.stdout.write(`▶ ${step.name} … `);
  try {
    run(step.cmd);
    console.log("✅");
    results.push([step.name, true, ""]);
  } catch (err) {
    console.log("❌");
    const out = `${err.stdout ?? ""}${err.stderr ?? ""}`.split("\n").slice(-25).join("\n");
    results.push([step.name, false, out]);
    failed = true;
    break; // fail fast — later steps depend on earlier ones
  }
}

// Self-audit gate (only if build/test passed)
if (!failed) {
  process.stdout.write("▶ self-audit (must be PASS / A / 0) … ");
  try {
    const raw = run("node build/cli.js audit . --format json").split("\n").find(l => l.trim().startsWith("{"));
    const d = JSON.parse(raw);
    const total = (d.sections ?? []).reduce((a, s) => a + (s.findings ?? 0), 0);
    const ok = d.verdict === "PASS" && d.grade === "A" && total === 0;
    if (ok) {
      console.log(`✅ (${d.verdict}/${d.grade}/${total})`);
      results.push(["self-audit", true, ""]);
    } else {
      console.log(`❌ (${d.verdict}/${d.grade}/${total} findings)`);
      results.push(["self-audit", false, `Expected PASS/A/0, got ${d.verdict}/${d.grade}/${total}. Fix findings before shipping.`]);
      failed = true;
    }
  } catch (err) {
    console.log("❌");
    results.push(["self-audit", false, String(err).slice(0, 300)]);
    failed = true;
  }
}

// Informational Security tab check (shared classification with publish.yml security-gate).
// Never fails `npm run gate` when no GitHub token is present; run `npm run pre-release-check`
// (mandatory, fail-closed) before tagging or releasing.
if (!failed) {
  process.stdout.write("▶ security alerts (informational) … ");
  try {
    const check = runSecurityAlertsCheck({ repo: "goklab/guardvibe" });
    const skippedNote = check.codeScanning.skipped.length > 0
      ? `, ${check.codeScanning.skipped.length} skipped`
      : "";
    const summary = `CodeQL blocking: ${check.codeScanning.blocking.length}${skippedNote}; Dependabot high/critical: ${check.dependabot.blocking.length}`;
    if (!check.ok) {
      console.log(`⚠️  (${summary} — run npm run pre-release-check)`);
      results.push(["security-alerts", true, `${summary} — resolve before tagging/releasing`]);
    } else {
      console.log(`✅ (${summary})`);
      results.push(["security-alerts", true, ""]);
    }
  } catch {
    console.log("⚠️  (unavailable locally — run npm run pre-release-check before releasing)");
    results.push(["security-alerts", true, "unavailable locally (no token / API error) — run npm run pre-release-check before releasing"]);
  }
}

console.log("\n" + "=".repeat(60));
for (const [name, ok, detail] of results) {
  console.log(`  ${ok ? "🟢" : "🔴"} ${name}${detail ? "\n      " + detail.replace(/\n/g, "\n      ") : ""}`);
}
console.log("=".repeat(60));

if (failed) {
  console.error("\n🔴 RELEASE GATE FAILED — do not tag/release until green.");
  process.exit(1);
}
console.log("\n🟢 RELEASE GATE PASSED — safe to tag and release.");
