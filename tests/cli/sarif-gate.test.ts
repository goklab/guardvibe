import { afterEach, beforeEach, describe, it } from "node:test";
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const cli = fileURLToPath(new URL("../../src/cli.ts", import.meta.url));
const loader = new URL("../../node_modules/tsx/dist/loader.mjs", import.meta.url).href;
const clean = "const label = 1;\n";
const high = "app.get('/items', (req, res) => res.json([]));\n";
const marker = ["-----BEGIN", "PRIVATE KEY-----"].join(" ");
const critical = "const label = '" + marker + "';\n";

describe("CLI SARIF selection and severity gates", () => {
  let cwd: string;
  const git = (...args: string[]) => execFileSync("git", args, { cwd, stdio: "pipe" });
  const write = (path: string, text: string) => writeFileSync(join(cwd, path), text);

  function run(args: string[], expectedExit: number, output?: string) {
    const result = spawnSync(process.execPath, [
      "--import", loader, cli, ...args, "--format", "sarif",
      ...(output ? ["--output", output] : []),
    ], {
      cwd, encoding: "utf8", timeout: 30000,
      env: { ...process.env, GUARDVIBE_NO_UPDATE_CHECK: "1" },
    });
    assert.equal(result.status, expectedExit, result.stderr || String(result.error));
    const text = output ? readFileSync(join(cwd, output), "utf8") : result.stdout;
    assert.ok(!text.includes(marker), "matched source must stay out of SARIF");
    const report = JSON.parse(text);
    assert.equal(report.version, "2.1.0");
    return report.runs[0];
  }

  beforeEach(() => {
    cwd = mkdtempSync(join(tmpdir(), "gv-sarif-gate-"));
    git("init", "-q");
    write("app.js", high);
    git("add", ".");
    git("-c", "user.name=Test", "-c", "user.email=test@example.org", "commit", "-qm", "base");
  });

  afterEach(() => rmSync(cwd, { recursive: true, force: true }));

  it("reports only added lines in a diff and writes the report on failure", () => {
    write("app.js", high + critical);
    const report = run(["diff", "HEAD", "--fail-on", "critical"], 1, "out/pr.sarif");
    assert.equal(report.results.length, 1);
    const hit = report.results[0];
    assert.equal(hit.properties.severity, "critical");
    assert.equal(hit.locations[0].physicalLocation.region.startLine, 2);
    assert.equal(hit.locations[0].physicalLocation.artifactLocation.uri, "app.js");
    assert.equal(report.tool.driver.rules[0].id, hit.ruleId);
    assert.equal(run(["diff", "HEAD", "--all-lines"], 0).results.length, 2);
  });

  it("reads the index even if the working copy is clean and ignores untracked files", () => {
    const name = "示例 #1.js";
    write(name, critical);
    git("add", name);
    write(name, clean);
    write("untracked.js", critical);
    const report = run(["scan", "--staged"], 1);
    assert.equal(report.results.length, 1);
    assert.equal(report.results[0].locations[0].physicalLocation.artifactLocation.uri, encodeURIComponent(name));
    assert.deepEqual(run(["scan", "--staged", "--fail-on", "none"], 0).results, report.results);
  });

  it("keeps high distinct from critical and honors --all-lines on the index", () => {
    write("app.js", high + clean);
    git("add", "app.js");
    write("app.js", high + critical);
    assert.deepEqual(run(["scan", "--staged"], 0).results, []);
    const args = ["scan", "--staged", "--all-lines"];
    const hit = run(args, 0).results[0];
    assert.equal(hit.level, "error");
    assert.equal(hit.properties.severity, "high");
    run([...args, "--fail-on", "high"], 1);
  });

  it("emits valid empty documents for clean Git selections", () => {
    assert.deepEqual(run(["diff", "HEAD"], 0).results, []);
    assert.deepEqual(run(["scan", "--staged"], 0, "empty.sarif").results, []);
  });

  it("uses the single-file analyzer and applies opt-in directory thresholds", () => {
    write("only.js", critical);
    assert.equal(run(["check", "only.js"], 1).results.length, 1);
    assert.equal(run(["scan", "only.js", "--fail-on", "none"], 0).results.length, 1);
    run(["scan", ".", "--fail-on", "high"], 1);
    run(["scan", "."], 1);
    run(["scan", ".", "--fail-on", "none"], 0);
  });
});
