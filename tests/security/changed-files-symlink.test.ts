import { afterEach, describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync, realpathSync } from "fs";
import { join } from "path";
import { tmpdir } from "os";
import { execFileSync, spawnSync } from "child_process";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { resolveContainedFile } from "../../src/utils/safe-path.js";

const tempDirs: string[] = [];

function tempDir(prefix: string): string {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), prefix)));
  tempDirs.push(dir);
  return dir;
}

function git(cwd: string, ...args: string[]): void {
  execFileSync("git", args, { cwd, stdio: "pipe" });
}

/** Repo with one committed file, then a symlink to an outside file that looks like source. */
function repoWithEscapingSymlink(): { proj: string; outside: string } {
  const base = tempDir("gv-contained-");
  const proj = join(base, "proj");
  const outside = join(base, "outside");
  mkdirSync(proj);
  mkdirSync(outside);
  writeFileSync(join(outside, "secret.ts"), 'const aws = "AKIAIOSFODNN7EXAMPLE";\nconst k = eval("x");\n');
  writeFileSync(join(proj, "ok.ts"), "export const a = 1;\n");
  writeFileSync(join(proj, "inner.ts"), 'const aws = "AKIAIOSFODNN7EXAMPLE";\n');
  symlinkSync(join(outside, "secret.ts"), join(proj, "link.ts"));
  symlinkSync(join(proj, "inner.ts"), join(proj, "inside-link.ts"));
  git(proj, "init", "-q");
  git(proj, "config", "user.email", "t@example.com");
  git(proj, "config", "user.name", "t");
  git(proj, "add", "ok.ts");
  git(proj, "commit", "-qm", "init");
  git(proj, "add", "link.ts", "inside-link.ts");
  git(proj, "commit", "-qm", "links");
  return { proj, outside };
}

describe("resolveContainedFile", () => {
  afterEach(() => {
    while (tempDirs.length > 0) rmSync(tempDirs.pop()!, { recursive: true, force: true });
  });

  it("accepts a regular file inside the root and returns its canonical path", () => {
    const { proj } = repoWithEscapingSymlink();
    const result = resolveContainedFile(proj, "ok.ts");
    assert.equal(result.ok, true);
    assert.equal(result.path, join(proj, "ok.ts"));
  });

  it("accepts a symlink whose target stays inside the root", () => {
    const { proj } = repoWithEscapingSymlink();
    const result = resolveContainedFile(proj, "inside-link.ts");
    assert.equal(result.ok, true);
    assert.equal(result.path, join(proj, "inner.ts"));
  });

  it("rejects a symlink whose target is outside the root", () => {
    const { proj } = repoWithEscapingSymlink();
    assert.equal(resolveContainedFile(proj, "link.ts").ok, false);
  });

  it("rejects .. traversal, absolute paths, drive letters and null bytes", () => {
    const { proj, outside } = repoWithEscapingSymlink();
    assert.equal(resolveContainedFile(proj, "../outside/secret.ts").ok, false);
    assert.equal(resolveContainedFile(proj, join(outside, "secret.ts")).ok, false);
    assert.equal(resolveContainedFile(proj, "C:\\\\outside\\\\secret.ts").ok, false);
    assert.equal(resolveContainedFile(proj, "ok.ts\\0.ts").ok, false);
    assert.equal(resolveContainedFile(proj, "").ok, false);
  });

  it("rejects a missing file", () => {
    const { proj } = repoWithEscapingSymlink();
    assert.equal(resolveContainedFile(proj, "missing.ts").ok, false);
  });
});

describe("scan_changed_files symlink containment (MCP)", () => {
  afterEach(() => {
    while (tempDirs.length > 0) rmSync(tempDirs.pop()!, { recursive: true, force: true });
  });

  it("does not read or report content reached through a symlink that leaves the repo", async () => {
    const { proj, outside } = repoWithEscapingSymlink();
    const transport = new StdioClientTransport({
      command: process.execPath,
      args: [join(process.cwd(), "build", "index.js")],
      cwd: proj,
      stderr: "ignore",
    });
    const client = new Client({ name: "test", version: "0" });
    await client.connect(transport);
    try {
      const changed = await client.callTool({ name: "scan_changed_files", arguments: { path: ".", format: "json", diff_aware: false } });
      const text = changed.content.map((c) => ("text" in c ? c.text : "")).join("\n");
      const parsed = JSON.parse(text);
      assert.equal(text.includes("AKIAIOSFODNN7EXAMPLE") && parsed.findings.some((f: { file: string }) => f.file === "link.ts"), false);
      assert.equal(parsed.findings.some((f: { file: string }) => f.file === "link.ts"), false);
      // A symlink that stays inside the repo is still scanned.
      assert.equal(parsed.findings.some((f: { file: string }) => f.file === "inside-link.ts"), true);

      const direct = await client.callTool({ name: "scan_file", arguments: { file_path: join(outside, "secret.ts"), format: "json" } });
      const directText = direct.content.map((c) => ("text" in c ? c.text : "")).join("\n");
      assert.match(directText, /outside the allowed project roots/);
      assert.equal(directText.includes("AKIA"), false);

      const viaLink = await client.callTool({ name: "scan_file", arguments: { file_path: "link.ts", format: "json" } });
      const viaLinkText = viaLink.content.map((c) => ("text" in c ? c.text : "")).join("\n");
      assert.match(viaLinkText, /outside the allowed project roots/);

      const traversal = await client.callTool({ name: "scan_file", arguments: { file_path: "../outside/secret.ts", format: "json" } });
      assert.match(traversal.content.map((c) => ("text" in c ? c.text : "")).join("\n"), /outside the allowed project roots/);

      const outsideRoot = await client.callTool({ name: "scan_changed_files", arguments: { path: outside, format: "json" } });
      assert.match(outsideRoot.content.map((c) => ("text" in c ? c.text : "")).join("\n"), /outside the allowed project roots/);
    } finally {
      await client.close();
    }
  });

  it("CLI diff does not follow a changed symlink that leaves the repo", () => {
    const { proj } = repoWithEscapingSymlink();
    const run = spawnSync(process.execPath, [join(process.cwd(), "build", "cli.js"), "diff", "HEAD~1", "--all-lines", "--format", "json"], { cwd: proj, encoding: "utf-8" });
    const out = run.stdout + run.stderr;
    assert.equal(/"file":\s*"link.ts"/.test(out), false, out);
  });
});
