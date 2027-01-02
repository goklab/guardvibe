import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync, existsSync, readFileSync, statSync } from "node:fs";
import { join, dirname } from "node:path";
import { spawnSync, execFileSync } from "node:child_process";
import { tmpdir } from "node:os";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { relativeSyncPath } from "../../src/utils/dashboard-sync.js";

const ROOT = join(dirname(new URL(import.meta.url).pathname), "..", "..");
const NL = String.fromCharCode(10);
const KEY = "test_dashboard_key_1234567890";
let temp: string, home: string, repo: string, plain: string, log: string, preload: string;

type RequestLog = { url: string; auth?: string; body?: any };

function env(extra: Record<string, string> = {}): Record<string, string> {
  const base: Record<string, string> = {
    PATH: process.env.PATH || "",
    HOME: home,
    USERPROFILE: home,
    XDG_CONFIG_HOME: join(home, ".config"),
    APPDATA: join(home, "AppData"),
    GIT_CEILING_DIRECTORIES: temp,
    GUARDVIBE_NO_UPDATE_CHECK: "1",
    NODE_NO_WARNINGS: "1",
    NODE_OPTIONS: "--require=" + preload,
    GV_TEST_LOG: log,
  };
  if (process.env.SystemRoot) base.SystemRoot = process.env.SystemRoot;
  return { ...base, ...extra };
}

function cli(args: string[], extra: Record<string, string> = {}, cwd = repo, input?: string) {
  return spawnSync(process.execPath, [join(ROOT, "build", "cli.js"), ...args], {
    cwd, env: env(extra), encoding: "utf8", timeout: 30000, input,
  });
}

function requests(): RequestLog[] {
  return existsSync(log) ? readFileSync(log, "utf8").split(NL).filter(Boolean).map(l => JSON.parse(l)) : [];
}
function clear(): void { rmSync(log, { force: true }); }
function git(...args: string[]): string {
  return execFileSync("git", ["-C", repo, ...args], { encoding: "utf8", env: { PATH: process.env.PATH || "", HOME: home } }).trim();
}
function configPath(): string { return join(home, ".config", "guardvibe", "sync.json"); }

async function mcp(extra: Record<string, string> = {}) {
  const transport = new StdioClientTransport({ command: process.execPath, args: [join(ROOT, "build", "cli.js")], cwd: repo, env: env(extra), stderr: "pipe" });
  const client = new Client({ name: "sync-test", version: "1" });
  await client.connect(transport);
  try {
    return await client.callTool({ name: "scan_file", arguments: { file_path: join("sub", "app.js"), format: "json" } });
  } finally { await client.close(); }
}

describe("Optional dashboard sync", () => {
  before(() => {
    temp = mkdtempSync(join(tmpdir(), "guardvibe-sync-"));
    home = join(temp, "home");
    repo = join(temp, "folder-name");
    plain = join(temp, "plain-folder");
    log = join(temp, "requests.jsonl");
    preload = join(temp, "mock.cjs");
    mkdirSync(home); mkdirSync(join(repo, "sub"), { recursive: true }); mkdirSync(plain);
    writeFileSync(preload, [
      'const fs = require("fs");',
      'globalThis.fetch = async (url, options) => {',
      '  fs.appendFileSync(process.env.GV_TEST_LOG, JSON.stringify({url:String(url), auth:options && options.headers && options.headers.Authorization, body:options && options.body ? JSON.parse(options.body) : null}) + String.fromCharCode(10));',
      '  if (process.env.GV_TEST_FAIL === "1") throw new Error("offline");',
      '  if (String(url).endsWith("/api/account/whoami")) return new Response(JSON.stringify({email_masked:"samp…@example.com",plan:"yearly",label:"Founder"}), {status:200});',
      '  return new Response("{}", {status:201});',
      '};',
    ].join(NL));
    const content = ["// UNIQUE_PRIVATE_SOURCE_MARKER_4821", "const result = ev" + "al(userInput);", ""].join(NL);
    writeFileSync(join(repo, "sub", "app.js"), content);
    writeFileSync(join(plain, "app.js"), content);
    git("init", "-q");
    git("symbolic-ref", "HEAD", "refs/heads/feature-test");
    git("remote", "add", "origin", "git@github.com:example/demo-project.git");
    git("add", ".");
    git("-c", "user.name=test", "-c", "user.email=test@example.com", "-c", "commit.gpgsign=false", "commit", "-qm", "init");
  });
  after(() => { rmSync(temp, { recursive: true, force: true }); });

  it("makes no network requests from CLI or MCP without a key", async () => {
    clear();
    for (const format of ["json", "sarif", "markdown", "agent"]) {
      const r = cli(["scan", ".", "--format", format]);
      assert.equal(r.status, 1, r.stderr);
      assert.doesNotMatch(r.stderr, /dashboard/i);
    }
    cli(["scan", ".", "--format", "json", "--fail-on", "none"]);
    cli(["check", join(repo, "sub", "app.js")]);
    const result: any = await mcp();
    assert.ok(!result.isError);
    assert.deepEqual(requests(), []);
  });

  it("uploads only metadata with local git details, including failing scans", () => {
    clear();
    const r = cli(["scan", repo, "--format", "json"], { GUARDVIBE_API_KEY: KEY });
    assert.equal(r.status, 1, r.stderr);
    const sent = requests();
    assert.equal(sent.length, 1);
    assert.equal(sent[0].url, "https://www.guardvibe.dev/api/account/reports");
    assert.equal(sent[0].auth, "Bearer " + KEY);
    const b = sent[0].body;
    assert.equal(b.project_name, "demo-project");
    assert.equal(b.branch, "feature-test");
    assert.equal(b.commit_sha, git("rev-parse", "--short=7", "HEAD"));
    assert.ok(b.findings.length > 0);
    assert.equal(b.findings[0].file_path, "sub/app.js");
    for (const f of b.findings) {
      assert.deepEqual(Object.keys(f).sort(), ["file_path", "line", "owasp", "rule_id", "rule_name", "severity"]);
    }
    assert.ok(!JSON.stringify(b).includes("UNIQUE_PRIVATE_SOURCE_MARKER_4821"));
    assert.ok(!JSON.stringify(b).includes(temp));
  });

  it("uses CI metadata and project overrides", () => {
    clear();
    const sha = "abcdef1234567890abcdef1234567890abcdef12";
    cli(["scan", ".", "--format", "sarif", "--project", "chosen"], {
      GUARDVIBE_API_KEY: KEY, GITHUB_ACTIONS: "true", GITHUB_REF_NAME: "12/merge",
      GITHUB_HEAD_REF: "pull-branch", GITHUB_SHA: sha,
    });
    let b = requests()[0].body;
    assert.equal(b.project_name, "chosen");
    assert.equal(b.branch, "pull-branch");
    assert.equal(b.commit_sha, "abcdef1");
    assert.equal(b.source, "github-actions");
    assert.equal(b.files_scanned, 2);
    clear();
    cli(["scan", ".", "--format", "json"], {
      GUARDVIBE_TOKEN: KEY, GUARDVIBE_PROJECT: "from-env",
      CI_COMMIT_SHA: sha, CI_COMMIT_REF_NAME: "gitlab-branch", CI_PROJECT_PATH: "group/gitlab-project",
    }, plain);
    b = requests()[0].body;
    assert.equal(b.project_name, "from-env");
    assert.equal(b.branch, "gitlab-branch");
    assert.equal(b.commit_sha, "abcdef1");
  });

  it("falls back to the folder name outside a git repository", () => {
    clear();
    const r = cli(["scan", ".", "--format", "json"], { GUARDVIBE_API_KEY: KEY }, plain);
    assert.equal(r.status, 1, r.stderr);
    const b = requests()[0].body;
    assert.equal(b.project_name, "plain-folder");
    assert.equal(b.branch, null);
    assert.equal(b.commit_sha, null);
    assert.equal(b.findings[0].file_path, "app.js");
  });

  it("preserves output and exit code when upload fails", () => {
    const local = cli(["scan", ".", "--format", "markdown"]);
    clear();
    const failed = cli(["scan", ".", "--format", "markdown"], { GUARDVIBE_API_KEY: KEY, GV_TEST_FAIL: "1" });
    assert.equal(requests().length, 1);
    assert.equal(failed.status, local.status);
    const normalize = (v: string) => v.split(NL).filter(l => !/^(Scan ID:|Timestamp:|Scan duration:)/.test(l)).join(NL);
    assert.equal(normalize(failed.stdout), normalize(local.stdout));
    assert.match(failed.stderr, /Dashboard sync failed/);
    assert.ok(!failed.stderr.includes(KEY));
    clear();
    cli(["scan", ".", "--format", "markdown", "--no-upload"], { GUARDVIBE_API_KEY: KEY });
    assert.deepEqual(requests(), []);
  });

  it("saves, masks and removes the key and gives environment variables priority", async () => {
    clear();
    const login = cli(["login", "-", "--project", "saved-project"], {}, repo, KEY + NL);
    assert.equal(login.status, 0, login.stderr);
    assert.ok(!login.stdout.includes(KEY));
    assert.match(login.stdout, /key ••••7890/);
    assert.ok(!login.stderr.includes(KEY));
    if (process.platform !== "win32") assert.equal(statSync(configPath()).mode & 0o777, 0o600);
    const who = cli(["whoami"]);
    assert.equal(who.status, 0);
    assert.ok(!who.stdout.includes(KEY));
    assert.match(who.stdout, /Signed in as samp…@example.com · Founder · key ••••7890/);
    assert.deepEqual(requests().map(r => r.url), [
      "https://www.guardvibe.dev/api/account/whoami",
      "https://www.guardvibe.dev/api/account/whoami",
    ]);
    clear();

    await mcp();
    assert.equal(requests().length, 1);
    assert.equal(requests()[0].auth, "Bearer " + KEY);
    assert.equal(requests()[0].body.project_name, "saved-project");
    assert.equal(requests()[0].body.findings[0].file_path, "sub/app.js");

    clear();
    const override = "another_test_key_0987654321";
    cli(["scan", ".", "--format", "json"], { GUARDVIBE_API_KEY: override, GUARDVIBE_TOKEN: "third_test_key_0123456789" });
    assert.equal(requests()[0].auth, "Bearer " + override);

    assert.equal(cli(["logout"]).status, 0);
    assert.equal(existsSync(configPath()), false);
    clear();
    cli(["scan", ".", "--format", "json"]);
    assert.deepEqual(requests(), []);
  });

  it("supports help and directory exclusions", () => {
    const help = cli(["scan", "--help"]);
    assert.equal(help.status, 0);
    assert.match(help.stdout, /--exclude/);
    const r = cli(["scan", ".", "--format", "agent", "--exclude", "sub"]);
    assert.equal(r.status, 0, r.stderr + r.stdout);
    assert.equal(JSON.parse(r.stdout).total, 0);
  });

  it("never includes absolute paths in uploaded metadata", () => {
    assert.equal(relativeSyncPath("/work/project/src/a.js", "/work/project"), "src/a.js");
    assert.equal(relativeSyncPath("/other/a.js", "/work/project"), "a.js");
    assert.equal(relativeSyncPath("../../a.js", "/work/project"), "a.js");
  });
});
