import { describe, it, before, after, beforeEach } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, rmSync, writeFileSync, existsSync, readFileSync, statSync } from "node:fs";
import { join, dirname } from "node:path";
import { tmpdir } from "node:os";
import { spawn, spawnSync } from "node:child_process";
import { PassThrough } from "node:stream";
import { readSecret } from "../../src/cli/sync-account.js";

const ROOT = join(dirname(new URL(import.meta.url).pathname), "..", "..");
const KEY = "test_dashboard_key_1234567890";
const PROMPT = "Paste your GuardVibe license key and press Enter:";
const SUCCESS = "Signed in as samp…@example.com · Founder · key ••••7890 · scans will sync to your dashboard";
let temp: string, home: string, log: string, preload: string;

function env(extra: Record<string, string> = {}): NodeJS.ProcessEnv {
  const base: NodeJS.ProcessEnv = {
    PATH: process.env.PATH || "",
    HOME: home,
    USERPROFILE: home,
    XDG_CONFIG_HOME: join(home, ".config"),
    APPDATA: join(home, "AppData"),
    GUARDVIBE_NO_UPDATE_CHECK: "1",
    NODE_NO_WARNINGS: "1",
    NODE_OPTIONS: "--require=" + preload,
    GV_TEST_LOG: log,
  };
  if (process.env.SystemRoot) base.SystemRoot = process.env.SystemRoot;
  return { ...base, ...extra };
}
const config = () => join(home, ".config", "guardvibe", "sync.json");
const requests = (): any[] => existsSync(log)
  ? readFileSync(log, "utf8").split("\n").filter(Boolean).map(line => JSON.parse(line)) : [];

function cli(args: string[], extra: Record<string, string> = {}, input?: string) {
  return spawnSync(process.execPath, [join(ROOT, "build", "cli.js"), ...args], {
    cwd: temp, env: env(extra), encoding: "utf8", timeout: 20000, input,
  });
}

function start(args: string[], extra: Record<string, string> = {}) {
  const child = spawn(process.execPath, [join(ROOT, "build", "cli.js"), ...args], {
    cwd: temp, env: env(extra), stdio: ["pipe", "pipe", "pipe"],
  });
  let output = "";
  child.stdout.on("data", d => { output += d.toString(); });
  child.stderr.on("data", d => { output += d.toString(); });
  const timer = setTimeout(() => child.kill("SIGKILL"), 15000);
  const done = new Promise<number | null>(resolve => child.on("close", code => {
    clearTimeout(timer);
    resolve(code);
  }));
  async function until(check: () => boolean): Promise<void> {
    const deadline = Date.now() + 8000;
    while (!check()) {
      if (Date.now() > deadline || child.exitCode !== null) {
        throw new Error("Timed out waiting for CLI: " + output);
      }
      await new Promise(resolve => setTimeout(resolve, 20));
    }
  }
  const count = () => output.split(PROMPT).length - 1;
  return { child, done, until, count, output: () => output };
}

const tty = { GV_TEST_TTY: "1" };

describe("Login prompt and verification", () => {
  before(() => {
    temp = mkdtempSync(join(tmpdir(), "guardvibe-login-"));
    home = join(temp, "home");
    log = join(temp, "requests.jsonl");
    preload = join(temp, "mock.cjs");
    mkdirSync(home);
    writeFileSync(join(temp, "app.js"), "const value = 1;\n");
    const NL = String.fromCharCode(10);
    writeFileSync(preload, [
      'const fs = require("fs");',
      'const log = value => fs.appendFileSync(process.env.GV_TEST_LOG, JSON.stringify(value) + String.fromCharCode(10));',
      'if (process.env.GV_TEST_TTY === "1") {',
      '  Object.defineProperty(process.stdin, "isTTY", { value: true });',
      '  process.stdin.setRawMode = function(mode) { this.isRaw = mode; return this; };',
      '  process.on("exit", () => fs.writeFileSync(process.env.GV_TEST_LOG + ".tty", String(Boolean(process.stdin.isRaw))));',
      '}',
      'globalThis.fetch = async (url, options = {}) => {',
      '  log({url:String(url), auth:options.headers && options.headers.Authorization, method:options.method});',
      '  const mode = process.env.GV_TEST_MODE || "ok";',
      '  if (mode === "offline") throw new Error("offline");',
      '  if (mode === "wait") { await new Promise((resolve,reject) => { const t=setTimeout(resolve,12000); options.signal.addEventListener("abort",()=>{clearTimeout(t);reject(new Error("aborted"));}); }); }',
      '  if (String(url).endsWith("/reports")) return new Response("{}", {status:201});',
      '  if (["invalid_key","expired_key","revoked_key"].includes(mode)) return new Response(JSON.stringify({error:mode}), {status:401});',
      '  return new Response(JSON.stringify({email_masked:"samp…@example.com",plan:"yearly",label:"Founder",key_last4:"7890"}), {status:200});',
      '};',
    ].join(NL));
  });
  beforeEach(() => {
    rmSync(join(home, ".config"), { recursive: true, force: true });
    rmSync(log, { force: true });
  });
  after(() => { rmSync(temp, { recursive: true, force: true }); });

  for (const args of [["login"], ["login", "-"]]) {
    it("prompts with masked input and finishes on Enter: " + args.join(" "), async () => {
      const run = start(args, tty);
      await run.until(() => run.count() === 1);
      run.child.stdin.write("  " + KEY + "x\u007f  \r");
      assert.equal(await run.done, 0, run.output());
      assert.ok(run.output().includes(SUCCESS), run.output());
      assert.ok(run.output().includes("•"));
      assert.ok(!run.output().includes(KEY));
      assert.equal(JSON.parse(readFileSync(config(), "utf8")).apiKey, KEY);
      assert.equal(readFileSync(log + ".tty", "utf8"), "false");
      if (process.platform !== "win32") assert.equal(statSync(config()).mode & 0o777, 0o600);
      assert.deepEqual(requests(), [{
        url: "https://www.guardvibe.dev/api/account/whoami", auth: "Bearer " + KEY, method: "GET",
      }]);
    });
  }

  it("retries empty and whitespace-only input and accepts a later key", async () => {
    const run = start(["login"], tty);
    await run.until(() => run.count() === 1);
    run.child.stdin.write("\r");
    await run.until(() => run.count() === 2);
    run.child.stdin.write("   \r");
    await run.until(() => run.count() === 3);
    assert.equal(requests().length, 0);
    run.child.stdin.write(KEY + "\r");
    assert.equal(await run.done, 0, run.output());
    assert.equal(run.output().split("No key entered. Paste your license key:").length - 1, 2);
    assert.equal(JSON.parse(readFileSync(config(), "utf8")).apiKey, KEY);
  });

  it("exits after three empty attempts without saving", async () => {
    const run = start(["login", "-"], tty);
    await run.until(() => run.count() === 1);
    run.child.stdin.write("\r");
    await run.until(() => run.count() === 2);
    run.child.stdin.write("  \r");
    await run.until(() => run.count() === 3);
    run.child.stdin.write("\r");
    assert.equal(await run.done, 1, run.output());
    assert.ok(run.output().includes("No key entered. Run \x60guardvibe login\x60 again when you have your key from https://www.guardvibe.dev/account/license"));
    assert.equal(existsSync(config()), false);
    assert.deepEqual(requests(), []);
  });

  it("cancels with Ctrl+C and restores the terminal", async () => {
    const run = start(["login"], tty);
    await run.until(() => run.count() === 1);
    run.child.stdin.write(KEY + "\u0003");
    assert.equal(await run.done, 130, run.output());
    assert.ok(run.output().endsWith("\n"));
    assert.ok(!run.output().includes(KEY));
    assert.equal(readFileSync(log + ".tty", "utf8"), "false");
    assert.equal(existsSync(config()), false);
    assert.deepEqual(requests(), []);
  });

  it("cancels while verifying without saving", { skip: process.platform === "win32" }, async () => {
    const run = start(["login", KEY], { GV_TEST_MODE: "wait" });
    await run.until(() => requests().length === 1);
    run.child.kill("SIGINT");
    assert.equal(await run.done, 130, run.output());
    assert.equal(existsSync(config()), false);
  });

  it("handles an injected stream and bracketed paste", async () => {
    const input: any = new PassThrough();
    const modes: boolean[] = [];
    input.setRawMode = (mode: boolean) => { modes.push(mode); };
    let output = "";
    const result = readSecret(input, { write: text => { output += text; } });
    input.write("\u001b[200~" + KEY + "\u001b[201~\n");
    assert.deepEqual(await result, { status: "ok", key: KEY });
    assert.deepEqual(modes, [true, false]);
    assert.ok(!output.includes(KEY));
  });

  it("works in a real pseudo-terminal", { skip: process.platform === "win32" || spawnSync("python3", ["--version"]).status !== 0 }, () => {
    const script = join(temp, "terminal-driver.py");
    writeFileSync(script, [
      "import os, pty, sys, time, select, json",
      "pid, fd = pty.fork()",
      "if pid == 0:",
      "    os.execv(sys.argv[1], sys.argv[1:])",
      "out = b''",
      "sent = False",
      "deadline = time.time() + 12",
      "while time.time() < deadline:",
      "    r, _, _ = select.select([fd], [], [], 0.1)",
      "    if r:",
      "        try:",
      "            data = os.read(fd, 4096)",
      "        except OSError:",
      "            break",
      "        if not data:",
      "            break",
      "        out += data",
      "        if not sent and b'press Enter:' in out:",
      "            os.write(fd, os.environ['GV_PTY_INPUT'].encode())",
      "            sent = True",
      "waited, status = os.waitpid(pid, os.WNOHANG)",
      "for _ in range(20):",
      "    if waited:",
      "        break",
      "    time.sleep(0.05)",
      "    waited, status = os.waitpid(pid, os.WNOHANG)",
      "if not waited:",
      "    os.kill(pid, 9)",
      "    _, status = os.waitpid(pid, 0)",
      "code = os.WEXITSTATUS(status) if os.WIFEXITED(status) else -os.WTERMSIG(status)",
      "print(json.dumps({'code': code, 'output': out.decode('utf8', 'replace')}))",
    ].join("\n"));
    const r = spawnSync("python3", [script, process.execPath, join(ROOT, "build", "cli.js"), "login"], {
      cwd: temp, env: env({ GV_PTY_INPUT: KEY + "\r" }), encoding: "utf8", timeout: 20000,
    });
    assert.equal(r.status, 0, r.stderr);
    const result = JSON.parse(r.stdout);
    assert.equal(result.code, 0, result.output);
    assert.ok(result.output.includes(PROMPT));
    assert.ok(result.output.includes(SUCCESS), result.output);
    assert.ok(!result.output.includes(KEY));
    assert.equal(JSON.parse(readFileSync(config(), "utf8")).apiKey, KEY);
  });

  it("reads piped input and accepts whitespace around the key", () => {
    const r = cli(["login", "-"], {}, "  " + KEY + String.fromCharCode(10) + "  " + String.fromCharCode(10));
    assert.equal(r.status, 0, r.stderr);
    assert.ok(!(r.stdout + r.stderr).includes(PROMPT));
    assert.equal(JSON.parse(readFileSync(config(), "utf8")).apiKey, KEY);
  });

  it("accepts a key argument in a terminal", async () => {
    const run = start(["login", "  " + KEY + "  "], tty);
    assert.equal(await run.done, 0, run.output());
    assert.ok(!run.output().includes(PROMPT));
    assert.ok(run.output().includes(SUCCESS));
  });

  it("rejects invalid key formats without a request", () => {
    for (const key of ["short", "invalid key with spaces"]) {
      const r = cli(["login", key]);
      assert.equal(r.status, 1);
      assert.match(r.stderr, /Invalid license key format/);
      assert.equal(existsSync(config()), false);
    }
    assert.deepEqual(requests(), []);
  });

  for (const [mode, message] of [
    ["invalid_key", /license key was rejected/],
    ["expired_key", /has expired/],
    ["revoked_key", /has been revoked/],
    ["offline", /Network error/],
  ] as const) {
    it("does not save the key after " + mode, () => {
      const r = cli(["login", KEY], { GV_TEST_MODE: mode });
      assert.equal(r.status, 1);
      assert.match(r.stderr, message);
      assert.match(r.stderr, /Nothing was saved/);
      assert.ok(!(r.stdout + r.stderr).includes(KEY));
      assert.equal(existsSync(config()), false);

      assert.equal(cli(["login", KEY]).status, 0);
      const before = readFileSync(config(), "utf8");
      const again = cli(["login", "replacement_key_1234567890"], { GV_TEST_MODE: mode });
      assert.equal(again.status, 1);
      assert.equal(readFileSync(config(), "utf8"), before);
    });
  }

  it("shows account details in whoami and falls back when offline", () => {
    for (const name of ["GUARDVIBE_API_KEY", "GUARDVIBE_TOKEN"]) {
      const r = cli(["whoami"], { [name]: KEY, CI: "true" });
      assert.equal(r.status, 0, r.stderr);
      assert.ok(r.stdout.includes(SUCCESS));
      assert.ok(r.stdout.includes("Source: " + name));
    }
    const offline = cli(["whoami"], { GUARDVIBE_API_KEY: KEY, GV_TEST_MODE: "offline" });
    assert.equal(offline.status, 0);
    assert.match(offline.stdout, /Dashboard sync is on/);
    assert.match(offline.stdout, /Source: GUARDVIBE_API_KEY/);
    assert.ok(!(offline.stdout + offline.stderr).includes(KEY));
    const rejected = cli(["whoami"], { GUARDVIBE_API_KEY: KEY, GV_TEST_MODE: "revoked_key" });
    assert.equal(rejected.status, 1);
    assert.match(rejected.stderr, /has been revoked/);
  });

  it("makes no requests without a key", () => {
    const who = cli(["whoami"]);
    assert.equal(who.status, 0);
    assert.match(who.stdout, /Dashboard sync is off/);
    assert.equal(cli(["login", "--status"]).status, 0);
    assert.equal(cli(["login"]).status, 1);
    assert.equal(cli(["login", "-"], {}, "").status, 1);
    cli(["scan", ".", "--format", "json"]);
    assert.deepEqual(requests(), []);
  });
});
