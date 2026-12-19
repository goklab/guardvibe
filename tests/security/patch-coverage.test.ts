import { afterEach, describe, it } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "child_process";
import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "fs";
import { homedir, tmpdir } from "os";
import { join } from "path";
import { pathToFileURL } from "url";
import {
  constrainMcpPath,
  getAllowedRoots,
  isSensitiveHomePath,
  lstatOrNull,
  mcpPathError,
  resetAllowedRoots,
  resolveSafePath,
  rootsFromFileUris,
  setAllowedRoots,
} from "../../src/utils/safe-path.js";
import { walkJsFiles } from "../../src/utils/safe-walk.js";
import { walkDirectory } from "../../src/utils/walk-directory.js";
import { redactSecret, redactSecretAssignment } from "../../src/utils/redact-secret.js";
import { detectConfigDrift, loadConfig, resetConfigCache } from "../../src/utils/config.js";
import { discoverPlugins, pluginsEnabled, validatePlugin } from "../../src/plugins/loader.js";
import { reviewPr } from "../../src/tools/review-pr.js";
import { scanContent, scanSecrets } from "../../src/tools/scan-secrets.js";
import { secretPatterns } from "../../src/data/secret-patterns.js";
import { runFullAudit } from "../../src/tools/full-audit.js";
import { getAddedLinesForDiff, isSafeGitRef, resolveGitCommit } from "../../src/tools/diff-aware.js";
import { collectImportedPackages } from "../../src/tools/reachability.js";
import {
  baseUrlLocalNames,
  collectDeclaredPackages,
  collectStatementImports,
} from "../../src/tools/scan-hallucinated.js";

const tempDirs: string[] = [];
const previousAllow = process.env.GUARDVIBE_ALLOW_PLUGINS;

function tempDir(prefix: string, parent: string = tmpdir()): string {
  const dir = mkdtempSync(join(parent, prefix));
  tempDirs.push(dir);
  return dir;
}

function restoreEnv(name: string, previous: string | undefined): void {
  if (previous === undefined) delete process.env[name];
  else process.env[name] = previous;
}

function initGitRepo(dir: string): void {
  execFileSync("git", ["init"], { cwd: dir });
  execFileSync("git", ["config", "user.email", "test@test.com"], { cwd: dir });
  execFileSync("git", ["config", "user.name", "Test"], { cwd: dir });
}

afterEach(() => {
  resetAllowedRoots();
  resetConfigCache();
  restoreEnv("GUARDVIBE_ALLOW_PLUGINS", previousAllow);
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    try { chmodSync(dir, 0o755); } catch { /* ignore */ }
    rmSync(dir, { recursive: true, force: true });
  }
});

describe("safe-path remaining branches", () => {
  it("falls back when a configured root cannot be realpath'd", () => {
    const missing = join(tmpdir(), "gv-missing-root-", String(Date.now()));
    setAllowedRoots([missing]);
    assert.deepEqual(getAllowedRoots().length, 1);
    setAllowedRoots([]);
    assert.equal(getAllowedRoots()[0], process.cwd());
  });

  it("parses MCP root URIs and ignores malformed values", () => {
    const root = tempDir("gv-uri-");
    const roots = rootsFromFileUris([
      pathToFileURL(root).href,
      root,
      "relative/not-a-root",
      "file://%E0%A4%A",
    ]);
    assert.ok(roots.includes(root) || roots.some((value) => value.endsWith(root.split("/").pop()!)));
    assert.equal(roots.includes("relative/not-a-root"), false);
  });

  it("rejects empty and NUL-containing paths", () => {
    assert.equal(resolveSafePath("").ok, false);
    assert.equal(resolveSafePath("   ").ok, false);
    assert.equal(resolveSafePath("app.ts\0.txt").ok, false);
    assert.equal(mcpPathError(""), "Path is required.");
    assert.equal(mcpPathError(join(process.cwd(), "package.json")), null);
  });

  it("resolves missing files through the parent directory", () => {
    const root = tempDir("gv-missing-");
    setAllowedRoots([root]);
    const missing = join(root, "does-not-exist.ts");
    const result = resolveSafePath(missing);
    assert.equal(result.ok, true);
    assert.equal(constrainMcpPath(missing), result.path);
    assert.throws(() => constrainMcpPath(join(tmpdir(), "outside-gv.ts")), /outside the allowed project roots/);
  });

  it("resolves a missing nested path when the parent is also missing", () => {
    const root = tempDir("gv-nested-miss-");
    setAllowedRoots([root]);
    const nested = join(root, "no-such-dir", "file.ts");
    const result = resolveSafePath(nested);
    assert.equal(result.ok, true);
  });

  it("flags sensitive home paths and ignores paths outside home", () => {
    assert.equal(isSensitiveHomePath(homedir()), true);
    assert.equal(isSensitiveHomePath(join(homedir(), ".ssh", "id_rsa")), true);
    assert.equal(isSensitiveHomePath(join(homedir(), ".npmrc")), true);
    assert.equal(isSensitiveHomePath(join(tmpdir(), "gv-not-home")), false);
    assert.equal(isSensitiveHomePath(join(homedir(), "projects", "app.ts")), false);
  });

  it("returns null from lstatOrNull for a missing path", () => {
    const root = tempDir("gv-lstat-");
    const file = join(root, "app.ts");
    writeFileSync(file, "export const x = 1;\n");
    assert.ok(lstatOrNull(file));
    assert.equal(lstatOrNull(join(root, "missing.ts")), null);
  });
});

describe("symlink-safe walkers remaining branches", () => {
  it("returns no files when the walk root is missing, a file, or a symlink", () => {
    const root = tempDir("gv-walk-root-");
    const file = join(root, "app.ts");
    writeFileSync(file, "export const x = 1;\n");
    assert.deepEqual(walkJsFiles(join(root, "missing")), []);
    assert.deepEqual(walkJsFiles(file), []);
    const link = join(root, "alias");
    symlinkSync(root, link);
    assert.deepEqual(walkJsFiles(link), []);
  });

  it("honors maxFiles, skip dirs, custom extensions, and oversized files", () => {
    const root = tempDir("gv-walk-opts-");
    mkdirSync(join(root, "skipme"));
    writeFileSync(join(root, "a.ts"), "export const a = 1;\n");
    writeFileSync(join(root, "b.ts"), "export const b = 1;\n");
    writeFileSync(join(root, "c.py"), "print(1)\n");
    writeFileSync(join(root, "skipme", "hidden.ts"), "export const hidden = 1;\n");
    writeFileSync(join(root, "huge.ts"), "x".repeat(200));

    const limited = walkJsFiles(root, { maxFiles: 1 });
    assert.equal(limited.length, 1);

    const skipped = walkJsFiles(root, { skipDirs: new Set(["skipme"]) });
    assert.equal(skipped.some((file) => file.path.includes("hidden.ts")), false);

    const python = walkJsFiles(root, { extensions: /\.py$/ });
    assert.equal(python.length, 1);
    assert.equal(python[0].path, "c.py");

    const small = walkJsFiles(root, { maxFileSize: 50 });
    assert.equal(small.some((file) => file.path === "huge.ts"), false);
  });

  it("skips unreadable directories and files", () => {
    const root = tempDir("gv-walk-perm-");
    const lockedDir = join(root, "locked");
    mkdirSync(lockedDir);
    writeFileSync(join(lockedDir, "secret.ts"), "export const x = 1;\n");
    const unreadable = join(root, "blocked.ts");
    writeFileSync(unreadable, "export const y = 1;\n");
    writeFileSync(join(root, "ok.ts"), "export const z = 1;\n");

    chmodSync(lockedDir, 0o000);
    chmodSync(unreadable, 0o000);
    try {
      const files = walkJsFiles(root);
      assert.equal(files.some((file) => file.path === "ok.ts"), true);
      assert.equal(files.some((file) => file.path.includes("secret.ts")), false);
    } finally {
      chmodSync(lockedDir, 0o755);
      chmodSync(unreadable, 0o644);
    }

    const noExec = join(root, "noexec");
    mkdirSync(noExec);
    writeFileSync(join(noExec, "hidden.ts"), "export const hidden = 1;\n");
    chmodSync(noExec, 0o400);
    try {
      const files = walkJsFiles(root);
      assert.equal(files.some((file) => file.path.includes("hidden.ts")), false);
    } finally {
      chmodSync(noExec, 0o755);
    }
  });

  it("walkDirectory skips unreadable entries and collects Dockerfiles", () => {
    const root = tempDir("gv-dirwalk-");
    writeFileSync(join(root, "Dockerfile"), "FROM node:22\n");
    writeFileSync(join(root, "app.ts"), "export const x = 1;\n");
    const blocked = join(root, "blocked.ts");
    writeFileSync(blocked, "export const y = 1;\n");
    chmodSync(root, 0o400);
    try {
      const results: string[] = [];
      walkDirectory(root, true, new Set(), results);
      assert.equal(Array.isArray(results), true);
    } finally {
      chmodSync(root, 0o755);
    }

    const results: string[] = [];
    const unsupported: string[] = [];
    walkDirectory(root, false, new Set(), results, unsupported);
    assert.equal(results.some((file) => file.endsWith("Dockerfile")), true);
    assert.equal(results.some((file) => file.endsWith("app.ts")), true);
  });
});

describe("secret redaction remaining branches", () => {
  it("redacts short and empty values without leaking characters", () => {
    assert.equal(redactSecret(""), "");
    assert.equal(redactSecret("abcd"), "… (4 ch)");
    assert.equal(redactSecret("ab"), "… (2 ch)");
    assert.match(redactSecret("abcdef"), /…/);
  });

  it("redacts assignment lines and falls back for free-form text", () => {
    const assigned = redactSecretAssignment('API_KEY="supersecretvalue"');
    assert.equal(assigned.includes("supersecretvalue"), false);
    assert.match(assigned, /^API_KEY="/);
    const quoted = redactSecretAssignment("TOKEN: 'abcdefgh'");
    assert.equal(quoted.includes("abcdefgh"), false);
    const plain = redactSecretAssignment("not an assignment line with a secret");
    assert.equal(plain.includes("not an assignment line with a secret"), false);
  });
});

describe("plugin loader remaining branches", () => {
  it("reports whether plugin loading is enabled", () => {
    delete process.env.GUARDVIBE_ALLOW_PLUGINS;
    assert.equal(pluginsEnabled(), false);
    process.env.GUARDVIBE_ALLOW_PLUGINS = "1";
    assert.equal(pluginsEnabled(), true);
  });

  it("rejects a non-object plugin", () => {
    const result = validatePlugin(null);
    assert.equal(result.valid, false);
  });

  it("records invalid tools that do not collide with built-ins", () => {
    const result = validatePlugin({
      name: "tools",
      version: "1.0.0",
      tools: [{ name: "custom_ok" }, { name: "custom_tool", handler: async () => "ok", description: "d", schema: {} }],
    });
    assert.equal(result.tools.length, 1);
    assert.ok(result.errors.some((error) => error.includes("custom_ok")));
  });

  it("loads an opt-in local plugin and records validation warnings", async () => {
    process.env.GUARDVIBE_ALLOW_PLUGINS = "1";
    const projectDir = tempDir("gv-plugin-load-");
    writeFileSync(join(projectDir, "plugin.mjs"), `
      export default {
        name: "local-plugin",
        version: "1.0.0",
        rules: [
          { id: "LOC1", name: "Local", severity: "low", owasp: "A05:2025", description: "d", pattern: /x/g, languages: ["javascript"], fix: "f" },
          { id: "BAD1", name: "Bad" },
        ],
        tools: [{ name: "custom_local", description: "d", schema: {}, handler: async () => "ok" }],
      };
    `);

    const result = await discoverPlugins(projectDir, ["./plugin.mjs"]);
    assert.deepEqual(result.loaded, ["./plugin.mjs"]);
    assert.equal(result.rules.some((rule) => rule.id === "LOC1"), true);
    assert.ok(result.errors.some((error) => error.includes("BAD1")));
  });

  it("rejects traversal, NUL, invalid package names, and missing entries", async () => {
    process.env.GUARDVIBE_ALLOW_PLUGINS = "1";
    const projectDir = tempDir("gv-plugin-badspec-");
    const traversal = await discoverPlugins(projectDir, ["../evil.mjs", "foo\0bar", "not a package!!!", "./missing.mjs"]);
    assert.equal(traversal.loaded.length, 0);
    assert.ok(traversal.errors.length >= 3);
  });

  it("loads a convention plugin, including scoped packages and symlink installs", async () => {
    process.env.GUARDVIBE_ALLOW_PLUGINS = "1";
    const projectDir = tempDir("gv-plugin-conv-");
    const pkgDir = join(projectDir, "node_modules", "guardvibe-rules-demo");
    mkdirSync(pkgDir, { recursive: true });
    writeFileSync(join(pkgDir, "package.json"), JSON.stringify({ name: "guardvibe-rules-demo", version: "1.0.0", main: "index.js" }));
    writeFileSync(join(pkgDir, "index.js"), `
      export default { name: "guardvibe-rules-demo", version: "1.0.0", rules: [] };
    `);

    const scopedDir = join(projectDir, "node_modules", "@guardvibe", "rules-scoped");
    mkdirSync(scopedDir, { recursive: true });
    writeFileSync(join(scopedDir, "package.json"), JSON.stringify({ name: "@guardvibe/rules-scoped", version: "1.0.0", main: "index.js" }));
    writeFileSync(join(scopedDir, "index.js"), `
      export default { name: "@guardvibe/rules-scoped", version: "1.0.0", rules: [] };
    `);

    const brokenPkg = join(projectDir, "node_modules", "guardvibe-rules-brokenpkg");
    mkdirSync(brokenPkg, { recursive: true });
    writeFileSync(join(brokenPkg, "package.json"), "{ not json");
    writeFileSync(join(brokenPkg, "index.js"), `
      export default { name: "guardvibe-rules-brokenpkg", version: "1.0.0", rules: [] };
    `);

    const realPlugin = join(projectDir, "vendor-plugin");
    mkdirSync(realPlugin);
    writeFileSync(join(realPlugin, "index.js"), `
      export default { name: "vendor-plugin", version: "1.0.0", rules: [] };
    `);
    mkdirSync(join(projectDir, "node_modules"), { recursive: true });
    symlinkSync(realPlugin, join(projectDir, "node_modules", "guardvibe-rules-linked"));

    const result = await discoverPlugins(projectDir);
    assert.ok(result.loaded.includes("guardvibe-rules-demo"));
    assert.ok(result.loaded.includes("@guardvibe/rules-scoped"));
    assert.ok(result.loaded.includes("guardvibe-rules-linked"));
    assert.equal(result.loaded.includes("guardvibe-rules-brokenpkg"), false);
  });

  it("refuses plugins whose package main escapes or cannot be imported", async () => {
    process.env.GUARDVIBE_ALLOW_PLUGINS = "1";
    const projectDir = tempDir("gv-plugin-badmain-");
    const missingMain = join(projectDir, "node_modules", "guardvibe-rules-missing");
    mkdirSync(missingMain, { recursive: true });
    writeFileSync(join(missingMain, "package.json"), JSON.stringify({ main: "does-not-exist.js" }));

    const throwing = join(projectDir, "throws.mjs");
    writeFileSync(throwing, `throw new Error("boom");\n`);

    const invalid = join(projectDir, "invalid.mjs");
    writeFileSync(invalid, `export default { version: "1.0.0" };\n`);

    const outside = tempDir("gv-plugin-out-");
    writeFileSync(join(outside, "index.js"), `export default { name: "out", version: "1.0.0", rules: [] };\n`);
    const escapePkg = join(projectDir, "node_modules", "guardvibe-rules-escape");
    mkdirSync(escapePkg, { recursive: true });
    writeFileSync(join(escapePkg, "package.json"), JSON.stringify({ main: "index.js" }));
    symlinkSync(join(outside, "index.js"), join(escapePkg, "index.js"));

    const result = await discoverPlugins(projectDir, ["./throws.mjs", "./invalid.mjs"]);
    assert.equal(result.loaded.includes("guardvibe-rules-missing"), false);
    assert.equal(result.loaded.includes("./throws.mjs"), false);
    assert.equal(result.loaded.includes("./invalid.mjs"), false);
    assert.equal(result.loaded.includes("guardvibe-rules-escape"), false);
    assert.ok(result.errors.length > 0);
  });
});

describe("config remaining branches", () => {
  it("parses scoring and slopscan settings from .guardviberc", () => {
    const dir = tempDir("gv-cfg-parse-");
    writeFileSync(join(dir, ".guardviberc"), JSON.stringify({
      scoring: { densityModel: "exponential" },
      slopscan: { online: false, allow: ["internal-pkg"] },
    }));
    const config = loadConfig(dir);
    assert.equal(config.scoring?.densityModel, "exponential");
    assert.equal(config.slopscan?.online, false);
    assert.deepEqual(config.slopscan?.allow, ["internal-pkg"]);
  });

  it("walks up to HOME when the start directory is inside the home tree", () => {
    const parent = tempDir("gv-home-walk-", homedir());
    const child = join(parent, "child");
    mkdirSync(child);
    writeFileSync(join(parent, ".guardviberc"), JSON.stringify({ rules: { disable: ["VG001"] } }));
    const config = loadConfig(child);
    assert.deepEqual(config.rules.disable, ["VG001"]);
  });

  it("falls back when CI base config is missing, invalid, or the requested base is unsafe", () => {
    const repo = tempDir("gv-ci-fallback-");
    initGitRepo(repo);
    writeFileSync(join(repo, "app.ts"), "export const x = 1;\n");
    execFileSync("git", ["add", "."], { cwd: repo });
    execFileSync("git", ["commit", "-m", "init"], { cwd: repo });
    execFileSync("git", ["branch", "-M", "main"], { cwd: repo });

    const previousCwd = process.cwd();
    const previousSafe = process.env.GUARDVIBE_CI_SAFE_CONFIG;
    const previousBase = process.env.GUARDVIBE_CI_BASE;
    const previousGh = process.env.GITHUB_BASE_REF;
    try {
      process.chdir(repo);
      process.env.GUARDVIBE_CI_SAFE_CONFIG = "1";
      process.env.GUARDVIBE_CI_BASE = "--output=/tmp/x";
      process.env.GITHUB_BASE_REF = "does-not-exist";
      resetConfigCache();
      const missing = loadConfig(repo);
      assert.deepEqual(missing.rules.disable, []);
      const drift = detectConfigDrift(repo);
      assert.equal(drift.changed, false);

      execFileSync("git", ["checkout", "-b", "feature"], { cwd: repo });
      writeFileSync(join(repo, ".guardviberc"), "{ not json");
      execFileSync("git", ["add", ".guardviberc"], { cwd: repo });
      execFileSync("git", ["commit", "-m", "bad config"], { cwd: repo });
      execFileSync("git", ["checkout", "main"], { cwd: repo });
      process.env.GUARDVIBE_CI_BASE = "feature";
      resetConfigCache();
      const invalid = loadConfig(repo);
      assert.deepEqual(invalid.rules.disable, []);
    } finally {
      process.chdir(previousCwd);
      restoreEnv("GUARDVIBE_CI_SAFE_CONFIG", previousSafe);
      restoreEnv("GUARDVIBE_CI_BASE", previousBase);
      restoreEnv("GITHUB_BASE_REF", previousGh);
      resetConfigCache();
    }
  });
});

describe("review_pr remaining error formats", () => {
  it("reports invalid and missing base refs in every output format", () => {
    const dir = tempDir("gv-pr-formats-");
    initGitRepo(dir);
    writeFileSync(join(dir, "app.ts"), "export const x = 1;\n");
    execFileSync("git", ["add", "."], { cwd: dir });
    execFileSync("git", ["commit", "-m", "init"], { cwd: dir });
    execFileSync("git", ["branch", "-M", "main"], { cwd: dir });

    assert.match(reviewPr(dir, "-n", "markdown"), /Invalid base ref/);
    assert.equal(reviewPr(dir, "-n", "annotations"), "[]");
    assert.match(reviewPr(dir, "no-such-ref", "markdown"), /not found/);
    const missingJson = JSON.parse(reviewPr(dir, "no-such-ref", "json"));
    assert.match(missingJson.error, /not found/);
    assert.equal(reviewPr(dir, "no-such-ref", "annotations"), "[]");
  });
});

describe("secret scan remaining branches", () => {
  it("advances past a zero-length secret pattern match", () => {
    const original = secretPatterns[0].pattern;
    secretPatterns[0].pattern = /(?:)/g;
    try {
      const started = Date.now();
      const findings = scanContent("abc", "zero.ts");
      assert.ok(Date.now() - started < 1000);
      assert.equal(Array.isArray(findings), true);
    } finally {
      secretPatterns[0].pattern = original;
    }
  });

  it("refuses to scan a symlink path", () => {
    const dir = tempDir("gv-secret-link-");
    writeFileSync(join(dir, "app.ts"), "export const x = 1;\n");
    const link = join(dir, "alias.ts");
    symlinkSync(join(dir, "app.ts"), link);
    const report = scanSecrets(link);
    assert.match(report, /Could not access path/);
  });

  it("raises untracked medium secrets and prints them in markdown", () => {
    const repo = tempDir("gv-untracked-md-");
    initGitRepo(repo);
    writeFileSync(join(repo, "README.md"), "hello\n");
    execFileSync("git", ["add", "README.md"], { cwd: repo });
    execFileSync("git", ["commit", "-m", "init"], { cwd: repo });
    writeFileSync(join(repo, "config.ts"), 'export const key = "pk_live_abcdefghijklmnopqrstuvwxyz";\n');

    const parsed = JSON.parse(scanSecrets(repo, true, "json"));
    const finding = parsed.findings.find((item: { provider: string }) => item.provider === "Stripe Publishable Live Key");
    assert.ok(finding);
    assert.equal(finding.gitStatus, "untracked-unignored");
    assert.equal(finding.severity, "high");

    const markdown = scanSecrets(repo, true, "markdown");
    assert.match(markdown, /Untracked secrets/);
    assert.match(markdown, /Stripe Publishable Live Key/);
  });
});

describe("full audit config drift", () => {
  it("records a high finding when the working-tree config drifts from the CI base", async () => {
    const repo = tempDir("gv-audit-drift-");
    initGitRepo(repo);
    writeFileSync(join(repo, ".guardviberc"), JSON.stringify({ rules: { disable: [] } }));
    writeFileSync(join(repo, "app.ts"), "export const x = 1;\n");
    execFileSync("git", ["add", "."], { cwd: repo });
    execFileSync("git", ["commit", "-m", "init"], { cwd: repo });
    execFileSync("git", ["branch", "-M", "main"], { cwd: repo });
    writeFileSync(join(repo, ".guardviberc"), JSON.stringify({ rules: { disable: ["VG001"] } }));

    const previousCwd = process.cwd();
    const previousSafe = process.env.GUARDVIBE_CI_SAFE_CONFIG;
    const previousBase = process.env.GUARDVIBE_CI_BASE;
    try {
      process.chdir(repo);
      process.env.GUARDVIBE_CI_SAFE_CONFIG = "1";
      process.env.GUARDVIBE_CI_BASE = "main";
      resetConfigCache();
      const result = await runFullAudit(repo, { skipDeps: true, skipSecrets: true });
      const configSection = result.sections.find((section) => section.name === "config");
      assert.ok(configSection?.sectionFindings?.some((finding) => finding.ruleId === "CONFIG:GUARDVIBERC_DRIFT"));
    } finally {
      process.chdir(previousCwd);
      restoreEnv("GUARDVIBE_CI_SAFE_CONFIG", previousSafe);
      restoreEnv("GUARDVIBE_CI_BASE", previousBase);
      resetConfigCache();
    }
  });
});

describe("remaining patch branch coverage", () => {
  it("covers git-ref edge cases used by diff-aware scanning", () => {
    assert.equal(isSafeGitRef(""), false);
    assert.equal(isSafeGitRef("a".repeat(257)), false);
    assert.equal(isSafeGitRef(undefined as unknown as string), false);
    const dir = tempDir("gv-diff-edge-");
    initGitRepo(dir);
    writeFileSync(join(dir, "app.ts"), "export const x = 1;\n");
    execFileSync("git", ["add", "."], { cwd: dir });
    execFileSync("git", ["commit", "-m", "init"], { cwd: dir });
    assert.equal(resolveGitCommit(dir, "-n"), null);
    assert.equal(getAddedLinesForDiff("no-such-ref", "app.ts", dir).size, 0);
  });

  it("covers config parser fallbacks and CI drift without a usable base", () => {
    const dir = tempDir("gv-cfg-fallbacks-");
    writeFileSync(join(dir, ".guardviberc"), JSON.stringify({
      scan: { maxFileSize: "big" },
      compliance: { frameworks: "SOC2", exceptions: "none" },
      authExceptions: "public",
      scoring: { densityModel: "linear" },
      slopscan: { online: "yes", allow: "pkg" },
    }));
    const parsed = loadConfig(dir);
    assert.equal(parsed.scan.maxFileSize, 500 * 1024);
    assert.deepEqual(parsed.compliance?.frameworks, []);
    assert.equal(parsed.compliance?.failOn, "high");
    assert.deepEqual(parsed.compliance?.exceptions, []);
    assert.equal(parsed.authExceptions, undefined);
    assert.equal(parsed.scoring?.densityModel, "linear");
    assert.equal(parsed.slopscan?.online, undefined);
    assert.equal(parsed.slopscan?.allow, undefined);

    const repo = tempDir("gv-ci-nobase-");
    initGitRepo(repo);
    writeFileSync(join(repo, ".guardviberc"), JSON.stringify({ rules: { disable: [] } }));
    const previousCwd = process.cwd();
    const previousSafe = process.env.GUARDVIBE_CI_SAFE_CONFIG;
    const previousBase = process.env.GUARDVIBE_CI_BASE;
    try {
      process.chdir(repo);
      process.env.GUARDVIBE_CI_SAFE_CONFIG = "1";
      process.env.GUARDVIBE_CI_BASE = "missing-base";
      resetConfigCache();
      const drift = detectConfigDrift(repo);
      assert.equal(drift.changed, false);
      const config = loadConfig(repo);
      assert.deepEqual(config.rules.disable, []);
    } finally {
      process.chdir(previousCwd);
      restoreEnv("GUARDVIBE_CI_SAFE_CONFIG", previousSafe);
      restoreEnv("GUARDVIBE_CI_BASE", previousBase);
      resetConfigCache();
    }
  });

  it("covers walker, secret, plugin, and path-root branch edges", async () => {
    const root = tempDir("gv-branch-walk-");
    writeFileSync(join(root, "app.ts"), "export const x = 1;\n");
    writeFileSync(join(root, "app.min.js"), "export const min = 1;\n");
    const outside = tempDir("gv-branch-out-");
    writeFileSync(join(outside, "leak.ts"), "export const leaked = true;\n");
    symlinkSync(join(outside, "leak.ts"), join(root, "alias.ts"));
    mkdirSync(join(root, "nested"));
    writeFileSync(join(root, "nested", "child.ts"), "export const child = 1;\n");

    const fifoRoot = tempDir("gv-fifo-");
    writeFileSync(join(fifoRoot, "ok.ts"), "export const ok = 1;\n");
    execFileSync("mkfifo", [join(fifoRoot, "pipe.ts")]);
    const fifoWalk = walkJsFiles(fifoRoot);
    assert.equal(fifoWalk.some((file) => file.path === "ok.ts"), true);
    assert.equal(fifoWalk.some((file) => file.path === "pipe.ts"), false);

    assert.deepEqual(walkJsFiles(root, { maxFiles: 0 }), []);
    const walked = walkJsFiles(root);
    assert.equal(walked.some((file) => file.path === "alias.ts"), false);

    const fileRootResults: string[] = [];
    walkDirectory(join(root, "app.ts"), true, new Set(), fileRootResults);
    assert.deepEqual(fileRootResults, []);
    const linkRoot = join(root, "root-link");
    symlinkSync(root, linkRoot);
    walkDirectory(linkRoot, true, new Set(), fileRootResults);
    assert.deepEqual(fileRootResults, []);

    writeFileSync(join(root, ".env"), "TOKEN=abc\n");
    symlinkSync(join(root, ".env"), join(root, ".env.link"));
    const secrets = JSON.parse(scanSecrets(root, true, "json"));
    assert.equal(Array.isArray(secrets.findings), true);

    const tsconfigDir = tempDir("gv-branch-ts-");
    writeFileSync(join(tsconfigDir, "tsconfig.json"), JSON.stringify({ compilerOptions: { baseUrl: ".", paths: { "@app/*": ["src/*"] } } }));
    mkdirSync(join(tsconfigDir, "src"));
    writeFileSync(join(tsconfigDir, "src", "index.ts"), "import leaked from 'alias';\n");
    writeFileSync(join(tsconfigDir, "package.json"), JSON.stringify({ name: "demo", dependencies: { leftpad: "1.0.0" } }));
    symlinkSync(join(outside, "leak.ts"), join(tsconfigDir, "src", "alias.ts"));
    symlinkSync(join(tsconfigDir, "package.json"), join(tsconfigDir, "pkg-link.json"));
    const noExec = join(tsconfigDir, "noexec");
    mkdirSync(noExec);
    writeFileSync(join(noExec, "hidden.ts"), "import fs from 'fs';\n");
    chmodSync(noExec, 0o400);
    try {
      const local = baseUrlLocalNames(tsconfigDir);
      assert.equal(local.has("src"), true);
      collectStatementImports(tsconfigDir);
      collectDeclaredPackages(tsconfigDir);
      collectImportedPackages(tsconfigDir);
    } finally {
      chmodSync(noExec, 0o755);
    }

    process.env.GUARDVIBE_ALLOW_PLUGINS = "1";
    const missingBase = await discoverPlugins(join(tmpdir(), "gv-missing-plugin-base"), ["./plugin.mjs"]);
    assert.equal(missingBase.loaded.length, 0);

    const allowed = tempDir("gv-empty-roots-");
    writeFileSync(join(allowed, "app.ts"), "export const x = 1;\n");
    const previous = process.cwd();
    try {
      process.chdir(allowed);
      resetAllowedRoots();
      const result = resolveSafePath(join(allowed, "app.ts"), []);
      assert.equal(result.ok, true);
    } finally {
      process.chdir(previous);
    }

    await runFullAudit(root, { skipDeps: true, skipSecrets: true });
  });
});
