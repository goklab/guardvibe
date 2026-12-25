/**
 * Regression coverage for the 2026-12-25 end-to-end audit (P0 / P1 / P2).
 */
import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, rmSync, writeFileSync, existsSync, readFileSync } from "fs";
import { join, dirname } from "path";
import { spawnSync } from "child_process";
import { tmpdir } from "os";
import { fileURLToPath } from "url";
import { scanDirectory } from "../../src/tools/scan-directory.js";
import { analyzeFileSecurity } from "../../src/tools/file-security.js";
import { analyzeCode } from "../../src/tools/check-code.js";
import { buildAgentReport } from "../../src/tools/agent-output.js";
import { detectOffline } from "../../src/tools/scan-hallucinated.js";
import { analyzeAuthCoverage } from "../../src/tools/auth-coverage.js";
import { doctor } from "../../src/tools/doctor.js";
import { recordScan } from "../../src/lib/stats.js";
import { securePrompt } from "../../src/tools/secure-prompt.js";
import { formatAuditResult, runFullAudit } from "../../src/tools/full-audit.js";
import { builtinRules } from "../../src/data/rules/index.js";
import { TOOL_ANNOTATIONS, TOOL_DESCRIPTIONS } from "../../src/server/tool-annotations.js";
import { BUILTIN_TOOL_NAMES } from "../../src/server/builtin-tools.js";

const __dirname = dirname(fileURLToPath(import.meta.url));
const PROJECT_ROOT = join(__dirname, "..", "..");
const CLI_PATH = join(PROJECT_ROOT, "src", "cli.ts");
const TSX_PATH = join(PROJECT_ROOT, "node_modules", "tsx", "dist", "loader.mjs");
const TEST_DIR = join(tmpdir(), `gv-e2e-audit-${Date.now()}`);
const FAKE_STRIPE_KEY = ["sk_live_", "ABCDEFGHIJKLMNOPQRSTUV1234"].join("");

function runCLI(args: string[], cwd?: string, env?: NodeJS.ProcessEnv): { stdout: string; stderr: string; exitCode: number } {
  const result = spawnSync(
    process.execPath,
    ["--import", TSX_PATH, CLI_PATH, ...args],
    {
      cwd: cwd ?? TEST_DIR,
      encoding: "utf-8",
      timeout: 30000,
      env: { ...process.env, NODE_NO_WARNINGS: "1", GUARDVIBE_NO_UPDATE_CHECK: "1", ...env },
    },
  );
  return {
    stdout: result.stdout ?? "",
    stderr: result.stderr ?? "",
    exitCode: result.status ?? 1,
  };
}

function writeTree(files: Record<string, string>): void {
  for (const [rel, content] of Object.entries(files)) {
    const full = join(TEST_DIR, rel);
    mkdirSync(dirname(full), { recursive: true });
    writeFileSync(full, content, "utf-8");
  }
}

describe("E2E audit regressions", () => {
  beforeEach(() => {
    mkdirSync(TEST_DIR, { recursive: true });
  });
  afterEach(() => {
    rmSync(TEST_DIR, { recursive: true, force: true });
  });

  it("P0: scan_directory reports SSRF and path traversal via taint", () => {
    writeTree({
      "src/app/api/preview/route.ts": [
        "export async function GET(req: Request) {",
        "  const url = new URL(req.url).searchParams.get('url');",
        "  const res = await fetch(url!);",
        "  return res;",
        "}",
        "",
      ].join("\n"),
      "src/app/api/download/route.ts": [
        "import { readFileSync } from 'fs';",
        "import path from 'path';",
        "export async function GET(req: Request) {",
        "  const file = new URL(req.url).searchParams.get('file');",
        "  return new Response(readFileSync(path.join('/data', file!)));",
        "}",
        "",
      ].join("\n"),
    });
    const parsed = JSON.parse(scanDirectory(TEST_DIR, true, [], "json"));
    const ids = (parsed.findings as Array<{ id: string }>).map(f => f.id);
    assert(ids.some(id => id === "TAINT:ssrf" || id === "VG120"), `expected SSRF finding, got ${ids.join(",")}`);
    assert(ids.some(id => id === "TAINT:path-traversal" || id === "VG102"), `expected path traversal, got ${ids.join(",")}`);
  });

  it("P0: scan . exits 1 on critical findings by default", () => {
    writeFileSync(join(TEST_DIR, "leak.ts"), `const apiKey = "${FAKE_STRIPE_KEY}";\n`, "utf-8");
    const { exitCode } = runCLI(["scan", "."]);
    assert.equal(exitCode, 1, "critical findings must fail the default scan gate");
  });

  it("P0: scan . --fail-on none still exits 0", () => {
    writeFileSync(join(TEST_DIR, "leak.ts"), `const apiKey = "${FAKE_STRIPE_KEY}";\n`, "utf-8");
    const { exitCode } = runCLI(["scan", ".", "--fail-on", "none"]);
    assert.equal(exitCode, 0);
  });

  it("P0: exactEdit inserts auth inside the handler and picks Supabase, not Clerk", () => {
    writeFileSync(join(TEST_DIR, "package.json"), JSON.stringify({
      dependencies: { "@supabase/supabase-js": "^2.0.0", next: "14.0.4" },
    }));
    const file = join(TEST_DIR, "src/app/api/account/[id]/route.ts");
    mkdirSync(dirname(file), { recursive: true });
    const code = [
      'import { createClient } from "@supabase/supabase-js";',
      "const supabase = createClient(process.env.URL!, process.env.KEY!);",
      "export async function DELETE(req: Request, { params }: { params: { id: string } }) {",
      "  await supabase.from('accounts').delete().eq('id', params.id);",
      "  return new Response('ok');",
      "}",
      "",
    ].join("\n");
    writeFileSync(file, code, "utf-8");
    const findings = analyzeFileSecurity(code, "typescript", undefined, file, TEST_DIR);
    const report = buildAgentReport(findings, code, "typescript", file);
    const authFinding = report.findings.find(f => f.id === "VG420" || f.id === "VG952");
    assert(authFinding, `expected auth finding, got ${report.findings.map(f => f.id).join(",")}`);
    assert(authFinding!.exactEdit, "auth finding should carry an exact edit");
    const edit = authFinding!.exactEdit!;
    const braceAt = edit.newText.indexOf("{");
    const guardAt = edit.newText.indexOf("getUser");
    assert(braceAt >= 0 && guardAt > braceAt, `auth must be inserted after the handler opens, got:\n${edit.newText}`);
    assert(!/getUser[\s\S]*export async function DELETE/.test(edit.newText), "auth must not sit at module level before the handler");
    assert(edit.newText.includes('headers.get("authorization")'), `expected request token extraction, got:\n${edit.newText}`);
    assert(edit.newText.includes("getUser(token)"), `expected getUser(token), got:\n${edit.newText}`);
    assert(!(edit.imports ?? []).some(i => i.includes("clerk")), "must not suggest a Clerk import in a Supabase project");
    const patched = code.replace(edit.oldText, edit.newText);
    const handler = patched.slice(patched.indexOf("export async function DELETE"));
    assert(handler.includes("getUser(token)"), "applied edit must authenticate the request token inside the handler");
    const after = analyzeFileSecurity(patched, "typescript", undefined, file, TEST_DIR);
    assert.equal(after.filter(f => f.rule.id === "VG420" || f.rule.id === "VG952").length, 0, "handler-scoped auth must clear the rule");
  });

  it("P0: bare service_role getUser() does not silence VG420", () => {
    const code = [
      'import { createClient } from "@supabase/supabase-js";',
      "const supabase = createClient(process.env.URL!, process.env.SUPABASE_SERVICE_ROLE_KEY!);",
      "export async function DELETE(req: Request, { params }: { params: { id: string } }) {",
      "  const { data: { user } } = await supabase.auth.getUser();",
      "  if (!user) return new Response('Unauthorized', { status: 401 });",
      "  await supabase.from('accounts').delete().eq('id', params.id);",
      "  return new Response('ok');",
      "}",
      "",
    ].join("\n");
    const findings = analyzeFileSecurity(code, "typescript", undefined, "src/app/api/account/[id]/route.ts");
    assert(
      findings.some(f => f.rule.id === "VG420" || f.rule.id === "VG952"),
      "service_role getUser() without a request token must not count as authentication",
    );
  });

  it("P0: module-level auth() does not silence VG420", () => {
    const code = [
      "const { userId } = await auth();",
      'if (!userId) return new Response("Unauthorized", { status: 401 });',
      "export async function DELETE(req: Request, { params }: { params: { id: string } }) {",
      "  await supabase.from('accounts').delete().eq('id', params.id);",
      "  return new Response('ok');",
      "}",
      "",
    ].join("\n");
    const findings = analyzeCode(code, "typescript", undefined, "src/app/api/account/[id]/route.ts");
    assert(findings.some(f => f.rule.id === "VG420" || f.rule.id === "VG952"), "module-level auth must not silence the unprotected handler");
  });

  it("P1: VG010 does not fire on child_process exec concatenation", () => {
    const code = [
      'import { exec } from "child_process";',
      'exec("convert " + req.body.file);',
      "",
    ].join("\n");
    const findings = analyzeCode(code, "javascript", undefined, "server/convert.js");
    assert.equal(findings.filter(f => f.rule.id === "VG010").length, 0, "command injection must not be labeled SQL injection");
    assert(findings.some(f => f.rule.id === "VG011"), "VG011 should still catch command injection");
  });

  it("P1: scan . and check .env report dotenv secrets", () => {
    writeFileSync(join(TEST_DIR, ".env"), `STRIPE_SECRET_KEY=${FAKE_STRIPE_KEY}\n`, "utf-8");
    writeFileSync(join(TEST_DIR, "app.ts"), "const x = 1;\n", "utf-8");
    const scan = JSON.parse(scanDirectory(TEST_DIR, true, [], "json"));
    assert((scan.findings as Array<{ id: string }>).some(f => String(f.id).startsWith("SECRET:")), "scan . must include .env secrets");
    const check = runCLI(["check", join(TEST_DIR, ".env"), "--format", "json"]);
    assert.notEqual(check.stdout.includes("Unsupported file type"), true);
    const parsed = JSON.parse(check.stdout);
    assert(parsed.summary.total > 0, "check .env should report secrets");
  });

  it("P1: doctor does not report Clean when .env holds secrets", () => {
    writeFileSync(join(TEST_DIR, ".env"), `STRIPE_SECRET_KEY=${FAKE_STRIPE_KEY}\n`, "utf-8");
    const out = doctor(TEST_DIR, "project", "markdown");
    assert(!/Clean — no issues found/.test(out), `doctor must not say Clean, got:\n${out.slice(0, 400)}`);
    assert(/SECRET:|Secret detected/i.test(out));
  });

  it("P1: VG002 skips POST /login", () => {
    const code = 'app.post("/login", async (req, res) => { res.send("ok"); });\n';
    const findings = analyzeCode(code, "javascript", undefined, "server/index.js");
    assert.equal(findings.filter(f => f.rule.id === "VG002").length, 0);
  });

  it("P1: auth_coverage does not treat the homepage as unprotected", () => {
    const report = analyzeAuthCoverage(
      [{ path: "src/app/page.tsx", content: "export default function Home() { return null; }" }],
      "",
    );
    assert.equal(report.unprotectedRoutes, 0);
  });

  it("P1: well-known undeclared packages are unlisted dependencies, not high slopsquats", () => {
    const findings = detectOffline(new Set(["stripe", "vitest", "zod"]), new Set());
    for (const name of ["stripe", "vitest", "zod"]) {
      const f = findings.find(x => x.name === name);
      assert(f, `${name} should be reported`);
      assert.equal(f!.severity, "medium");
      assert(f!.signals.includes("phantom_import"));
      assert(!/hallucin/i.test(f!.fix));
    }
  });

  it("P1: stats.json is written at the project root, not a nested route folder", () => {
    writeFileSync(join(TEST_DIR, "package.json"), '{"name":"app"}\n');
    const nested = join(TEST_DIR, "src", "app", "api", "users");
    mkdirSync(nested, { recursive: true });
    recordScan(nested, { toolName: "scan_file", filesScanned: 1, findings: [] });
    assert(existsSync(join(TEST_DIR, ".guardvibe", "stats.json")), "stats belong at project root");
    assert(!existsSync(join(nested, ".guardvibe", "stats.json")), "must not litter nested route folders");
  });

  it("P1: audit markdown lists findings and does not mention sectionFindings above", async () => {
    writeFileSync(join(TEST_DIR, "leak.ts"), 'const password = "supersecretpassword123";\n', "utf-8");
    const result = await runFullAudit(TEST_DIR, { skipDeps: true });
    const md = formatAuditResult(result, "markdown");
    assert(!md.includes("sectionFindings above"));
    if (result.summary.totalFindings > 0) {
      assert(md.includes("findings"), "markdown audit should render section findings");
    }
  });

  it("P1: CLI directory scan reports the real rule count", () => {
    writeFileSync(join(TEST_DIR, "app.ts"), "const x = 1;\n", "utf-8");
    const parsed = JSON.parse(scanDirectory(TEST_DIR, true, [], "json"));
    assert.equal(parsed.metadata.ruleCount, builtinRules.length);
  });

  it("P2: help documents scan --staged", () => {
    const { stdout } = runCLI(["--help"]);
    assert(stdout.includes("scan --staged"));
  });

  it("P2: init gemini writes project-local config and does not gitignore MCP files by default", () => {
    const { stdout } = runCLI(["init", "gemini"]);
    assert(existsSync(join(TEST_DIR, ".gemini", "settings.json")), "project-local Gemini config");
    assert(stdout.includes("project-local") || stdout.includes(".gemini/settings.json"));
    const gitignore = existsSync(join(TEST_DIR, ".gitignore")) ? readFileSync(join(TEST_DIR, ".gitignore"), "utf-8") : "";
    assert(!gitignore.includes("GEMINI.md"), "init must not gitignore team MCP/docs by default");
    assert(gitignore.includes(".guardvibe/"), "local stats dir should still be ignored");
  });

  it("P2: init --gitignore opts into ignoring generated MCP files", () => {
    runCLI(["init", "cursor", "--gitignore"]);
    const gitignore = readFileSync(join(TEST_DIR, ".gitignore"), "utf-8");
    assert(gitignore.includes(".cursor/") || gitignore.includes(".cursorrules"));
  });

  it("P2: IDOR guidance and secure_prompt mention ownership", () => {
    const vg420 = builtinRules.find(r => r.id === "VG420");
    assert(vg420?.fix.includes("owner") || vg420?.fix.toLowerCase().includes("ownership"));
    const prompt = securePrompt("Add a Next.js API route that deletes an account by id from the database");
    const text = JSON.stringify(prompt);
    assert(/ownership|ownerId|RLS/i.test(text), "secure_prompt should require an ownership check");
  });

  it("P2: duplicate secrets on the same line collapse to one finding", () => {
    const code = `const stripe = new Stripe("${FAKE_STRIPE_KEY}");\n`;
    const findings = analyzeFileSecurity(code, "typescript", undefined, "src/lib/stripe.ts");
    const secretish = findings.filter(f => ["VG003", "VG603"].includes(f.rule.id) || f.rule.id.startsWith("SECRET:"));
    assert(secretish.length <= 1, `expected one secret finding, got ${secretish.map(f => f.rule.id).join(",")}`);
  });

  it("P2: every built-in MCP tool has a compact description and annotations", () => {
    for (const name of BUILTIN_TOOL_NAMES) {
      assert(TOOL_DESCRIPTIONS[name], `missing description for ${name}`);
      assert(TOOL_DESCRIPTIONS[name].length < 180, `${name} description is still long`);
      assert(TOOL_ANNOTATIONS[name], `missing annotations for ${name}`);
      assert.equal(typeof TOOL_ANNOTATIONS[name].readOnlyHint, "boolean");
    }
    const footprint = JSON.stringify({ descriptions: TOOL_DESCRIPTIONS, annotations: TOOL_ANNOTATIONS });
    assert(footprint.length < 12000, `annotation+description payload too large: ${footprint.length}`);
  });

  it("P2: bare stdio invocation writes an MCP note to stderr", () => {
    const child = spawnSync(
      process.execPath,
      ["--import", TSX_PATH, CLI_PATH],
      {
        cwd: TEST_DIR,
        encoding: "utf-8",
        timeout: 2000,
        input: "",
        env: { ...process.env, NODE_NO_WARNINGS: "1", GUARDVIBE_NO_UPDATE_CHECK: "1" },
      },
    );
    const err = `${child.stderr ?? ""}${child.stdout ?? ""}`;
    assert(err.includes("MCP server running on stdio"), `expected stderr MCP note, got: ${err.slice(0, 300)}`);
    assert(err.includes("--help"));
  });
});
