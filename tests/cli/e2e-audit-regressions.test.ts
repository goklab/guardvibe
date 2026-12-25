/**
 * Regression coverage for the 2026-12-25 end-to-end audit (P0 / P1 / P2).
 */
import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, rmSync, writeFileSync, existsSync, readFileSync } from "fs";
import { join, dirname } from "path";
import { spawnSync, execFileSync } from "child_process";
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
import { calculateScore } from "../../src/utils/scoring.js";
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
    assert.equal(report.routes[0]?.hasAuthGuard, false);
    assert.equal(report.routes[0]?.protectionSource, "none");
    assert.equal(report.protectedRoutes, 0);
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

  it("P0: gitignored untracked .env does not fail scan . on critical secrets", () => {
    execFileSync("git", ["init"], { cwd: TEST_DIR, stdio: "pipe" });
    writeFileSync(join(TEST_DIR, ".gitignore"), ".env\n", "utf-8");
    writeFileSync(join(TEST_DIR, ".env"), `STRIPE_SECRET_KEY=${FAKE_STRIPE_KEY}\n`, "utf-8");
    writeFileSync(join(TEST_DIR, "app.ts"), "const x = 1;\n", "utf-8");
    const scan = JSON.parse(scanDirectory(TEST_DIR, true, [], "json"));
    const envSecrets = (scan.findings as Array<{ id: string; severity: string; file: string }>)
      .filter(f => String(f.id).startsWith("SECRET:") && String(f.file).endsWith(".env"));
    assert(envSecrets.length > 0, "gitignored .env secrets should still be listed");
    assert(envSecrets.every(f => f.severity === "low"), `gitignored .env secrets must be low, got ${envSecrets.map(f => f.severity).join(",")}`);
    const cli = runCLI(["scan", ".", "--format", "json"]);
    assert.equal(cli.exitCode, 0, `scan . must not fail CI for a gitignored .env, exit ${cli.exitCode}`);
    const check = runCLI(["check", join(TEST_DIR, ".env"), "--format", "json"]);
    const parsed = JSON.parse(check.stdout);
    assert(parsed.summary.critical > 0 || parsed.summary.high > 0, "check .env still reports secret severity");
  });

  it("P0: .env.example with a real secret stays critical in scan .", () => {
    execFileSync("git", ["init"], { cwd: TEST_DIR, stdio: "pipe" });
    writeFileSync(join(TEST_DIR, ".gitignore"), ".env\n.env.*\n", "utf-8");
    writeFileSync(join(TEST_DIR, ".env.example"), `STRIPE_SECRET_KEY=${FAKE_STRIPE_KEY}\n`, "utf-8");
    const scan = JSON.parse(scanDirectory(TEST_DIR, true, [], "json"));
    const exampleSecrets = (scan.findings as Array<{ id: string; severity: string; file: string }>)
      .filter(f => String(f.id).startsWith("SECRET:") && String(f.file).endsWith(".env.example"));
    assert(exampleSecrets.some(f => f.severity === "critical" || f.severity === "high"), ".env.example secrets must stay critical/high");
  });

  it("P0: tracked .env secrets stay critical in scan .", () => {
    execFileSync("git", ["init"], { cwd: TEST_DIR, stdio: "pipe" });
    writeFileSync(join(TEST_DIR, ".env"), `STRIPE_SECRET_KEY=${FAKE_STRIPE_KEY}\n`, "utf-8");
    execFileSync("git", ["add", "-f", ".env"], { cwd: TEST_DIR, stdio: "pipe" });
    const scan = JSON.parse(scanDirectory(TEST_DIR, true, [], "json"));
    const envSecrets = (scan.findings as Array<{ id: string; severity: string; file: string }>)
      .filter(f => String(f.id).startsWith("SECRET:") && String(f.file).endsWith(".env"));
    assert(envSecrets.some(f => f.severity === "critical" || f.severity === "high"), "tracked .env secrets stay critical/high");
  });

  it("P0: one-line handler exactEdit stays inside the braces", () => {
    const route = [
      "export async function DELETE(req: Request) { await supabase.from('accounts').delete(); return Response.json({ ok: true }); }",
      "",
    ].join("\n");
    const report = buildAgentReport(
      analyzeFileSecurity(route, "typescript", undefined, "src/app/api/account/route.ts"),
      route,
      "typescript",
      "src/app/api/account/route.ts",
    );
    const authFinding = report.findings.find(f => f.id === "VG420" || f.id === "VG952");
    assert(authFinding, `expected auth finding, got ${report.findings.map(f => f.id).join(",")}`);
    assert(authFinding!.exactEdit, "one-line handler should still get an in-body edit");
    const edit = authFinding!.exactEdit!;
    const patched = route.replace(edit.oldText, edit.newText);
    const open = patched.indexOf("{");
    const close = patched.lastIndexOf("}");
    const guardAt = patched.search(/getUser|auth\(|getSession/);
    assert(open >= 0 && close > open && guardAt > open && guardAt < close, `guard must sit inside the handler, got:\n${patched}`);
    assert(!/}\s*\n\s*(?:const authHeader|const \{ data)/.test(patched), "guard must not be inserted after the closing brace");
  });

  it("P0: destructured route params do not steal the handler body brace", async () => {
    const ts = await import("typescript");
    const cases = [
      "export async function DELETE(req: NextRequest, { params }: { params: { id: string } }) {\n  await supabase.from('accounts').delete().eq('id', params.id);\n}\n",
      "export async function DELETE(req: NextRequest, { params }: { params: { id: string } }) { await supabase.from('accounts').delete().eq('id', params.id); }\n",
      "export async function PUT(req: NextRequest, context: { params: { id: string } }) {\n  await supabase.from('accounts').update({}).eq('id', context.params.id);\n}\n",
      "export const DELETE = async (req: NextRequest, { params }: { params: { id: string } }) => {\n  await supabase.from('accounts').delete().eq('id', params.id);\n};\n",
    ];
    const { findHandlerBodyOpen, buildHandlerAuthEdit, authSnippetFor } = await import("../../src/tools/auth-snippet.js");
    for (const route of cases) {
      const report = buildAgentReport(
        analyzeFileSecurity(route, "typescript", undefined, "src/app/api/account/[id]/route.ts"),
        route,
        "typescript",
        "src/app/api/account/[id]/route.ts",
      );
      const authFinding = report.findings.find(f => f.id === "VG420" || f.id === "VG952");
      let patched: string;
      if (authFinding?.exactEdit) {
        patched = route.replace(authFinding.exactEdit.oldText, authFinding.exactEdit.newText);
      } else {
        const lines = route.split("\n");
        const loc = findHandlerBodyOpen(lines, 2);
        assert(loc, `handler body not found for:\n${route}`);
        const edit = buildHandlerAuthEdit(lines, loc!, authSnippetFor("supabase", { requestName: "req" }).lines);
        assert(edit, `expected body edit for:\n${route}`);
        patched = route.replace(edit!.oldText, edit!.newText);
      }
      assert(patched.includes("{ params }") || patched.includes("context: { params"), `parameter list must stay intact, got:\n${patched}`);
      const parsed = ts.transpileModule(patched, { reportDiagnostics: true, compilerOptions: { target: ts.ScriptTarget.ES2022 } });
      const errors = (parsed.diagnostics ?? []).filter(d => d.category === ts.DiagnosticCategory.Error);
      assert.equal(errors.length, 0, `patched handler must parse, got ${errors.map(e => ts.flattenDiagnosticMessageText(e.messageText, "\n")).join("; ")}\n${patched}`);
      const bodyOpen = patched.indexOf(") {") >= 0 ? patched.indexOf(") {") + 2 : patched.indexOf("=> {") + 3;
      const guardAt = patched.search(/getUser|auth\(|getSession/);
      assert(guardAt > bodyOpen, `guard must be inside the body, got:\n${patched}`);
    }
  });

  it("P0: Express exactEdit uses the handler's request and response names", () => {
    const code = [
      "const express = require('express');",
      "const app = express();",
      "app.get('/accounts', (request, response) => {",
      "  db.query('select 1');",
      "  response.send('ok');",
      "});",
      "",
    ].join("\n");
    const report = buildAgentReport(
      analyzeCode(code, "javascript", "express", "server/index.js"),
      code,
      "javascript",
      "server/index.js",
    );
    const authFinding = report.findings.find(f => f.id === "VG002" || f.id === "VG402" || f.id === "VG420");
    assert(authFinding?.exactEdit, `expected express auth edit, got ${report.findings.map(f => f.id).join(",")}`);
    assert(authFinding!.exactEdit!.newText.includes("request.user"), authFinding!.exactEdit!.newText);
    assert(authFinding!.exactEdit!.newText.includes("response.status(401)"), authFinding!.exactEdit!.newText);
    assert(!authFinding!.exactEdit!.newText.includes("req.user"), "must not hardcode req when the handler uses request");
    const patched = code.replace(authFinding!.exactEdit!.oldText, authFinding!.exactEdit!.newText);
    const after = analyzeCode(patched, "javascript", "express", "server/index.js");
    assert.equal(after.filter(f => f.rule.id === "VG002").length, 0, `applied Express guard must clear VG002, got ${after.map(f => f.rule.id).join(",")}`);
  });

  it("P1: full_audit keeps high code findings and does not double-deduct taint", async () => {
    const lines = ["export async function GET(req: Request) {"];
    for (let i = 0; i < 60; i++) lines.push(`  eval(req.body.x${i});`);
    lines.push("  return Response.json({ ok: true });", "}", "");
    writeFileSync(join(TEST_DIR, "route.ts"), lines.join("\n"), "utf-8");
    writeFileSync(join(TEST_DIR, "package.json"), JSON.stringify({ name: "t", version: "1.0.0" }), "utf-8");
    const audit = await runFullAudit(TEST_DIR, { skipDeps: true, skipSecrets: true });
    const code = audit.sections.find(s => s.name === "code");
    assert(code, "code section present");
    const highs = (code!.sectionFindings ?? []).filter(f => f.severity === "critical" || f.severity === "high");
    assert(highs.length > 0, "high/critical code findings must survive the display cap");
    assert.equal(highs.length, code!.critical + code!.high, "every high/critical code finding stays listed");

    const taintDir = join(TEST_DIR, "taint-only");
    mkdirSync(taintDir, { recursive: true });
    writeFileSync(join(taintDir, "package.json"), JSON.stringify({ name: "t", version: "1.0.0" }), "utf-8");
    writeFileSync(join(taintDir, "proxy.ts"), [
      "export async function GET(req: Request) {",
      "  const url = new URL(req.url).searchParams.get('url');",
      "  return fetch(url!);",
      "}",
      "",
    ].join("\n"), "utf-8");
    const taintAudit = await runFullAudit(taintDir, { skipDeps: true, skipSecrets: true, full: true });
    const taint = taintAudit.sections.find(s => s.name === "taint");
    assert(taint && taint.findings > 0, "taint section should report the SSRF flow");
    const codeSection = taintAudit.sections.find(s => s.name === "code");
    const baseline = calculateScore(codeSection?.critical ?? 0, codeSection?.high ?? 0, codeSection?.medium ?? 0, taintAudit.coverage.filesScanned || 1);
    const nonCodeCritical = taintAudit.summary.critical - (codeSection?.critical ?? 0);
    const nonCodeHigh = taintAudit.summary.high - (codeSection?.high ?? 0);
    const nonCodeMedium = taintAudit.summary.medium - (codeSection?.medium ?? 0);
    let expected = Math.max(0, baseline - (nonCodeCritical * 5 + nonCodeHigh * 3 + nonCodeMedium * 1));
    if (taintAudit.summary.critical > 0) expected = Math.min(expected, 60);
    else if (taintAudit.summary.high > 0) expected = Math.min(expected, 75);
    assert.equal(taintAudit.score, expected, `taint/secret findings must be deducted once, got ${taintAudit.score} expected ${expected}`);
    if (taintAudit.summary.high > 0) assert(taintAudit.score <= 75, `high findings must cap the audit score, got ${taintAudit.score}`);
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
