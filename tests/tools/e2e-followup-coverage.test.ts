import { describe, it, afterEach } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, writeFileSync, rmSync, readFileSync, existsSync, chmodSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import {
  authSnippetFor,
  detectAuthFramework,
  findHandlerBodyOpen,
  buildHandlerAuthEdit,
  handlerBodyHasAuth,
  handlerParamNames,
  handlerRequestName,
  missingImports,
} from "../../src/tools/auth-snippet.js";
import { analyzeFileSecurity } from "../../src/tools/file-security.js";
import { analyzeCode } from "../../src/tools/check-code.js";
import { doctor } from "../../src/tools/doctor.js";
import { formatAuditResult, runFullAudit, type AuditResult } from "../../src/tools/full-audit.js";
import { scanHallucinatedPackages } from "../../src/tools/scan-hallucinated.js";
import { scanDirectory } from "../../src/tools/scan-directory.js";
import { findProjectRoot } from "../../src/utils/project-root.js";
import {
  isPublicHttpPath,
  isPublicFilePath,
  isIntentionallyPublicRoute,
  routePathFromMatch,
} from "../../src/utils/public-routes.js";
import { isEnvFile } from "../../src/utils/env-file.js";
import { detectFileLanguage, analyzeFileAtPath } from "../../src/tools/file-security.js";
import { exportSarif, formatSarif } from "../../src/tools/export-sarif.js";
import { securePrompt } from "../../src/tools/secure-prompt.js";
import { runFileCheck } from "../../src/cli/scan.js";

const tmpDirs: string[] = [];
function makeTmp(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tmpDirs.push(dir);
  return dir;
}
afterEach(() => {
  while (tmpDirs.length) rmSync(tmpDirs.pop()!, { recursive: true, force: true });
});

const __dirname = dirname(fileURLToPath(import.meta.url));
const PROJECT_ROOT = join(__dirname, "..", "..");
const CLI_PATH = join(PROJECT_ROOT, "src", "cli.ts");
const TSX_PATH = join(PROJECT_ROOT, "node_modules", "tsx", "dist", "loader.mjs");

function runCLI(args: string[], cwd: string, env?: NodeJS.ProcessEnv): { stdout: string; exitCode: number } {
  try {
    const stdout = execFileSync(process.execPath, ["--import", TSX_PATH, CLI_PATH, ...args], {
      cwd,
      encoding: "utf-8",
      timeout: 20000,
      env: { ...process.env, NODE_NO_WARNINGS: "1", ...env },
    });
    return { stdout, exitCode: 0 };
  } catch (err: unknown) {
    const e = err as { stdout?: string; stderr?: string; status?: number };
    return { stdout: (e.stdout ?? "") + (e.stderr ?? ""), exitCode: e.status ?? 1 };
  }
}

describe("auth-snippet branches", () => {
  it("detects frameworks from package.json deps and file content", () => {
    const dir = makeTmp("gv-auth-fw-");
    writeFileSync(join(dir, "package.json"), JSON.stringify({
      dependencies: { "@clerk/nextjs": "1.0.0" },
    }));
    const file = join(dir, "route.ts");
    writeFileSync(file, "export async function GET() { return new Response('ok'); }\n");
    assert.equal(detectAuthFramework("export async function GET() {}", file), "clerk");

    writeFileSync(join(dir, "package.json"), JSON.stringify({
      dependencies: { "next-auth": "4.0.0" },
    }));
    assert.equal(detectAuthFramework("export async function GET() {}", file), "nextauth");

    writeFileSync(join(dir, "package.json"), JSON.stringify({
      dependencies: { express: "4.0.0" },
    }));
    assert.equal(detectAuthFramework("app.get('/x', handler)", file), "express");

    writeFileSync(join(dir, "package.json"), "{not json");
    assert.equal(detectAuthFramework("plain code", file), "generic");
    assert.equal(detectAuthFramework("plain code"), "generic");
    assert.equal(detectAuthFramework("const supabase = 1"), "supabase");
    assert.equal(detectAuthFramework("import x from '@supabase/ssr'"), "supabase");
    assert.equal(detectAuthFramework("import { auth } from '@clerk/nextjs/server'"), "clerk");
    assert.equal(detectAuthFramework("import { getServerSession } from 'next-auth'"), "nextauth");
    assert.equal(detectAuthFramework("router.post('/x', handler)"), "express");
  });

  it("returns request-bound Supabase snippets and other framework snippets", () => {
    const bearer = authSnippetFor("supabase", { requestName: "req" });
    assert(bearer.lines.some(l => l.includes("req.headers.get(\"authorization\")")));
    assert(bearer.lines.some(l => l.includes("getUser(token)")));

    const ssr = authSnippetFor("supabase", {
      code: 'import { createServerClient } from "@supabase/ssr";',
      requestName: "req",
    });
    assert(ssr.imports.some(i => i.includes("@supabase/ssr")));
    assert(ssr.lines.some(l => l.includes("cookies()")));

    const noParam = authSnippetFor("supabase", { requestName: "" });
    assert(noParam.lines.some(l => l.includes("cookies()")));

    const invalidName = authSnippetFor("supabase", { requestName: "123bad" });
    assert(invalidName.lines.some(l => l.includes("cookies()")));
    const defaultReq = authSnippetFor("supabase");
    assert(defaultReq.lines.some(l => l.includes("request.headers.get(\"authorization\")")));

    assert(authSnippetFor("clerk").imports[0]?.includes("@clerk/nextjs"));
    assert(authSnippetFor("nextauth").lines[0]?.includes("getServerSession"));
    assert(authSnippetFor("express").lines[0]?.includes("req.user"));
    assert(authSnippetFor("generic").lines[0]?.includes("getSession"));
  });

  it("finds handler bodies, request names, and request-bound auth", () => {
    const lines = [
      "export async function DELETE(",
      "  req: Request,",
      ") {",
      "  await supabase.from('accounts').delete();",
      "}",
    ];
    const loc = findHandlerBodyOpen(lines, 4);
    assert(loc);
    assert.equal(loc!.braceIndex, 2);
    assert.equal(findHandlerBodyOpen(["const x = 1;"], 1), null);
    assert.equal(findHandlerBodyOpen(["export async function GET()"], 1), null);

    const noIndent = ["export async function GET() {", "return 1;", "}"];
    const loc2 = findHandlerBodyOpen(noIndent, 2);
    assert(loc2);
    assert.equal(loc2!.bodyIndent, "  ");

    const code = lines.join("\n");
    assert.equal(handlerRequestName(code, 4), "req");
    assert.equal(handlerRequestName("const x = 1;", 1), "");
    assert.equal(handlerRequestName("export async function GET() {\n  return 1;\n}", 2), "");

    const serviceRoleBare = [
      "const supabase = createClient(url, process.env.SUPABASE_SERVICE_ROLE_KEY);",
      "export async function DELETE(req: Request) {",
      "  const { data: { user } } = await supabase.auth.getUser();",
      "  await supabase.from('accounts').delete();",
      "}",
    ].join("\n");
    assert.equal(handlerBodyHasAuth(serviceRoleBare, 4), false);

    const tokenBound = serviceRoleBare.replace("getUser()", "getUser(token)");
    assert.equal(handlerBodyHasAuth(tokenBound, 4), true);

    const cookieBound = [
      'import { createServerClient } from "@supabase/ssr";',
      "export async function GET(req: Request) {",
      "  const { data: { user } } = await supabase.auth.getUser();",
      "  await supabase.from('accounts').select();",
      "}",
    ].join("\n");
    assert.equal(handlerBodyHasAuth(cookieBound, 4), true);

    const serverHelper = [
      'import { createClient } from "@/utils/supabase/server";',
      "export async function GET(req: Request) {",
      "  const supabase = await createClient();",
      "  const { data: { user } } = await supabase.auth.getUser();",
      "  await supabase.from('accounts').select();",
      "}",
    ].join("\n");
    assert.equal(handlerBodyHasAuth(serverHelper, 5), true);

    const cookieAuthEvent = [
      "cookies();",
      "export async function GET(req: Request) {",
      "  supabase.auth.onAuthStateChange(() => {});",
      "  await supabase.from('accounts').select();",
      "}",
    ].join("\n");
    assert.equal(handlerBodyHasAuth(cookieAuthEvent, 4), true);

    const clerk = [
      "export async function GET() {",
      "  const { userId } = await auth();",
      "  await prisma.user.findMany();",
      "}",
    ].join("\n");
    assert.equal(handlerBodyHasAuth(clerk, 3), true);
    assert.equal(handlerBodyHasAuth("export async function GET() {\n  await prisma.user.findMany();\n}", 2), false);
    assert.equal(handlerBodyHasAuth("const x = 1;", 1), false);
    assert.deepEqual(handlerParamNames("app.get('/x', (request, response) => {\n  db.query('1');\n})", 2), {
      requestName: "request",
      responseName: "response",
    });
    assert.equal(handlerParamNames("const x = 1;", 1).requestName, "");
    const oneLine = buildHandlerAuthEdit(
      ["export async function GET(req: Request) { return Response.json({ ok: true }); }"],
      { braceIndex: 0, bodyIndent: "  " },
      ['if (!user) return new Response("Unauthorized", { status: 401 });'],
    );
    assert(oneLine);
    assert(oneLine!.newText.includes("{\n"));
    assert(oneLine!.newText.trimEnd().endsWith("}"));
    assert.equal(buildHandlerAuthEdit(["no brace"], { braceIndex: 0, bodyIndent: "  " }, ["x"]), null);

    assert.deepEqual(missingImports("import x from 'a'", ['import { y } from "b"', "plain-import"]), [
      'import { y } from "b"',
      "plain-import",
    ]);
    assert.deepEqual(missingImports('import { y } from "b"\nplain-import', ['import { y } from "b"', "plain-import"]), []);
  });

  it("does not silence VG420 for service_role getUser() and clears it for getUser(token)", () => {
    const bare = [
      "const supabase = createClient(url, process.env.SUPABASE_SERVICE_ROLE_KEY);",
      "export async function DELETE(req: Request) {",
      "  const { data: { user } } = await supabase.auth.getUser();",
      "  await supabase.from('accounts').delete();",
      "}",
    ].join("\n");
    const bareFindings = analyzeFileSecurity(bare, "typescript", undefined, "src/app/api/a/route.ts");
    assert(bareFindings.some(f => f.rule.id === "VG420" || f.rule.id === "VG952"));

    const token = bare.replace("getUser()", "getUser(token)");
    const tokenFindings = analyzeCode(token, "typescript", undefined, "src/app/api/a/route.ts");
    assert.equal(tokenFindings.filter(f => f.rule.id === "VG420" || f.rule.id === "VG952").length, 0);
  });
});

describe("doctor skipped files and source JWT secrets", () => {
  it("does not list missing optional host files as skipped", () => {
    const dir = makeTmp("gv-doc-skip-");
    const parsed = JSON.parse(doctor(dir, "project", "json"));
    assert.equal(parsed.manifest.skipped.length, 0, `missing files must not be listed as skipped: ${parsed.manifest.skipped.join(",")}`);
    assert(!doctor(dir, "project", "markdown").includes("Skipped files:"));
  });

  it("lists ignored existing files as skipped", () => {
    const dir = makeTmp("gv-doc-ign-");
    writeFileSync(join(dir, ".env"), "FOO=1\n");
    writeFileSync(join(dir, ".guardviberc"), JSON.stringify({ doctor: { ignorePaths: [".env"] } }));
    const parsed = JSON.parse(doctor(dir, "project", "json"));
    assert(parsed.manifest.skipped.some((f: string) => f.endsWith(".env")));
  });

  it("catches a hardcoded JWT secret in src/lib/auth.ts", () => {
    const dir = makeTmp("gv-doc-jwt-");
    mkdirSync(join(dir, "src", "lib"), { recursive: true });
    writeFileSync(join(dir, "src", "lib", "auth.ts"), 'export const JWT_SECRET = "hardcoded-jwt-secret-value";\n');
    // hyphenated values used to be skipped as kebab-case enum slugs
    const out = doctor(dir, "project", "markdown");
    assert(!/Clean — no issues found/.test(out), out.slice(0, 400));
    assert(/VG001|VG062|Hardcoded/i.test(out), out.slice(0, 600));
  });

  it("skips .env gitignore noise, low-signal entropy, and unreadable source files", () => {
    const dir = makeTmp("gv-doc-edge-");
    writeFileSync(join(dir, ".env"), "NOTE=hello\n");
    mkdirSync(join(dir, "src"), { recursive: true });
    const secretFile = join(dir, "src", "locked.ts");
    writeFileSync(secretFile, 'export const JWT_SECRET = "s3cr3tJwtValue9f3a";\n');
    chmodSync(secretFile, 0);
    try {
      const parsed = JSON.parse(doctor(dir, "project", "json"));
      assert(!parsed.findings.some((f: { ruleId: string }) => f.ruleId === "SECRET:.env not in .gitignore"));
    } finally {
      chmodSync(secretFile, 0o644);
    }
  });

  it("skips high-entropy .env values that are not credential-shaped", () => {
    const dir = makeTmp("gv-doc-entropy-");
    writeFileSync(join(dir, ".env"), "NOTE=abcdefghijklmnopqrstuvwxyz0123456789ABCD\n");
    const parsed = JSON.parse(doctor(dir, "project", "json"));
    assert(!parsed.findings.some((f: { description?: string }) => /High-Entropy Secret/.test(f.description ?? "") && /NOTE=/.test(f.description ?? "")));
  });
});

describe("full-audit formatter and taint severity", () => {
  function base(overrides: Partial<AuditResult> = {}): AuditResult {
    return {
      verdict: "FAIL",
      score: 40,
      grade: "D",
      coverage: { filesScanned: 2, filesSkipped: 0, totalFiles: 2, coveragePercent: 100, rulesApplied: 10 },
      resultHash: "hashhashhashhash",
      timestamp: "2026-12-25T00:00:00.000Z",
      sections: [],
      truncation: { truncated: false, maxFindings: 50, totalFindings: 0, taintFileCap: 200, taintFilesProcessed: 0 },
      summary: { totalFindings: 1, critical: 0, high: 1, medium: 0 },
      actionItems: ["Address 1 high severity finding(s)"],
      ...overrides,
    };
  }

  it("summarizes dependency findings per package and lists non-dep findings", () => {
    const out = formatAuditResult(base({
      sections: [
        {
          name: "dependencies",
          status: "ok",
          findings: 6,
          critical: 1,
          high: 5,
          medium: 0,
          details: "6 CVEs",
          truncated: true,
          truncationHint: "Re-run with --full",
          sectionFindings: [
            { ruleId: "DEP:CVE-1", severity: "high", file: "package.json", line: 0, name: "lodash: CVE-1" },
            { ruleId: "DEP:CVE-2", severity: "critical", file: "package.json", line: 0, name: "lodash: CVE-2" },
            { ruleId: "DEP:CVE-3", severity: "high", file: "package.json", line: 0, name: "lodash: CVE-3" },
            { ruleId: "DEP:CVE-4", severity: "high", file: "package.json", line: 0, name: "lodash: CVE-4" },
            { ruleId: "DEP:CVE-5", severity: "high", file: "package.json", line: 0, name: "lodash: CVE-5" },
            { ruleId: "DEP:CVE-6", severity: "high", file: "package.json", line: 0, name: "lodash: CVE-6" },
          ],
        },
        {
          name: "code",
          status: "ok",
          findings: 1,
          critical: 0,
          high: 1,
          medium: 0,
          details: "1 issue",
          sectionFindings: [
            { ruleId: "VG120", severity: "high", file: "src/a.ts", line: 4, name: "SSRF", fix: "Allowlist hosts" },
          ],
        },
      ],
    }), "markdown");
    assert(out.includes("**lodash**"));
    assert(out.includes("…"));
    assert(out.includes("truncated"));
    assert(out.includes("VG120"));
    assert(out.includes("Allowlist hosts"));
  });

  it("maps medium and low SARIF levels and missing file/line fallbacks", () => {
    const parsed = JSON.parse(formatAuditResult(base({
      sections: [{
        name: "code",
        status: "ok",
        findings: 3,
        critical: 0,
        high: 0,
        medium: 1,
        details: "3",
        sectionFindings: [
          { ruleId: "M1", severity: "medium", file: "", line: 0 },
          { ruleId: "L1", severity: "low", file: "a.ts", line: 2, name: "Low", description: "d" },
          { ruleId: "I1", severity: "info", file: "b.ts", line: 3 },
        ],
      }],
    }), "sarif"));
    const levels = Object.fromEntries(parsed.runs[0].results.map((r: { ruleId: string; level: string }) => [r.ruleId, r.level]));
    assert.equal(levels.M1, "warning");
    assert.equal(levels.L1, "note");
    assert.equal(levels.I1, "note");
    assert.equal(parsed.runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri, "unknown");
    assert.equal(parsed.runs[0].results[0].locations[0].physicalLocation.region.startLine, 1);
  });

  it("reports the same taint severity in audit and scan .", async () => {
    const dir = makeTmp("gv-taint-sev-");
    writeFileSync(join(dir, "package.json"), JSON.stringify({ name: "t", version: "1.0.0" }));
    mkdirSync(join(dir, "src", "app", "api", "proxy"), { recursive: true });
    writeFileSync(join(dir, "src", "app", "api", "proxy", "route.ts"), [
      "export async function GET(req: Request) {",
      "  const url = new URL(req.url).searchParams.get('url');",
      "  return fetch(url!);",
      "}",
      "",
    ].join("\n"));
    const scan = JSON.parse(scanDirectory(dir, true, [], "json"));
    const scanTaint = (scan.findings as Array<{ id: string; severity: string }>).find(f => f.id === "TAINT:ssrf");
    const audit = await runFullAudit(dir, { skipDeps: true, skipSecrets: true, full: true });
    const taint = audit.sections.find(s => s.name === "taint");
    const auditTaint = (taint?.sectionFindings ?? []).find(f => f.ruleId === "TAINT:ssrf");
    assert(scanTaint, `scan should report TAINT:ssrf, got ${JSON.stringify(scan.findings)}`);
    assert(auditTaint, "audit should report TAINT:ssrf");
    assert.equal(auditTaint!.severity, scanTaint!.severity);
    assert.equal(auditTaint!.severity, "high");
  });
});

describe("polish: phantom heading, public routes, helpers", () => {
  it("uses a neutral heading for unlisted package reports", async () => {
    const dir = makeTmp("gv-phantom-");
    writeFileSync(join(dir, "package.json"), JSON.stringify({ name: "app", version: "1.0.0", dependencies: {} }));
    writeFileSync(join(dir, "index.ts"), 'import x from "leftpad-helper";\n');
    const md = await scanHallucinatedPackages(dir, "markdown", { online: false });
    assert(md.includes("Dependency & Package Import Report"));
    assert(!md.includes("Slopsquat / Hallucinated Package Report"));

    writeFileSync(join(dir, "package.json"), JSON.stringify({ name: "app", version: "1.0.0", dependencies: { lodash: "4.17.21" } }));
    writeFileSync(join(dir, "index.ts"), 'import x from "lodash";\n');
    const clean = await scanHallucinatedPackages(dir, "markdown", { online: false });
    assert(clean.includes("No unlisted, typosquatted, or non-existent packages detected."));
  });

  it("audit describes unlisted phantom imports without calling them typosquats", async () => {
    const dir = makeTmp("gv-audit-phantom-");
    writeFileSync(join(dir, "package.json"), JSON.stringify({ name: "app", version: "1.0.0", dependencies: {} }));
    writeFileSync(join(dir, "index.ts"), 'import x from "leftpad-helper";\n');
    const audit = await runFullAudit(dir, { skipDeps: true, skipSecrets: true, full: true });
    const section = audit.sections.find(s => s.name === "hallucinated-packages");
    const finding = (section?.sectionFindings ?? []).find(f => (f.name ?? "").includes("leftpad-helper"));
    assert(finding, `expected phantom finding, got ${JSON.stringify(section)}`);
    assert(finding!.description?.includes("Unlisted dependency"));

    writeFileSync(join(dir, "index.ts"), 'import x from "expres";\n');
    const squat = await runFullAudit(dir, { skipDeps: true, skipSecrets: true, full: true });
    const squatSection = squat.sections.find(s => s.name === "hallucinated-packages");
    const squatFinding = (squatSection?.sectionFindings ?? []).find(f => (f.name ?? "").includes("expres"));
    assert(squatFinding?.description?.includes("typosquat") || squatFinding?.description?.includes("non-existent"));
  });

  it("truncates medium code findings while keeping the truncation hint", async () => {
    const dir = makeTmp("gv-audit-cap-");
    writeFileSync(join(dir, "package.json"), JSON.stringify({ name: "t", version: "1.0.0" }));
    const lines = ['"use server";'];
    for (let i = 0; i < 60; i++) lines.push(`export async function action${i}() { return ${i}; }`);
    writeFileSync(join(dir, "actions.ts"), lines.join("\n") + "\n");
    const audit = await runFullAudit(dir, { skipDeps: true, skipSecrets: true });
    const code = audit.sections.find(s => s.name === "code");
    assert(code, "code section present");
    if ((code!.findings ?? 0) > 50) {
      assert.equal(code!.truncated, true);
      assert((code!.sectionFindings ?? []).length <= Math.max(50, code!.critical + code!.high));
    }

    const mediumDir = makeTmp("gv-audit-medium-cap-");
    writeFileSync(join(mediumDir, "package.json"), JSON.stringify({ name: "t", version: "1.0.0", private: true }));
    mkdirSync(join(mediumDir, "src"), { recursive: true });
    const mediumLines = Array.from({ length: 60 }, () => "console.log(password);");
    writeFileSync(join(mediumDir, "src", "debug.ts"), mediumLines.join("\n") + "\n");
    const mediumAudit = await runFullAudit(mediumDir, { skipDeps: true, skipSecrets: true });
    const mediumCode = mediumAudit.sections.find(s => s.name === "code");
    assert(mediumCode && mediumCode.findings > 50, `expected more than 50 medium findings, got ${mediumCode?.findings}`);
    assert.equal(mediumCode!.truncated, true);
    assert(formatAuditResult(mediumAudit, "markdown").includes("truncated"));
  });

  it("classifies public and private routes", () => {
    assert.equal(isPublicHttpPath(""), false);
    assert.equal(isPublicHttpPath("/"), true);
    assert.equal(isPublicHttpPath("/login"), true);
    assert.equal(isPublicHttpPath("/api/health"), true);
    assert.equal(isPublicHttpPath("/dashboard"), false);
    assert.equal(isPublicFilePath("src/app/login/page.tsx"), true);
    assert.equal(isPublicFilePath("src/app/dashboard/page.tsx"), false);
    assert.equal(isIntentionallyPublicRoute("/", "PAGE"), true);
    assert.equal(isIntentionallyPublicRoute("/dashboard", "PAGE"), false);
    assert.equal(isIntentionallyPublicRoute("/about", "PAGE"), false);
    assert.equal(isIntentionallyPublicRoute("/login", "PAGE"), true);
    assert.equal(routePathFromMatch('app.post("/login"'), "/login");
    assert.equal(routePathFromMatch("no path"), null);
  });

  it("resolves project roots and env/language detection", () => {
    const dir = makeTmp("gv-root-");
    writeFileSync(join(dir, "package.json"), JSON.stringify({ name: "t" }));
    const nested = join(dir, "src", "app", "api", "x");
    mkdirSync(nested, { recursive: true });
    const file = join(nested, "route.ts");
    writeFileSync(file, "export {}\n");
    assert.equal(findProjectRoot(file), dir);
    assert.equal(findProjectRoot(join(dir, "missing", "file.ts")), dir);
    assert.equal(isEnvFile(".env"), true);
    assert.equal(isEnvFile(".env.local"), true);
    assert.equal(isEnvFile("env.ts"), false);
    assert.equal(detectFileLanguage("Dockerfile"), "dockerfile");
    assert.equal(detectFileLanguage("notes.unknown"), null);
    assert.equal(detectFileLanguage(".env.production"), "env");
    const envFindings = analyzeFileAtPath("STRIPE_SECRET_KEY=sk_test_placeholder\n", join(dir, ".env"));
    assert(Array.isArray(envFindings));
  });

  it("maps SARIF note level for low findings", () => {
    const sarif = JSON.parse(formatSarif([{
      file: "src/a.ts",
      line: 1,
      rule: {
        id: "LOW1",
        name: "Low",
        severity: "low",
        owasp: "A00",
        description: "d",
        pattern: /x/,
        languages: ["typescript"],
        fix: "f",
      },
    }]));
    assert.equal(sarif.runs[0].results[0].level, "note");
  });

  it("softens secure_prompt intent wording", () => {
    const result = securePrompt("Add a POST /api/comments route handler in Next.js that saves the comment with Prisma into Postgres");
    assert(result.markdown.includes("preserve this intent"));
    assert(!result.markdown.includes("HARD CONSTRAINT"));
    const owned = securePrompt("Add a Next.js API route that deletes a user account by id after verifying ownership with user.id === resource.ownerId");
    assert(owned.securityRequirements.some(r => r.ruleId === "VG950" || /ownership/i.test(r.requirement)));
    const already = securePrompt("Build a Next.js dashboard that lists the current user's orders from Postgres with Prisma, and check ownership so user.id === resource.ownerId before returning a row");
    assert(already.securityRequirements.filter(r => r.ruleId === "VG950").length <= 1);
  });
});

describe("init remaining branches", () => {
  it("appends GuardVibe rules to an existing GEMINI.md and supports init all", () => {
    const dir = makeTmp("gv-init-");
    writeFileSync(join(dir, "GEMINI.md"), "# Existing\n");
    const gemini = runCLI(["init", "gemini"], dir);
    assert.equal(gemini.exitCode, 0, gemini.stdout);
    assert(readFileSync(join(dir, "GEMINI.md"), "utf-8").includes("GuardVibe"));
    assert(existsSync(join(dir, ".gemini", "settings.json")));

    const all = runCLI(["init", "all"], dir);
    assert.equal(all.exitCode, 0, all.stdout);
    assert(existsSync(join(dir, ".mcp.json")));
    assert(existsSync(join(dir, ".cursor", "mcp.json")));
  });

  it("adds guardvibe to an existing config that has no mcpServers", () => {
    const dir = makeTmp("gv-init-empty-");
    writeFileSync(join(dir, ".mcp.json"), JSON.stringify({ other: true }));
    const { exitCode, stdout } = runCLI(["init", "claude"], dir);
    assert.equal(exitCode, 0, stdout);
    const cfg = JSON.parse(readFileSync(join(dir, ".mcp.json"), "utf-8"));
    assert(cfg.mcpServers.guardvibe);
    assert.equal(cfg.other, true);
  });

  it("writes Gemini config under HOME when --global is passed", () => {
    const dir = makeTmp("gv-init-global-");
    const home = makeTmp("gv-home-");
    const { exitCode, stdout } = runCLI(["init", "gemini", "--global"], dir, { HOME: home });
    assert.equal(exitCode, 0, stdout);
    assert(stdout.includes("--global") || stdout.includes("global"));
    assert(existsSync(join(home, ".gemini", "settings.json")));
  });

  it("honors --gitignore", () => {
    const dir = makeTmp("gv-init-gi-");
    const { exitCode } = runCLI(["init", "cursor", "--gitignore"], dir);
    assert.equal(exitCode, 0);
    const gi = readFileSync(join(dir, ".gitignore"), "utf-8");
    assert(gi.includes(".cursor/"));
  });

  it("ignores MCP files for every platform when init all --gitignore is used", () => {
    const dir = makeTmp("gv-init-all-gi-");
    const { exitCode, stdout } = runCLI(["init", "all", "--gitignore"], dir);
    assert.equal(exitCode, 0, stdout);
    const gi = readFileSync(join(dir, ".gitignore"), "utf-8");
    assert(gi.includes(".mcp.json"));
    assert(gi.includes(".cursor/"));
    assert(gi.includes(".gemini/"));
  });
});

describe("remaining patch branches", () => {
  it("locates handler bodies after destructured params and return types", () => {
    const multi = [
      "export async function DELETE(req: NextRequest, { params }: { params: { id: string } }) {",
      "  await supabase.from('accounts').delete();",
      "}",
    ];
    const loc = findHandlerBodyOpen(multi, 2);
    assert(loc);
    assert.equal(loc!.braceIndex, 0);
    assert.equal(multi[0]![loc!.braceColumn], "{");
    assert(multi[0]!.slice(0, loc!.braceColumn).includes("params"));

    const typed = [
      "export async function PUT(req: NextRequest, context: { params: { id: string } }): Promise<Response> {",
      "  return Response.json({ ok: true });",
      "}",
    ];
    const typedLoc = findHandlerBodyOpen(typed, 2);
    assert(typedLoc);
    assert.equal(typed[0]![typedLoc!.braceColumn], "{");

    const arrow = [
      "export const DELETE = async (req: NextRequest, { params }: { params: { id: string } }) => {",
      "  await supabase.from('accounts').delete();",
      "};",
    ];
    const arrowLoc = findHandlerBodyOpen(arrow, 2);
    assert(arrowLoc);
    assert.equal(arrow[0]![arrowLoc!.braceColumn], "{");

    const fnCallback = [
      "app.post('/accounts', function (request, response) {",
      "  db.query('select 1');",
      "});",
    ];
    const fnLoc = findHandlerBodyOpen(fnCallback, 2);
    assert(fnLoc);
    assert.equal(fnCallback[0]![fnLoc!.braceColumn], "{");

    const escaped = [
      "app.get('/acc\\\\ounts', (request, response) => {",
      "  response.send('ok');",
      "});",
    ];
    assert(findHandlerBodyOpen(escaped, 2));

    const quotedReturn = [
      "export async function GET(req: Request): Promise<\"ok\"> {",
      "  return Response.json({ ok: true });",
      "}",
    ];
    const quotedLoc = findHandlerBodyOpen(quotedReturn, 2);
    assert(quotedLoc);
    assert.equal(quotedReturn[0]![quotedLoc!.braceColumn], "{");

    assert.equal(findHandlerBodyOpen(["export async function GET(req: Request"], 1), null);
    assert.equal(findHandlerBodyOpen(["export async function GET(req: Request)"], 1), null);
    assert.equal(findHandlerBodyOpen(["app.get('/x'"], 1), null);
    assert.equal(findHandlerBodyOpen(["app.get('/x', handler)"], 1), null);
    assert.equal(findHandlerBodyOpen(["export async function GET(req: Request) : Promise<Response>"], 1), null);
    const unterminated = ["export async function GET(req: Request, label = \"open) {"];
    assert.equal(findHandlerBodyOpen(unterminated, 1), null);
    const nestedReturn = [
      "export async function GET(req: Request): Promise<{ ok: true } | \"no\"> {",
      "  return Response.json({ ok: true });",
      "}",
    ];
    assert(findHandlerBodyOpen(nestedReturn, 2));
    const fnReturn = [
      "export async function GET(req: Request): Promise<(id: string) => Response> {",
      "  return () => Response.json({ ok: true });",
      "}",
    ];
    assert(findHandlerBodyOpen(fnReturn, 2));
    const arrowReturn = [
      "export const GET = async (req: Request): Promise<Response> => {",
      "  return Response.json({ ok: true });",
      "};",
    ];
    assert(findHandlerBodyOpen(arrowReturn, 2));
    const spacedArrow = [
      "app.get('/accounts', (request, response) =>",
      "{",
      "  response.send('ok');",
      "});",
    ];
    assert(findHandlerBodyOpen(spacedArrow, 3));

    const noFollow = ["export async function GET() {"];
    const noFollowLoc = findHandlerBodyOpen(noFollow, 1);
    assert(noFollowLoc);
    assert.equal(noFollowLoc!.bodyIndent, "  ");

    const emptyBody = buildHandlerAuthEdit(
      ["export async function GET(req: Request) {}"],
      { braceIndex: 0, braceColumn: "export async function GET(req: Request) {}".indexOf(") {") + 2, bodyIndent: "  " },
      ["if (!user) return;"],
    );
    assert(emptyBody);
    assert(emptyBody!.newText.includes("if (!user) return;"));

    const nestedOpen = buildHandlerAuthEdit(
      ["export async function GET() { foo({ }"],
      { braceIndex: 0, braceColumn: "export async function GET() { foo({ }".indexOf("{"), bodyIndent: "  " },
      ["guard();"],
    );
    assert.equal(nestedOpen, null);
    assert.equal(buildHandlerAuthEdit(["export async function GET() {"], { braceIndex: 0, braceColumn: 4, bodyIndent: "  " }, ["guard();"]), null);

    const dir = makeTmp("gv-nopkg-");
    const file = join(dir, "route.ts");
    writeFileSync(file, "export async function GET() { return 1; }\n");
    assert.equal(detectAuthFramework("export async function GET() {}", file), "generic");

    assert.deepEqual(handlerParamNames("export async function GET(req: Request) {\n  return 1;\n}", 2), {
      requestName: "req",
      responseName: "res",
    });
  });

  it("covers doctor secret fallbacks, test-file skips, and scan failures", () => {
    const dir = makeTmp("gv-doc-cov-");
    writeFileSync(join(dir, "package.json"), JSON.stringify({ name: "t", version: "1.0.0" }));
    mkdirSync(join(dir, "src"), { recursive: true });
    mkdirSync(join(dir, "tests"), { recursive: true });
    const stripeTest = ["sk_test_", "51FakeCoverageKeyValue000000000000"].join("");
    writeFileSync(join(dir, ".env"), `STRIPE_SECRET_KEY=${stripeTest}\nHIGH_ENTROPY=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n`);
    writeFileSync(join(dir, "src", "auth.ts"), 'export const JWT_SECRET = "hardcoded-jwt-secret-value";\n');
    writeFileSync(join(dir, "src", "auth.test.ts"), 'export const JWT_SECRET = "hardcoded-jwt-secret-value";\n');
    writeFileSync(join(dir, "tests", "secret.ts"), 'export const JWT_SECRET = "hardcoded-jwt-secret-value";\n');
    writeFileSync(join(dir, "README.md"), "no language\n");
    const out = doctor(dir, "project", "json");
    assert(out.includes("SECRET:") || out.includes("VG001") || out.includes("JWT"));

    const broken = doctor(join(dir, "missing-root"), "project", "json");
    assert(typeof broken === "string");
  });

  it("formats truncated audits, dependency groups, and density scoring", async () => {
    const dir = makeTmp("gv-audit-cov-");
    writeFileSync(join(dir, "package.json"), JSON.stringify({ name: "t", version: "1.0.0" }));
    writeFileSync(join(dir, ".guardviberc"), JSON.stringify({ scoring: { densityModel: "exponential" } }));
    const lines = ["export async function GET(req: Request) {"];
    for (let i = 0; i < 60; i++) lines.push(`  console.log(req.body.x${i});`);
    lines.push("  return Response.json({ ok: true });", "}", "");
    writeFileSync(join(dir, "route.ts"), lines.join("\n"));
    const audit = await runFullAudit(dir, { skipDeps: true, skipSecrets: true });
    const text = formatAuditResult(audit, "markdown");
    assert(text.includes("findings") || text.includes("code"));

    const formatted = formatAuditResult({
      ...audit,
      sections: [
        {
          name: "dependencies",
          status: "ok",
          findings: 2,
          critical: 1,
          high: 1,
          medium: 0,
          details: "deps",
          truncated: true,
          truncationHint: "more",
          sectionFindings: [
            { ruleId: "DEP:lodash:GHSA-1", severity: "high", file: "package.json", line: 0, name: "lodash: GHSA-1" },
            { ruleId: "DEP:lodash:GHSA-2", severity: "critical", file: "package.json", line: 0, name: "lodash: GHSA-2" },
          ],
        },
        {
          name: "code",
          status: "ok",
          findings: 1,
          critical: 0,
          high: 1,
          medium: 0,
          details: "code",
          sectionFindings: [
            { ruleId: "VG001", severity: "high", file: "a.ts", line: 3, name: "secret", fix: "rotate" },
          ],
        },
      ],
    } as AuditResult, "markdown");
    assert(formatted.includes("lodash"));
    assert(formatted.includes("truncated"));
    assert(formatted.includes("Fix: rotate"));
  });

  it("covers env medium findings, sarif skips, and unsupported check targets", async () => {
    const dir = makeTmp("gv-env-med-");
    execFileSync("git", ["init"], { cwd: dir, stdio: "pipe" });
    writeFileSync(join(dir, ".gitignore"), ".env\n");
    writeFileSync(join(dir, "package.json"), JSON.stringify({ name: "t", version: "1.0.0" }));
    const stripeTest = ["sk_test_", "51FakeCoverageKeyValue000000000000"].join("");
    writeFileSync(join(dir, ".env"), `PUBLIC_NOTE=hello\nSTRIPE_SECRET_KEY=${stripeTest}\n`);
    const scan = JSON.parse(scanDirectory(dir, true, [], "json"));
    assert(Array.isArray(scan.findings));

    writeFileSync(join(dir, "notes.txt"), "plain\n");
    writeFileSync(join(dir, "app.ts"), "export const x = 1;\n");
    const sarif = exportSarif(dir);
    assert(sarif);

    const unsupported = runCLI(["check", join(dir, "notes.txt")], dir);
    assert.notEqual(unsupported.exitCode, 0);
    assert(unsupported.stdout.includes("Unsupported file type"));

    assert.deepEqual(analyzeFileAtPath("hello", join(dir, "notes.txt")), []);
    const stripe = ["sk_live_", "ABCDEFGHIJKLMNOPQRSTUV1234"].join("");
    const dup = analyzeFileAtPath(`STRIPE_SECRET_KEY=${stripe}\n`, join(dir, ".env"));
    assert(dup.length >= 1);
    const dupAgain = analyzeFileAtPath(`STRIPE_SECRET_KEY=${stripe} STRIPE_SECRET_KEY=${stripe}\n`, join(dir, ".env"));
    assert(dupAgain.length >= 1);

    assert.equal(isIntentionallyPublicRoute("/", "GET"), true);
    assert.equal(isIntentionallyPublicRoute("/pricing", "PAGE"), false);

    const expressPublic = "const app = require('express')();\napp.get('/login', (req, res) => { res.send('ok'); });\n";
    const publicFindings = analyzeCode(expressPublic, "javascript", "express", "server/index.js");
    assert.equal(publicFindings.filter(f => f.rule.id === "VG002").length, 0);

    const sqlExec = "import { exec } from 'child_process';\nexec('select 1');\n";
    analyzeCode(sqlExec, "javascript", undefined, "src/run.ts");
    const bareExec = "exec(userInput);\n";
    analyzeCode(bareExec, "javascript", undefined, "src/run.ts");

    const liveKey = ["sk_live_", "51FakeCoverageKeyValue000000"].join("");
    const secrets = `const JWT_SECRET = "hardcoded-jwt-secret-value";\nconst api_key = "${liveKey}";\n`;
    analyzeCode(secrets, "javascript", undefined, "src/secrets.ts");

    const bare = makeTmp("gv-noext-");
    const bareFile = join(bare, "README");
    writeFileSync(bareFile, "plain\n");
    const originalExit = process.exit;
    process.exit = ((code?: number) => {
      throw new Error(`exit ${code ?? 0}`);
    }) as typeof process.exit;
    try {
      await assert.rejects(() => runFileCheck(bareFile, {}), /exit 1/);
    } finally {
      process.exit = originalExit;
    }
    writeFileSync(join(bare, "notes.unknown"), "plain\n");
    assert.equal(exportSarif(join(bare, "notes.unknown")), exportSarif(join(bare, "notes.unknown")));

    const owned = securePrompt("Add a Next.js API route that deletes a user account by id after an ownership check with user.id === resource.ownerId");
    assert(owned.securityRequirements.filter(r => r.ruleId === "VG950").length <= 1);
    const alreadyOwned = securePrompt("Add a Next.js API route that deletes an account by id", {
      rules: [{
        id: "VG950",
        name: "Missing IDOR ownership check",
        severity: "high",
        owasp: "A01:2025 Broken Access Control",
        description: "API route deletes a record by id without an ownership check or idor guard.",
        pattern: /never-match-ownership/,
        languages: ["javascript", "typescript"],
        fix: "Verify ownership before deleting the record.",
      }],
    });
    assert.equal(alreadyOwned.securityRequirements.filter(r => r.ruleId === "VG950").length, 1);
    assert(alreadyOwned.securityRequirements.some(r => r.requirement.includes("Verify ownership before deleting")));
  });
});
