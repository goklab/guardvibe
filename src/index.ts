#!/usr/bin/env node
import { resolveCredential, withDashboardSync } from "./utils/dashboard-sync.js";
import { isCapturing, captureSync } from "./utils/sync-capture.js";

import { createRequire } from "module";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";
import { renderFindings } from "./tools/check-code.js";
import { analyzeFileSecurity } from "./tools/file-security.js";

const require = createRequire(import.meta.url);
const pkg = require("../package.json") as { version: string };
import { checkProject } from "./tools/check-project.js";
import { getSecurityDocs } from "./tools/get-security-docs.js";
import { checkDependencies } from "./tools/check-deps.js";
import { scanDirectory } from "./tools/scan-directory.js";
import { scanDependencies } from "./tools/scan-dependencies.js";
import { scanHallucinatedPackages } from "./tools/scan-hallucinated.js";
import { scanSecrets } from "./tools/scan-secrets.js";
import { scanStaged } from "./tools/scan-staged.js";
import { complianceReport } from "./tools/compliance-report.js";
import { exportSarif } from "./tools/export-sarif.js";
import { checkPackageHealth } from "./tools/check-package-health.js";
import { fixCode } from "./tools/fix-code.js";
import { auditConfig } from "./tools/audit-config.js";
import { generatePolicy } from "./tools/generate-policy.js";
import { reviewPr } from "./tools/review-pr.js";
import { scanSecretsHistory } from "./tools/scan-secrets-history.js";
import { policyCheck } from "./tools/policy-check.js";
import { analyzeTaint, formatTaintFindings } from "./tools/taint-analysis.js";
import { analyzeCrossFileTaint, formatCrossFileTaintFindings } from "./tools/cross-file-taint.js";
import { checkCommand } from "./tools/check-command.js";
import { scanConfigChange } from "./tools/scan-config-change.js";
import { repoSecurityPosture } from "./tools/repo-posture.js";
import { explainRemediation } from "./tools/explain-remediation.js";
import { discoverPlugins } from "./plugins/loader.js";
import { builtinRules } from "./data/rules/index.js";
import type { SecurityRule } from "./data/rules/types.js";
import { loadConfig } from "./utils/config.js";
import { setRules, getRules } from "./utils/rule-registry.js";
import { recordScan, recordFix, recordSecrets, recordDependencyCVEs, recordGrade, getSummaryLine } from "./lib/stats.js";
import { securityStats } from "./tools/security-stats.js";
import { auditMcpConfig } from "./tools/audit-mcp-config.js";
import { scanHostConfig } from "./tools/scan-host-config.js";
import { doctor } from "./tools/doctor.js";
import { formatHostFindings, redactSecrets } from "./server/types.js";
import { verifyFix } from "./tools/verify-fix.js";
import { fixCode as fixCodeTool, type FixSuggestion } from "./tools/fix-code.js";
import { secureThis } from "./tools/secure-this.js";
import { securePrompt } from "./tools/secure-prompt.js";
import { buildAgentReport } from "./tools/agent-output.js";
import { analyzeAuthCoverage, findMiddlewareFile, formatAuthCoverage } from "./tools/auth-coverage.js";
import { buildDeepScanPrompt, parseDeepScanResult, formatDeepScanFindings, callLLM } from "./tools/deep-scan.js";
import { runFullAudit, formatAuditResult } from "./tools/full-audit.js";
import { generateRemediationPlan, formatRemediationPlan } from "./tools/remediation-plan.js";
import { resolveSafePath, resolveContainedFile, setAllowedRoots, rootsFromFileUris } from "./utils/safe-path.js";
import { walkJsFiles } from "./utils/safe-walk.js";
import { BUILTIN_TOOL_NAME_SET } from "./server/builtin-tools.js";
import { TOOL_ANNOTATIONS } from "./server/tool-annotations.js";
import { isSafeGitRef, resolveGitCommit } from "./tools/diff-aware.js";
// verify-remediation logic is inline in the tool handler below

// Helper: merge stats summary into JSON output instead of concatenating two JSON objects
function mergeStatsIntoOutput(results: string, summary: string, format: string): string {
  if (format === "json" && summary) {
    try {
      const parsed = JSON.parse(results);
      const stats = JSON.parse(summary);
      return JSON.stringify({ ...parsed, _meta: stats.guardvibeStats ?? stats });
    } catch { /* fall through */ }
  }
  return results + summary;
}

function mcpPathFailure(error: string) {
  return { content: [{ type: "text" as const, text: JSON.stringify({ error }) }] };
}

function guardMcpPath(inputPath: string): { ok: true; path: string } | { ok: false; error: string } {
  const result = resolveSafePath(inputPath);
  if (!result.ok || !result.path) {
    return { ok: false, error: result.error ?? "Path is outside the allowed project roots." };
  }
  return { ok: true, path: result.path };
}

async function refreshMcpRoots(): Promise<void> {
  try {
    const capabilities = server.server.getClientCapabilities();
    if (!capabilities?.roots) return;
    const listed = await server.server.listRoots();
    const roots = rootsFromFileUris((listed.roots ?? []).map((root) => root.uri));
    if (roots.length > 0) setAllowedRoots(roots);
  } catch {
    // Client does not support roots; keep the process working directory.
  }
}

const server = new McpServer({
  name: "guardvibe",
  version: pkg.version,
  description: `Deterministic security MCP with ${builtinRules.length} rules and 39 tools. Use secure_prompt before generating code, scan_file after edits, and full_audit for a PASS/FAIL/WARN verdict. Runs locally, with network requests for npm update checks and OSV and package lookups; optional deep_scan sends code to an LLM provider only if an API key is set.`,
});

// Optional dashboard sync for scan tools. Without a key, handlers are called directly.
const MCP_SYNC_TOOLS: Record<string, string[]> = {
  check_code: ["file"],
  check_project: ["check-project"],
  scan_directory: ["scan-directory"],
  scan_dependencies: ["scan-dependencies"],
  scan_hallucinated_packages: ["scan-hallucinated"],
  scan_secrets: ["scan-secrets"],
  scan_staged: ["scan-staged", "sarif"],
  compliance_report: ["compliance-report"],
  export_sarif: ["sarif"],
  audit_config: ["audit-config"],
  review_pr: ["review-pr"],
  scan_secrets_history: ["scan-secrets-history"],
  policy_check: ["policy-check"],
  analyze_dataflow: ["taint-analysis"],
  analyze_cross_file_dataflow: ["cross-file-taint"],
  check_command: ["check-command"],
  scan_config_change: ["scan-config-change"],
  repo_security_posture: ["repo-posture"],
  scan_file: ["mcp-file"],
  scan_changed_files: ["changed"],
  audit_mcp_config: ["types"],
  scan_host_config: ["types"],
  guardvibe_doctor: ["types"],
  auth_coverage: ["auth-coverage"],
  full_audit: ["full-audit"],
};

{
  const register = server.tool.bind(server) as (...args: any[]) => any;
  (server as any).tool = (name: string, ...rest: any[]) => {
    const tags = Object.prototype.hasOwnProperty.call(MCP_SYNC_TOOLS, name) ? MCP_SYNC_TOOLS[name] : undefined;
    const last = rest.length - 1;
    if (tags && last >= 0 && typeof rest[last] === "function") {
      const handler = rest[last] as (...args: any[]) => any;
      rest[last] = function (this: unknown, ...args: any[]) {
        if (process.env.GUARDVIBE_NO_UPLOAD === "1" || isCapturing() || !resolveCredential()) {
          return handler.apply(this, args);
        }
        const input = args[0] && typeof args[0] === "object" ? args[0] as Record<string, unknown> : {};
        const inputPath = [input.path, input.file_path, input.manifest_path, input.cwd]
          .find((v): v is string => typeof v === "string" && v.length > 0);
        let path = process.cwd();
        let fallbackFile: string | undefined;
        if (name === "scan_config_change") {
          fallbackFile = typeof input.file_path === "string" ? input.file_path : "config";
        } else if (inputPath && name !== "check_code") {
          const guarded = guardMcpPath(inputPath);
          if (guarded.ok) path = guarded.path;
          else return handler.apply(this, args);
        }
        if (name === "check_code" || name === "analyze_dataflow") fallbackFile = "(inline)";
        return withDashboardSync({ path, tags, fallbackFile }, () => handler.apply(this, args));
      };
    }
    return register(name, ...rest);
  };
}


// Tool 1: Analyze code for security vulnerabilities
server.tool(
  "check_code",
  "Scan an inline code snippet. Prefer scan_file for files on disk.",
  {
    code: z.string().describe("Code snippet"),
    language: z
      .enum(["javascript", "typescript", "python", "go", "dockerfile", "html", "sql", "shell", "yaml", "terraform", "firestore"])
      .describe("Language"),
    framework: z
      .string()
      .optional()
      .describe("Optional framework context"),
    format: z.enum(["markdown", "json"]).default("markdown").describe("markdown or json"),
  },
  TOOL_ANNOTATIONS.check_code,
  async ({ code, language, framework, format }) => {
    const rules = getRules();
    const findings = analyzeFileSecurity(code, language, framework, undefined, undefined, rules);
    const results = renderFindings(findings, language, framework, format, undefined);
    const cwd = process.cwd();
    recordScan(cwd, { toolName: "check_code", filesScanned: 1, findings: findings.map(f => ({ severity: f.rule.severity, ruleId: f.rule.id })) });
    const summary = getSummaryLine(cwd, findings.length, format);
    return {
      content: [{ type: "text", text: mergeStatsIntoOutput(results, summary, format) }],
    };
  }
);

// Tool 2: Scan entire project for security vulnerabilities
server.tool(
  "check_project",
  "Scan an in-memory file list and return a project score. Prefer scan_directory for a folder on disk.",
  {
    files: z
      .array(
        z.object({
          path: z.string().describe("File path"),
          content: z.string().describe("File contents"),
        })
      )
      .describe("Files to scan"),
    format: z.enum(["markdown", "json"]).default("markdown").describe("markdown or json"),
  },
  TOOL_ANNOTATIONS.check_project,
  async ({ files, format }) => {
    const rules = getRules();
    const results = checkProject(files, format, rules);
    let findingCount = 0;
    const cwd = process.cwd();
    try {
      const parsed = JSON.parse(results);
      findingCount = parsed?.summary?.total ?? 0;
      const grade = parsed?.summary?.grade;
      const score = parsed?.summary?.score;
      if (grade && score != null) recordGrade(cwd, grade, score);
      recordScan(cwd, { toolName: "check_project", filesScanned: files.length, findings: (parsed?.findings ?? []).map((f: any) => ({ severity: f.severity, ruleId: f.id })) });
    } catch {
      const m = /Issues found:\s*(\d+)/.exec(results);
      findingCount = m ? parseInt(m[1], 10) : 0;
      recordScan(cwd, { toolName: "check_project", filesScanned: files.length, findings: [] });
    }
    const summary = getSummaryLine(cwd, findingCount, format);
    return {
      content: [{ type: "text", text: mergeStatsIntoOutput(results, summary, format) }],
    };
  }
);

// Tool 3: Get security documentation and best practices (renumbered from Tool 2)
server.tool(
  "get_security_docs",
  "Return secure-coding guidance for a topic or framework.",
  {
    topic: z
      .string()
      .describe(
        'Security topic to look up (e.g. "express authentication", "sql injection prevention", "nextjs csrf", "react xss", "owasp top 10")'
      ),
  },
  TOOL_ANNOTATIONS.get_security_docs,
  async ({ topic }) => {
    const docs = getSecurityDocs(topic);
    return {
      content: [{ type: "text", text: docs }],
    };
  }
);

// Tool 4: Check dependencies for known vulnerabilities
const packageSchema = z.object({
  name: z.string().describe("Package name (e.g. lodash, express, django)"),
  version: z.string().describe("Package version (e.g. 4.17.20)"),
  ecosystem: z
    .enum(["npm", "PyPI", "Go"])
    .default("npm")
    .describe("Package ecosystem"),
});

server.tool(
  "check_dependencies",
  "Look up CVEs for named packages via OSV.",
  {
    packages: z.preprocess(
      (val) => {
        if (typeof val === "string") {
          try {
            return JSON.parse(val);
          } catch {
            return val;
          }
        }
        return val;
      },
      z.array(packageSchema)
    ).describe("List of packages to check: [{name, version, ecosystem}]"),
    format: z.enum(["markdown", "json"]).default("markdown").describe("markdown or json"),
  },
  TOOL_ANNOTATIONS.check_dependencies,
  async ({ packages, format }) => {
    try {
      const results = await checkDependencies(packages, format);
      return { content: [{ type: "text", text: results }] };
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : String(err);
      return { content: [{ type: "text", text: `⚠️ Dependency check failed: ${msg}\n\nThis may be a network issue reaching the OSV database. Try again or check your internet connection.` }] };
    }
  }
);

// Tool 5: Scan directory for security vulnerabilities (filesystem-native)
server.tool(
  "scan_directory",
  "Scan a directory on disk, including taint analysis, .env secrets, and a security score.",
  {
    path: z.string().describe("Directory path to scan (e.g. './src', '.')"),
    recursive: z.boolean().optional().default(true).describe("Scan subdirectories"),
    exclude: z.array(z.string()).optional().default([]).describe("Additional directories to exclude"),
    format: z.enum(["markdown", "json"]).default("markdown").describe("markdown or json"),
    baseline: z.string().optional().describe("Previous scan JSON for baseline comparison"),
  },
  TOOL_ANNOTATIONS.scan_directory,
  async ({ path, recursive, exclude, format, baseline }) => {
    await refreshMcpRoots();
    const guarded = guardMcpPath(path);
    if (!guarded.ok) return mcpPathFailure(guarded.error);
    path = guarded.path;
    const rules = getRules();
    const results = scanDirectory(path, recursive, exclude, format, rules, baseline);
    // Record stats from scan_directory results
    let findingCount = 0;
    const { resolve: resolvePath } = await import("path");
    const root = resolvePath(path);
    try {
      const parsed = JSON.parse(results);
      findingCount = parsed?.summary?.total ?? 0;
      const grade = parsed?.summary?.grade;
      const score = parsed?.summary?.score;
      if (grade && score != null) recordGrade(root, grade, score);
      recordScan(root, { toolName: "scan_directory", filesScanned: parsed?.metadata?.filesScanned ?? 0, findings: (parsed?.findings ?? []).map((f: any) => ({ severity: f.severity, ruleId: f.id })) });
    } catch {
      const m = /Issues found:\s*(\d+)/.exec(results);
      findingCount = m ? parseInt(m[1], 10) : 0;
      recordScan(root, { toolName: "scan_directory", filesScanned: 0, findings: [] });
    }
    const summary = getSummaryLine(root, findingCount, format);
    return { content: [{ type: "text", text: mergeStatsIntoOutput(results, summary, format) }] };
  }
);

// Tool 6: Scan manifest/lockfile for dependency vulnerabilities
server.tool(
  "scan_dependencies",
  "Scan a lockfile or manifest for known CVEs, summarized per package.",
  {
    manifest_path: z.string().describe("Manifest path"),
    format: z.enum(["markdown", "json"]).default("markdown").describe("markdown or json"),
  },
  TOOL_ANNOTATIONS.scan_dependencies,
  async ({ manifest_path, format }) => {
    await refreshMcpRoots();
    const guarded = guardMcpPath(manifest_path);
    if (!guarded.ok) return mcpPathFailure(guarded.error);
    manifest_path = guarded.path;
    const results = await scanDependencies(manifest_path, format);
    // Record dependency CVE stats
    const { resolve: resolvePath, dirname } = await import("path");
    const root = dirname(resolvePath(manifest_path));
    try {
      const parsed = JSON.parse(results);
      const cveCount = parsed?.summary?.total ?? 0;
      if (cveCount > 0) recordDependencyCVEs(root, cveCount);
      recordScan(root, { toolName: "scan_dependencies", filesScanned: 1, findings: (parsed?.packages ?? []).flatMap((p: any) => (p.vulnerabilities ?? []).map((v: any) => ({ severity: v.severity, ruleId: `DEP-${p.name}` }))) });
    } catch {
      recordScan(root, { toolName: "scan_dependencies", filesScanned: 1, findings: [] });
    }
    return { content: [{ type: "text", text: results }] };
  }
);

// Detect AI-hallucinated / slopsquatted packages (phantom imports + typosquats + registry truth)
server.tool(
  "scan_hallucinated_packages",
  "Find unlisted imports, typosquats, and non-existent packages. Use online:false for an offline scan.",
  {
    path: z.string().default(".").describe("Repository root to scan (default current directory)"),
    online: z.boolean().default(true).describe("Query npm for existence and age. false = offline only"),
    format: z.enum(["markdown", "json"]).default("markdown").describe("markdown or json"),
  },
  TOOL_ANNOTATIONS.scan_hallucinated_packages,
  async ({ path, online, format }) => {
    await refreshMcpRoots();
    const guarded = guardMcpPath(path);
    if (!guarded.ok) return mcpPathFailure(guarded.error);
    path = guarded.path;
    try {
      const results = await scanHallucinatedPackages(path, format, { online });
      const { resolve: resolvePath } = await import("path");
      const root = resolvePath(path);
      try {
        const parsed = format === "json" ? JSON.parse(results) : null;
        recordScan(root, { toolName: "scan_hallucinated_packages", filesScanned: 1, findings: (parsed?.findings ?? []).map((f: any) => ({ severity: f.severity, ruleId: f.ruleId })) });
      } catch { recordScan(root, { toolName: "scan_hallucinated_packages", filesScanned: 1, findings: [] }); }
      return { content: [{ type: "text", text: results }] };
    } catch (e) {
      return { content: [{ type: "text", text: `# GuardVibe Slopsquat Report\n\nError scanning ${path}: ${(e as Error).message}\n\nThis may be a network issue reaching the npm registry. Retry with online:false for a deterministic offline scan.` }] };
    }
  }
);

// Tool 7: Scan for leaked secrets, API keys, and credentials
server.tool(
  "scan_secrets",
  "Find leaked secrets in source and .env files.",
  {
    path: z.string().describe("File or directory path to scan"),
    recursive: z.boolean().optional().default(true).describe("Scan subdirectories"),
    format: z.enum(["markdown", "json"]).default("markdown").describe("markdown or json"),
  },
  TOOL_ANNOTATIONS.scan_secrets,
  async ({ path, recursive, format }) => {
    await refreshMcpRoots();
    const guarded = guardMcpPath(path);
    if (!guarded.ok) return mcpPathFailure(guarded.error);
    path = guarded.path;
    const results = scanSecrets(path, recursive, format);
    // Record secret findings
    let secretCount = 0;
    try {
      const parsed = JSON.parse(results);
      secretCount = parsed?.summary?.total ?? 0;
    } catch {
      const m = /Secrets found:\s*(\d+)/.exec(results);
      secretCount = m ? parseInt(m[1], 10) : 0;
    }
    const { resolve: resolvePath } = await import("path");
    if (secretCount > 0) recordSecrets(resolvePath(path), secretCount);
    recordScan(resolvePath(path), { toolName: "scan_secrets", filesScanned: 0, findings: [] });
    return { content: [{ type: "text", text: results }] };
  }
);

// Tool 8: Scan git-staged files before committing
server.tool(
  "scan_staged",
  "Scan git-staged files. Diff-aware by default.",
  {
    format: z.enum(["markdown", "json"]).default("markdown").describe("markdown or json"),
    diff_aware: z.boolean().default(true).describe("Report only newly staged lines"),
  },
  TOOL_ANNOTATIONS.scan_staged,
  async ({ format, diff_aware }) => {
    const rules = getRules();
    const cwd = process.cwd();
    const results = scanStaged(cwd, format, rules, { diffAware: diff_aware });
    let findingCount = 0;
    try {
      const parsed = JSON.parse(results);
      findingCount = parsed?.summary?.total ?? 0;
      recordScan(cwd, { toolName: "scan_staged", filesScanned: parsed?.summary?.stagedFiles ?? 0, findings: (parsed?.findings ?? []).map((f: any) => ({ severity: f.severity, ruleId: f.id })) });
    } catch {
      const m = /Issues found:\s*(\d+)/.exec(results);
      findingCount = m ? parseInt(m[1], 10) : 0;
      recordScan(cwd, { toolName: "scan_staged", filesScanned: 0, findings: [] });
    }
    const summary = getSummaryLine(cwd, findingCount, format);
    return { content: [{ type: "text", text: mergeStatsIntoOutput(results, summary, format) }] };
  }
);

// Tool 9: Generate compliance-focused security report
server.tool(
  "compliance_report",
  "Map findings to SOC2, PCI-DSS, HIPAA, GDPR, ISO27001, or EU AI Act controls.",
  {
    path: z.string().describe("Directory to scan"),
    framework: z.enum(["SOC2", "PCI-DSS", "HIPAA", "GDPR", "ISO27001", "EUAIACT", "all"]).describe("Compliance framework"),
    format: z.enum(["markdown", "json"]).default("markdown").describe("markdown or json"),
    mode: z.enum(["full", "executive"]).default("full").describe("Report mode: full (detailed) or executive (C-level summary)"),
  },
  TOOL_ANNOTATIONS.compliance_report,
  async ({ path, framework, format, mode }) => {
    await refreshMcpRoots();
    const guarded = guardMcpPath(path);
    if (!guarded.ok) return mcpPathFailure(guarded.error);
    path = guarded.path;
    const rules = getRules();
    const results = complianceReport(path, framework, format, rules, mode);
    return { content: [{ type: "text", text: results }] };
  }
);

// Tool 10: Export scan results in SARIF v2.1.0 format
server.tool(
  "export_sarif",
  "Scan a directory and return SARIF v2.1.0.",
  {
    path: z.string().describe("Directory to scan"),
  },
  TOOL_ANNOTATIONS.export_sarif,
  async ({ path }) => {
    await refreshMcpRoots();
    const guarded = guardMcpPath(path);
    if (!guarded.ok) return mcpPathFailure(guarded.error);
    path = guarded.path;
    const rules = getRules();
    const results = exportSarif(path, rules);
    return { content: [{ type: "text", text: results }] };
  }
);

// Tool 11: Check package health and typosquat risk
server.tool(
  "check_package_health",
  "Check package typosquat risk, maintenance, and adoption.",
  {
    packages: z.array(z.string()).describe("Package names"),
    format: z.enum(["markdown", "json"]).default("markdown").describe("markdown or json"),
  },
  TOOL_ANNOTATIONS.check_package_health,
  async ({ packages, format }) => {
    try {
      const results = await checkPackageHealth(packages, format);
      return { content: [{ type: "text", text: results }] };
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : String(err);
      return { content: [{ type: "text", text: `⚠️ Package health check failed: ${msg}\n\nThis may be a network issue reaching the npm registry. Try again or check your internet connection.` }] };
    }
  }
);

// Tool 12: Auto-fix security vulnerabilities
server.tool(
  "fix_code",
  "Suggest patches for vulnerable code. Follow with verify_fix.",
  {
    code: z.string().describe("The code snippet to analyze and fix"),
    language: z
      .enum(["javascript", "typescript", "python", "go", "dockerfile", "html", "sql", "shell", "yaml", "terraform", "firestore"])
      .describe("Language"),
    framework: z
      .string()
      .optional()
      .describe("Optional framework context"),
    format: z.enum(["markdown", "json"]).default("json").describe("json or markdown"),
  },
  TOOL_ANNOTATIONS.fix_code,
  async ({ code, language, framework, format }) => {
    const rules = getRules();
    const results = fixCode(code, language, framework, undefined, format, rules);
    // Record fix stats
    try {
      const parsed = JSON.parse(results);
      const fixCount = parsed?.total ?? 0;
      if (fixCount > 0) recordFix(process.cwd(), fixCount);
    } catch { /* markdown format — skip */ }
    return {
      content: [{ type: "text", text: results }],
    };
  }
);

// Tool 37: secure_this — close the loop (scan → apply verified fix → re-verify)
server.tool(
  "secure_this",
  "Apply only fixes that re-scan clean, then return the verified code.",
  {
    code: z.string().describe("The code to scan and secure"),
    language: z
      .enum(["javascript", "typescript", "python", "go", "dockerfile", "html", "sql", "shell", "yaml", "terraform", "firestore"])
      .describe("Language"),
    framework: z.string().optional().describe("Framework context (e.g. express, nextjs, react)"),
    filePath: z.string().optional().describe("Optional file path for context; the file is not written"),
  },
  TOOL_ANNOTATIONS.secure_this,
  async ({ code, language, framework, filePath }) => {
    const rules = getRules();
    const result = secureThis(code, language, { framework, filePath, rules });
    if (result.applied.length > 0) {
      try { recordFix(process.cwd(), result.applied.length); } catch { /* stats best-effort */ }
    }
    return { content: [{ type: "text", text: JSON.stringify(result) }] };
  }
);

// Tool 13: Cross-file configuration security audit
server.tool(
  "audit_config",
  "Audit app config files (headers, middleware, env). Use guardvibe_doctor for host/MCP config.",
  {
    path: z.string().describe("Project root directory to audit"),
    format: z.enum(["markdown", "json"]).default("markdown").describe("Output format"),
  },
  TOOL_ANNOTATIONS.audit_config,
  async ({ path, format }) => {
    await refreshMcpRoots();
    const guarded = guardMcpPath(path);
    if (!guarded.ok) return mcpPathFailure(guarded.error);
    path = guarded.path;
    const results = auditConfig(path, format);
    return { content: [{ type: "text", text: results }] };
  }
);

// Tool 14: Generate security policies based on detected stack
server.tool(
  "generate_policy",
  "Generate CSP, CORS, RLS, and header policy from the detected stack.",
  {
    path: z.string().describe("Project root directory to scan"),
    format: z.enum(["markdown", "json"]).default("markdown").describe("Output format"),
  },
  TOOL_ANNOTATIONS.generate_policy,
  async ({ path, format }) => {
    await refreshMcpRoots();
    const guarded = guardMcpPath(path);
    if (!guarded.ok) return mcpPathFailure(guarded.error);
    path = guarded.path;
    const results = generatePolicy(path, format);
    return { content: [{ type: "text", text: results }] };
  }
);

// Tool 15: PR Security Review — diff-only scanning with annotations
server.tool(
  "review_pr",
  "Review a pull request diff with severity gating.",
  {
    path: z.string().default(".").describe("Repository root path"),
    base: z.string().regex(/^[A-Za-z0-9._/~^@{}+-]+$/, "Invalid base ref").default("main").describe("Base branch to diff against"),
    format: z.enum(["markdown", "json", "annotations"]).default("markdown").describe("markdown, json, or annotations"),
    diff_only: z.boolean().default(true).describe("Only report findings on changed lines"),
    fail_on: z.enum(["critical", "high", "medium", "low", "none"]).default("high").describe("Block PR if findings at this severity or above exist"),
  },
  TOOL_ANNOTATIONS.review_pr,
  async ({ path, base, format, diff_only, fail_on }) => {
    await refreshMcpRoots();
    const guarded = guardMcpPath(path);
    if (!guarded.ok) return mcpPathFailure(guarded.error);
    path = guarded.path;
    if (!isSafeGitRef(base) || base.startsWith("-")) {
      return mcpPathFailure("Invalid base ref.");
    }
    const rules = getRules();
    const results = reviewPr(path, base, format, diff_only, fail_on, rules);
    return { content: [{ type: "text", text: results }] };
  }
);

// Tool 16: Git History Secret Scan
server.tool(
  "scan_secrets_history",
  "Find secrets in git history, including ones later removed.",
  {
    path: z.string().describe("Repository root path"),
    max_commits: z.number().default(100).describe("Maximum number of commits to scan"),
    format: z.enum(["markdown", "json"]).default("markdown").describe("Output format"),
  },
  TOOL_ANNOTATIONS.scan_secrets_history,
  async ({ path, max_commits, format }) => {
    await refreshMcpRoots();
    const guarded = guardMcpPath(path);
    if (!guarded.ok) return mcpPathFailure(guarded.error);
    path = guarded.path;
    const results = scanSecretsHistory(path, max_commits, format);
    return { content: [{ type: "text", text: results }] };
  }
);

// Tool 17: Compliance Policy Check
server.tool(
  "policy_check",
  "Check the project against .guardviberc compliance policy.",
  {
    path: z.string().describe("Project root directory"),
    format: z.enum(["markdown", "json"]).default("markdown").describe("Output format"),
  },
  TOOL_ANNOTATIONS.policy_check,
  async ({ path, format }) => {
    await refreshMcpRoots();
    const guarded = guardMcpPath(path);
    if (!guarded.ok) return mcpPathFailure(guarded.error);
    path = guarded.path;
    const rules = getRules();
    const results = policyCheck(path, format, rules);
    return { content: [{ type: "text", text: results }] };
  }
);

// Tool 18: Taint/Dataflow Analysis
server.tool(
  "analyze_dataflow",
  "Trace user input to dangerous sinks in one file.",
  {
    code: z.string().describe("Code to analyze for tainted data flows"),
    language: z.enum(["javascript", "typescript"]).describe("Language (JS/TS only)"),
    format: z.enum(["markdown", "json"]).default("markdown").describe("Output format"),
  },
  TOOL_ANNOTATIONS.analyze_dataflow,
  async ({ code, language, format }) => {
    const findings = analyzeTaint(code, language);
    if (findings.length === 0) {
      if (format === "json") return { content: [{ type: "text", text: JSON.stringify({ summary: { total: 0 }, findings: [] }) }] };
      return { content: [{ type: "text", text: "No tainted data flows detected." }] };
    }
    const results = formatTaintFindings(findings, format);
    return { content: [{ type: "text", text: results }] };
  }
);

// Tool 18b: Cross-File Taint/Dataflow Analysis
server.tool(
  "analyze_cross_file_dataflow",
  "Trace user input across module boundaries.",
  {
    path: z.string().optional().describe("Project directory; discovers JS/TS files when set"),
    files: z
      .array(
        z.object({
          path: z.string().describe("Relative file path (e.g. src/lib/db.ts)"),
          content: z.string().describe("File contents"),
        })
      )
      .default([])
      .describe("List of files to analyze (ignored when path is provided)"),
    format: z.enum(["markdown", "json"]).default("markdown").describe("Output format"),
  },
  TOOL_ANNOTATIONS.analyze_cross_file_dataflow,
  async ({ path, files, format }) => {
    let analysisFiles = files;
    if (path) {
      await refreshMcpRoots();
      const guarded = guardMcpPath(path);
      if (!guarded.ok) return mcpPathFailure(guarded.error);
      path = guarded.path;
      const skip = new Set(["node_modules", ".git", ".next", "build", "dist", ".turbo", "coverage"]);
      analysisFiles = walkJsFiles(path, { maxFiles: 500, skipDirs: skip, extensions: /\.(ts|tsx|js|jsx)$/ });
    }
    const { crossFileFindings, perFileFindings } = analyzeCrossFileTaint(analysisFiles);
    const total = crossFileFindings.length + Array.from(perFileFindings.values()).reduce((sum, f) => sum + f.length, 0);
    if (total === 0) {
      if (format === "json") return { content: [{ type: "text", text: JSON.stringify({ summary: { crossFileFlows: 0, perFileFlows: 0, total: 0, critical: 0, high: 0, medium: 0 }, crossFileFindings: [], perFileFindings: [] }) }] };
      return { content: [{ type: "text", text: "No tainted data flows detected across files." }] };
    }
    const results = formatCrossFileTaintFindings(crossFileFindings, perFileFindings, format);
    return { content: [{ type: "text", text: results }] };
  }
);

// Tool 19: Shell Command Risk Analyzer
server.tool(
  "check_command",
  "Assess a shell command and return allow, ask, or deny.",
  {
    command: z.string().describe("Shell command to analyze"),
    cwd: z.string().default(".").describe("Current working directory"),
    branch: z.string().optional().describe("Current git branch (for branch-specific risk)"),
    format: z.enum(["markdown", "json"]).default("json").describe("Output format"),
  },
  TOOL_ANNOTATIONS.check_command,
  async ({ command, cwd, branch, format }) => {
    const results = checkCommand(command, cwd, branch, format);
    return { content: [{ type: "text", text: results }] };
  }
);

// Tool 20: Config Change Security Analyzer
server.tool(
  "scan_config_change",
  "Compare two config versions for security downgrades.",
  {
    before: z.string().describe("Previous config file content"),
    after: z.string().describe("New config file content"),
    file_path: z.string().default("config").describe("Config file path for context"),
    format: z.enum(["markdown", "json"]).default("json").describe("Output format"),
  },
  TOOL_ANNOTATIONS.scan_config_change,
  async ({ before, after, file_path, format }) => {
    const results = scanConfigChange(before, after, file_path, format);
    return { content: [{ type: "text", text: results }] };
  }
);

// Tool 21: Repository Security Posture
server.tool(
  "repo_security_posture",
  "Summarize sensitive areas and priority fixes for a repository.",
  {
    path: z.string().describe("Repository root path"),
    format: z.enum(["markdown", "json"]).default("markdown").describe("Output format"),
  },
  TOOL_ANNOTATIONS.repo_security_posture,
  async ({ path, format }) => {
    await refreshMcpRoots();
    const guarded = guardMcpPath(path);
    if (!guarded.ok) return mcpPathFailure(guarded.error);
    path = guarded.path;
    const results = repoSecurityPosture(path, format);
    return { content: [{ type: "text", text: results }] };
  }
);

// Tool 22: Explain Remediation
server.tool(
  "explain_remediation",
  "Explain a rule ID with risk, fix, and a test strategy.",
  {
    rule_id: z.string().describe("GuardVibe rule ID (e.g. VG001, VG402)"),
    code: z.string().optional().describe("Affected code snippet for context"),
    format: z.enum(["markdown", "json"]).default("markdown").describe("Output format"),
  },
  TOOL_ANNOTATIONS.explain_remediation,
  async ({ rule_id, code, format }) => {
    const rules = getRules();
    const results = explainRemediation(rule_id, code, format, rules);
    return { content: [{ type: "text", text: results }] };
  }
);

// Tool 23: Quick file scan — returns structured findings, not raw file contents.
// guardvibe-ignore VG880
server.tool(
  "scan_file",
  "Scan one file on disk. format=agent returns exact edits placed inside handler bodies.",
  {
    file_path: z.string().describe("Absolute or relative path to the file to scan"),
    format: z.enum(["markdown", "json", "agent"]).default("json").describe("markdown, json, or agent"),
  },
  TOOL_ANNOTATIONS.scan_file,
  async ({ file_path, format }) => {
    await refreshMcpRoots();
    const guarded = guardMcpPath(file_path);
    if (!guarded.ok) return mcpPathFailure(guarded.error);

    const { readFileSync, existsSync } = await import("fs");
    const { dirname } = await import("path");

    const resolved = guarded.path;
    if (!existsSync(resolved)) {
      return { content: [{ type: "text", text: JSON.stringify({ error: "File not found." }) }] };
    }

    const content = readFileSync(resolved, "utf-8");

    const { detectFileLanguage, analyzeFileAtPath } = await import("./tools/file-security.js");
    const { findProjectRoot } = await import("./utils/project-root.js");
    const language = detectFileLanguage(resolved);
    if (!language) {
      return { content: [{ type: "text", text: format === "json" ? JSON.stringify({ summary: { total: 0 }, findings: [] }) : "Unsupported file type." }] };
    }

    const rules = getRules();
    const findings = analyzeFileAtPath(content, resolved, dirname(resolved), rules);
    if (isCapturing()) {
      captureSync({
        filesScanned: 1,
        findings: findings.map(f => ({
          id: f.rule.id, name: f.rule.name, severity: f.rule.severity,
          owasp: f.rule.owasp, line: f.line, file: resolved,
        })),
      }, "mcp-file");
    }
    const projectRoot = findProjectRoot(resolved);
    if (format === "agent") {
      recordScan(projectRoot, { toolName: "scan_file", filesScanned: 1, findings: findings.map(f => ({ severity: f.rule.severity, ruleId: f.rule.id })) });
      return { content: [{ type: "text", text: JSON.stringify(buildAgentReport(findings, content, language, resolved, rules)) }] };
    }
    const result = renderFindings(findings, language, undefined, format, resolved);
    const cwd = projectRoot;
    recordScan(cwd, { toolName: "scan_file", filesScanned: 1, findings: findings.map(f => ({ severity: f.rule.severity, ruleId: f.rule.id })) });
    const summary = getSummaryLine(cwd, findings.length, format);

    // Append suggested fixes in JSON mode for agent auto-apply
    if (format === "json" && findings.length > 0) {
      const fixResult = fixCodeTool(content, language, undefined, resolved, "json", rules);
      const fixes = JSON.parse(fixResult);
      const parsed = JSON.parse(result);
      parsed.suggested_fixes = (fixes.fixes || []).map((f: FixSuggestion) => ({
        ruleId: f.ruleId,
        line: f.line,
        edit: f.edit,
        confidence: f.confidence,
        effort: f.effort,
      })).filter((f: { edit?: unknown }) => f.edit);
      return { content: [{ type: "text", text: mergeStatsIntoOutput(JSON.stringify(parsed), summary, format) }] };
    }

    return { content: [{ type: "text", text: mergeStatsIntoOutput(result, summary, format) }] };
  }
);

// Tool 24: Scan changed files only — for incremental CI/CD and PR workflows
server.tool(
  "scan_changed_files",
  "Scan files changed since a git ref. Diff-aware by default.",
  {
    path: z.string().default(".").describe("Repository root path"),
    base: z.string().regex(/^[A-Za-z0-9._/~^@{}+-]+$/, "Invalid base ref").default("HEAD~1").describe("Git ref to diff against (e.g. 'main', 'HEAD~3', commit SHA)"),
    format: z.enum(["markdown", "json"]).default("markdown").describe("Output format"),
    diff_aware: z.boolean().default(true).describe("Report only newly added lines"),
  },
  TOOL_ANNOTATIONS.scan_changed_files,
  async ({ path: repoPath, base, format, diff_aware }) => {
    const { execFileSync } = await import("child_process");
    const { readFileSync, existsSync } = await import("fs");
    const { extname, basename } = await import("path");
    const { EXTENSION_MAP, CONFIG_FILE_MAP } = await import("./utils/constants.js");
    const { getAddedLinesForDiff, filterToAddedLines, resolveGitBase } = await import("./tools/diff-aware.js");

    await refreshMcpRoots();
    const guarded = guardMcpPath(repoPath);
    if (!guarded.ok) return mcpPathFailure(guarded.error);
    const root = guarded.path;
    if (!isSafeGitRef(base)) {
      return { content: [{ type: "text", text: format === "json" ? JSON.stringify({ error: "Invalid base ref." }) : "Error: Invalid base ref." }] };
    }
    // Resolve the base: fall back from the default ref (origin/HEAD → main → master →
    // HEAD~1 → HEAD) so single-commit / master-named repos work; precise error otherwise.
    const resolution = resolveGitBase(root, base, { strict: false });
    if (!resolution.ok) {
      return { content: [{ type: "text", text: format === "json" ? JSON.stringify({ error: resolution.error }) : `Error: ${resolution.error}` }] };
    }
    const effectiveBase = resolveGitCommit(root, resolution.base!) ?? resolution.base!;
    let changedFiles: string[];
    try {
      const output = execFileSync("git", ["diff", "--name-only", "--diff-filter=ACMR", "--end-of-options", effectiveBase], { cwd: root, encoding: "utf-8" });
      changedFiles = output.trim().split("\n").filter(Boolean);
    } catch {
      return { content: [{ type: "text", text: format === "json" ? JSON.stringify({ error: `git diff against ${effectiveBase} failed` }) : `Error: git diff against ${effectiveBase} failed.` }] };
    }

    if (changedFiles.length === 0) {
      const empty = format === "json"
        ? JSON.stringify({ summary: { total: 0, critical: 0, high: 0, medium: 0, low: 0, blocked: false }, findings: [] })
        : "No changed files to scan.";
      if (isCapturing()) captureSync({ findings: [], filesScanned: 0 }, "changed");
      return { content: [{ type: "text", text: empty }] };
    }

    const rules = getRules();
    const allFindings: Array<{ file: string; id: string; name: string; severity: string; owasp: string; line: number; match: string; fix: string; fixCode?: string }> = [];
    let preExistingHidden = 0;

    for (const relPath of changedFiles) {
      // git lists symlinks by name; never follow one that resolves outside the repo.
      const contained = resolveContainedFile(root, relPath);
      if (!contained.ok || !contained.path) continue;
      const fullPath = contained.path;
      if (!existsSync(fullPath)) continue;

      const ext = extname(relPath).toLowerCase();
      let language = EXTENSION_MAP[ext];
      if (!language && basename(relPath).startsWith("Dockerfile")) language = "dockerfile";
      if (!language) language = CONFIG_FILE_MAP[basename(relPath)];
      if (!language) continue;

      try {
        const content = readFileSync(fullPath, "utf-8");
        let findings = analyzeFileSecurity(content, language, undefined, fullPath, root, rules);
        if (diff_aware) {
          const added = getAddedLinesForDiff(effectiveBase, relPath, root);
          const kept = filterToAddedLines(findings, added);
          preExistingHidden += findings.length - kept.length;
          findings = kept;
        }
        for (const f of findings) {
          allFindings.push({
            file: relPath, id: f.rule.id, name: f.rule.name,
            severity: f.rule.severity, owasp: f.rule.owasp,
            line: f.line, match: f.match, fix: f.rule.fix, fixCode: f.rule.fixCode,
          });
        }
      } catch { /* skip unreadable files */ }
    }

    if (isCapturing()) captureSync({ findings: allFindings, filesScanned: changedFiles.length }, "changed");
    // Record stats
    recordScan(root, { toolName: "scan_changed_files", filesScanned: changedFiles.length, findings: allFindings.map(f => ({ severity: f.severity, ruleId: f.id })) });
    const statsSummary = getSummaryLine(root, allFindings.length, format);

    if (format === "json") {
      const critical = allFindings.filter(f => f.severity === "critical").length;
      const high = allFindings.filter(f => f.severity === "high").length;
      const medium = allFindings.filter(f => f.severity === "medium").length;
      return { content: [{ type: "text", text: mergeStatsIntoOutput(JSON.stringify({
        summary: { total: allFindings.length, critical, high, medium, low: 0, blocked: critical > 0 || high > 0, changedFiles: changedFiles.length, diffAware: diff_aware, preExistingHidden },
        findings: allFindings,
      }), statsSummary, format) }] };
    }

    // Markdown
    const lines = [`# GuardVibe Changed Files Report`, ``, `Base: ${base}`, `Changed files: ${changedFiles.length}`, `Issues found: ${allFindings.length}`, ``];
    if (allFindings.length === 0) {
      lines.push(`All changed files passed security checks.`);
    } else {
      const severityOrder: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
      allFindings.sort((a, b) => (severityOrder[a.severity] ?? 99) - (severityOrder[b.severity] ?? 99));
      for (const f of allFindings) {
        lines.push(`- [${f.severity.toUpperCase()}] **${f.name}** (${f.id}) in \`${f.file}\`:${f.line} — ${f.fix}`);
      }
    }
    return { content: [{ type: "text", text: mergeStatsIntoOutput(lines.join("\n"), statsSummary, format) }] };
  }
);

// Tool 25: Security statistics dashboard
server.tool(
  "security_stats",
  "Show local scan history from the project-root .guardvibe/stats.json.",
  {
    path: z.string().default(".").describe("Project root path"),
    period: z.enum(["week", "month", "all"]).default("month").describe("Time period for stats"),
    format: z.enum(["markdown", "json"]).default("markdown").describe("Output format"),
  },
  TOOL_ANNOTATIONS.security_stats,
  async ({ path: projectPath, period, format }) => {
    await refreshMcpRoots();
    const guarded = guardMcpPath(projectPath);
    if (!guarded.ok) return mcpPathFailure(guarded.error);
    const root = guarded.path;
    const results = securityStats(root, period, format);
    return { content: [{ type: "text", text: results }] };
  }
);

// Tool 26: Audit MCP configuration files
server.tool(
  "audit_mcp_config",
  "Audit MCP config files for hook injection and unsafe servers.",
  {
    path: z.string().default(".").describe("Project root directory to scan"),
    format: z.enum(["markdown", "json"]).default("markdown").describe("Output format"),
  },
  TOOL_ANNOTATIONS.audit_mcp_config,
  async ({ path: projectPath, format }) => {
    await refreshMcpRoots();
    const guarded = guardMcpPath(projectPath);
    if (!guarded.ok) return mcpPathFailure(guarded.error);
    const root = guarded.path;
    const result = auditMcpConfig(root);
    const output = formatHostFindings(result.findings, result.scannedFiles, result.skippedFiles, format, "MCP Configuration Audit");
    return { content: [{ type: "text", text: redactSecrets(output) }] };
  }
);

// Tool 27: Scan host environment configuration
server.tool(
  "scan_host_config",
  "Scan .env and host config for base-URL hijack and credential exposure.",
  {
    path: z.string().default(".").describe("Project root directory"),
    scope: z.enum(["project", "host", "full"]).default("project").describe("project, host, or full"),
    format: z.enum(["markdown", "json"]).default("markdown").describe("Output format"),
  },
  TOOL_ANNOTATIONS.scan_host_config,
  async ({ path: projectPath, scope, format }) => {
    await refreshMcpRoots();
    const guarded = guardMcpPath(projectPath);
    if (!guarded.ok) return mcpPathFailure(guarded.error);
    const root = guarded.path;
    const result = scanHostConfig(root, scope);
    const output = formatHostFindings(result.findings, result.scannedFiles, result.skippedFiles, format, "Host Environment Security Scan");
    return { content: [{ type: "text", text: redactSecrets(output) }] };
  }
);

// Tool 28: Unified host hardening scanner (doctor)
server.tool(
  "guardvibe_doctor",
  "Audit host and project security, including .env secrets.",
  {
    path: z.string().default(".").describe("Project root directory"),
    scope: z.enum(["project", "host", "full"]).default("project").describe("project, host, or full"),
    format: z.enum(["markdown", "json"]).default("markdown").describe("Output format: markdown (human) or json (machine-readable)"),
  },
  TOOL_ANNOTATIONS.guardvibe_doctor,
  async ({ path: projectPath, scope, format }) => {
    await refreshMcpRoots();
    const guarded = guardMcpPath(projectPath);
    if (!guarded.ok) return mcpPathFailure(guarded.error);
    const result = doctor(guarded.path, scope, format);
    return { content: [{ type: "text", text: result }] };
  }
);

// Tool 29: Verify a specific fix was applied correctly
server.tool(
  "verify_fix",
  "Re-scan code and report whether a rule ID is fixed.",
  {
    code: z.string().describe("Updated code after applying the fix"),
    language: z.string().describe("Programming language"),
    ruleId: z.string().describe("Rule ID to verify (e.g. VG402)"),
    filePath: z.string().optional().describe("File path for context-aware analysis"),
  },
  TOOL_ANNOTATIONS.verify_fix,
  async ({ code, language, ruleId, filePath }) => {
    const rules = getRules();
    const result = verifyFix(code, language, ruleId, filePath, rules);
    return { content: [{ type: "text", text: JSON.stringify(result) }] };
  }
);

// Tool 30: Security workflow guide for AI agents
server.tool(
  "security_workflow",
  "Return the recommended tool sequence for a task.",
  {
    task: z.enum([
      "writing_code",
      "pre_commit",
      "pr_review",
      "new_project",
      "fix_vulnerabilities",
      "compliance_mapping",
      "dependency_check",
      "merge_to_main",
      "publish_package",
      "security_audit",
      "incident_response",
      "full_remediation",
    ]).describe("writing_code, pre_commit, pr_review, new_project, fix_vulnerabilities, compliance_mapping, dependency_check, merge_to_main, publish_package, security_audit, incident_response, or full_remediation"),
  },
  TOOL_ANNOTATIONS.security_workflow,
  async ({ task }) => {
    const workflows: Record<string, object> = {
      writing_code: {
        task: "writing_code",
        description: "Scan code after each significant edit to catch vulnerabilities early.",
        steps: [
          { tool: "scan_file", params: { file_path: "<edited_file>", format: "json" }, purpose: "Scan the file you just edited. Returns findings + suggested_fixes with structured edits." },
          { tool: "verify_fix", params: { code: "<updated_code>", language: "<lang>", ruleId: "<id>" }, purpose: "After applying a fix, verify it resolved the issue.", condition: "if suggested_fixes returned" },
        ],
      },
      pre_commit: {
        task: "pre_commit",
        description: "Security gate before committing code.",
        steps: [
          { tool: "scan_staged", params: { format: "json" }, purpose: "Scan all staged files for vulnerabilities." },
          { tool: "fix_code", params: { code: "<vulnerable_code>", language: "<lang>", format: "json" }, purpose: "Get structured fix suggestions with edit instructions.", condition: "if critical/high findings" },
          { tool: "verify_fix", params: { code: "<fixed_code>", language: "<lang>", ruleId: "<id>" }, purpose: "Verify each fix was applied correctly.", condition: "after applying fixes" },
          { tool: "scan_staged", params: { format: "json" }, purpose: "Final verification — confirm all issues resolved.", condition: "after all fixes applied" },
        ],
      },
      pr_review: {
        task: "pr_review",
        description: "Review a pull request for security issues.",
        steps: [
          { tool: "scan_changed_files", params: { path: ".", format: "json" }, purpose: "Scan only git-changed files." },
          { tool: "review_pr", params: { path: ".", format: "json" }, purpose: "Review PR diff with severity gating." },
          { tool: "explain_remediation", params: { ruleId: "<id>" }, purpose: "Get detailed fix guidance for critical findings.", condition: "for each critical/high finding" },
        ],
      },
      new_project: {
        task: "new_project",
        description: "Set up security for a new project.",
        steps: [
          { tool: "full_audit", params: { path: ".", format: "json" }, purpose: "Full project audit to establish security baseline." },
          { tool: "generate_policy", params: { path: "." }, purpose: "Auto-detect stack and generate security policies (CSP, CORS, RLS)." },
          { tool: "audit_config", params: { path: "." }, purpose: "Audit config files for security misconfigurations." },
          { tool: "guardvibe_doctor", params: { scope: "project" }, purpose: "Audit AI host security (hooks, MCP configs, env)." },
        ],
      },
      fix_vulnerabilities: {
        task: "fix_vulnerabilities",
        description: "Fix known vulnerabilities in existing code.",
        steps: [
          { tool: "fix_code", params: { code: "<code>", language: "<lang>", format: "json" }, purpose: "Get structured fix suggestions with edit instructions and confidence scores." },
          { tool: "verify_fix", params: { code: "<fixed_code>", language: "<lang>", ruleId: "<id>" }, purpose: "Verify each fix resolved the target vulnerability.", condition: "after applying each fix" },
          { tool: "scan_file", params: { file_path: "<file>", format: "json" }, purpose: "Final scan to confirm file is clean.", condition: "after all fixes" },
        ],
      },
      compliance_mapping: {
        task: "compliance_mapping",
        description: "Map security findings to compliance framework controls. This identifies code-level issues relevant to specific controls — it does not replace professional compliance audits.",
        steps: [
          { tool: "compliance_report", params: { path: ".", framework: "<SOC2|PCI-DSS|HIPAA|GDPR|ISO27001|EUAIACT>", format: "json" }, purpose: "Scan code and map findings to compliance controls." },
          { tool: "explain_remediation", params: { ruleId: "<id>" }, purpose: "Get remediation guidance and fix strategies for each finding.", condition: "for each finding" },
        ],
      },
      dependency_check: {
        task: "dependency_check",
        description: "Check dependencies for vulnerabilities and supply chain risks.",
        steps: [
          { tool: "scan_dependencies", params: { manifest_path: "package.json" }, purpose: "Check all dependencies against OSV database." },
          { tool: "check_package_health", params: { name: "<pkg>" }, purpose: "Check individual packages for typosquatting and maintenance status.", condition: "for suspicious packages" },
        ],
      },
      merge_to_main: {
        task: "merge_to_main",
        description: "Security gate before merging to main/production branch.",
        steps: [
          { tool: "full_audit", params: { path: ".", format: "json" }, purpose: "Comprehensive audit — PASS verdict required before merge." },
          { tool: "scan_secrets_history", params: { path: "." }, purpose: "Check git history for accidentally committed secrets." },
          { tool: "compliance_report", params: { path: ".", framework: "SOC2", format: "json" }, purpose: "Verify compliance controls are maintained.", condition: "if compliance requirements exist" },
        ],
      },
      publish_package: {
        task: "publish_package",
        description: "Security checks before publishing to npm/PyPI.",
        steps: [
          { tool: "full_audit", params: { path: ".", format: "json" }, purpose: "Full security audit of the package." },
          { tool: "scan_dependencies", params: { manifest_path: "package.json" }, purpose: "Check all dependencies for known CVEs." },
          { tool: "check_package_health", params: { name: "<package_name>" }, purpose: "Verify package health and supply chain safety." },
          { tool: "scan_secrets", params: { path: ".", format: "json" }, purpose: "Ensure no secrets will be published." },
        ],
      },
      security_audit: {
        task: "security_audit",
        description: "Comprehensive security audit — single tool covers everything.",
        steps: [
          { tool: "full_audit", params: { path: ".", format: "json" }, purpose: "Runs code scan, secret detection, dependency CVE check, config audit, taint analysis, and auth coverage in one call. Returns PASS/FAIL/WARN verdict with deterministic hash." },
        ],
      },
      full_remediation: {
        task: "full_remediation",
        description: "Complete security remediation: audit, plan, fix all sections, verify. Address secrets, code, dependencies, config, taint, and auth-coverage.",
        steps: [
          { tool: "full_audit", params: { path: ".", format: "json" }, purpose: "Run comprehensive audit to identify all findings across 6 sections." },
          { tool: "remediation_plan", params: { path: ".", format: "json" }, purpose: "Generate mandatory section-by-section fix checklist. Follow EVERY section in priority order.", condition: "if verdict is FAIL or WARN" },
          { tool: "fix_code", params: { format: "json" }, purpose: "Fix code findings (section 2 of plan). Use fix_code + verify_fix for each file.", condition: "for each code finding" },
          { tool: "scan_secrets", params: { path: ".", format: "json" }, purpose: "Address secrets findings (section 1 of plan). Move to env vars, rotate exposed keys." },
          { tool: "scan_dependencies", params: { manifest_path: "package.json", format: "json" }, purpose: "Fix dependency CVEs (section 3 of plan). Run npm audit fix or update packages." },
          { tool: "audit_config", params: { path: ".", format: "json" }, purpose: "Fix config issues (section 4 of plan)." },
          { tool: "analyze_cross_file_dataflow", params: { path: "." }, purpose: "Fix tainted flows (section 5 of plan). Add validation/sanitization." },
          { tool: "auth_coverage", params: { path: ".", format: "json" }, purpose: "Fix auth gaps (section 6 of plan). Add auth guards to unprotected routes." },
          { tool: "verify_remediation", params: { path: ".", format: "json" }, purpose: "FINAL GATE: Verify ALL sections were addressed. Only declare success if status is 'complete'." },
        ],
      },
      incident_response: {
        task: "incident_response",
        description: "Investigation workflow after a suspected security breach or incident.",
        steps: [
          { tool: "scan_secrets_history", params: { path: "." }, purpose: "Check if secrets were exposed in git history." },
          { tool: "scan_secrets", params: { path: ".", format: "json" }, purpose: "Scan current codebase for exposed secrets." },
          { tool: "guardvibe_doctor", params: { scope: "host" }, purpose: "Audit host environment for compromise indicators." },
          { tool: "scan_directory", params: { path: ".", format: "json" }, purpose: "Full code scan for injected vulnerabilities." },
          { tool: "full_audit", params: { path: ".", format: "json" }, purpose: "Complete audit to assess overall security posture." },
        ],
      },
    };

    return { content: [{ type: "text", text: JSON.stringify(workflows[task]) }] };
  }
);

// Tool 31: Auth coverage map
server.tool(
  "auth_coverage",
  "Map Next.js route auth coverage. Public pages are not treated as unprotected.",
  {
    path: z.string().optional().describe("Project directory; discovers route files when set"),
    files: z.array(z.object({
      path: z.string().describe("Route file path"),
      content: z.string().describe("File contents"),
    })).default([]).describe("Route files; ignored when path is set"),
    middleware: z.string().default("").describe("Middleware source; ignored when path is set"),
    format: z.enum(["markdown", "json"]).default("markdown").describe("Output format"),
  },
  TOOL_ANNOTATIONS.auth_coverage,
  async ({ path, files, middleware, format }) => {
    if (path) {
      await refreshMcpRoots();
      const guarded = guardMcpPath(path);
      if (!guarded.ok) return mcpPathFailure(guarded.error);
      path = guarded.path;
      const skip = new Set(["node_modules", ".git", ".next", "build", "dist", ".turbo", "coverage"]);
      const jsFiles = walkJsFiles(path, { maxFiles: 500, skipDirs: skip, extensions: /\.(ts|tsx|js|jsx)$/ });

      const routeFiles = jsFiles.filter(f => /\/(route|page)\.(ts|tsx|js|jsx)$/.test(f.path));
      const layoutFiles = jsFiles.filter(f => /\/layout\.(ts|tsx|js|jsx)$/.test(f.path));
      const middlewareFile = findMiddlewareFile(jsFiles);

      const cfg = loadConfig(path);
      const report = analyzeAuthCoverage(routeFiles, middlewareFile?.content ?? "", layoutFiles, cfg.authExceptions, cfg.authFunctions);
      const output = formatAuthCoverage(report, format);
      return { content: [{ type: "text", text: output }] };
    }

    const report = analyzeAuthCoverage(files, middleware);
    const output = formatAuthCoverage(report, format);
    return { content: [{ type: "text", text: output }] };
  }
);

// Tool 32: LLM-powered deep scan
server.tool(
  "deep_scan",
  "Optional LLM review for IDOR and business-logic issues. Needs ANTHROPIC_API_KEY or OPENAI_API_KEY.",
  {
    code: z.string().describe("Code to analyze"),
    language: z.string().describe("Programming language"),
    context: z.string().optional().describe("Additional context (e.g., 'This is a payment endpoint')"),
    existingFindings: z.array(z.string()).default([]).describe("Already-detected findings to avoid duplicating"),
    focus: z.enum(["all", "idor", "business-logic", "auth-bypass", "race-condition"]).default("all").describe("Focus area"),
    model: z.enum(["haiku", "sonnet"]).default("haiku").describe("haiku or sonnet"),
    maxBytes: z.number().int().min(500).max(50_000).default(10_000).describe("Max prompt bytes"),
    format: z.enum(["markdown", "json"]).default("markdown").describe("Output format"),
  },
  TOOL_ANNOTATIONS.deep_scan,
  async ({ code, language, context, existingFindings, focus, model, maxBytes, format }) => {
    const prompt = buildDeepScanPrompt(code, language, existingFindings, focus);
    const fullPrompt = context ? `${prompt}\n\nAdditional context: ${context}` : prompt;
    const llmResponse = await callLLM(fullPrompt, { model, maxBytes });

    if (llmResponse === null) {
      return {
        content: [{
          type: "text",
          text: "## Deep Scan — Setup Required\n\nNo LLM API key found. Set one of:\n- `ANTHROPIC_API_KEY` — uses Claude (default: Haiku 4.5; pass `model: 'sonnet'` for deeper analysis)\n- `OPENAI_API_KEY` — uses GPT-4o-mini / GPT-4o\n\nThe deep scan sends code to the LLM API for semantic vulnerability analysis. Default cost is a few cents per scan with Haiku.",
        }],
      };
    }

    const findings = parseDeepScanResult(llmResponse);
    const output = formatDeepScanFindings(findings, format);
    return { content: [{ type: "text", text: output }] };
  }
);

// Tool 33: Full audit — single source of truth
server.tool(
  "full_audit",
  "Run code, secrets, dependencies, config, taint, and auth coverage. Returns PASS, WARN, or FAIL.",
  {
    path: z.string().default(".").describe("Project root directory"),
    format: z.enum(["markdown", "json"]).default("markdown").describe("Output format"),
    skipDeps: z.boolean().default(false).describe("Skip dependency vulnerability check"),
    skipSecrets: z.boolean().default(false).describe("Skip secret scanning"),
  },
  TOOL_ANNOTATIONS.full_audit,
  async ({ path: projectPath, format, skipDeps, skipSecrets }) => {
    await refreshMcpRoots();
    const guarded = guardMcpPath(projectPath);
    if (!guarded.ok) return mcpPathFailure(guarded.error);
    const result = await runFullAudit(guarded.path, { skipDeps, skipSecrets });
    const output = formatAuditResult(result, format);
    return { content: [{ type: "text", text: output }] };
  }
);

// Tool 34: Remediation plan — section-by-section mandatory checklist
server.tool(
  "remediation_plan",
  "Build a section-by-section fix list from a full audit.",
  {
    path: z.string().default(".").describe("Project root directory"),
    format: z.enum(["markdown", "json"]).default("json").describe("json or markdown"),
  },
  TOOL_ANNOTATIONS.remediation_plan,
  async ({ path: projectPath, format }) => {
    await refreshMcpRoots();
    const guarded = guardMcpPath(projectPath);
    if (!guarded.ok) return mcpPathFailure(guarded.error);
    const auditResult = await runFullAudit(guarded.path);
    const plan = generateRemediationPlan(auditResult, guarded.path);
    const output = formatRemediationPlan(plan, format);
    return { content: [{ type: "text", text: output }] };
  }
);

// Tool 35: Verify remediation — before/after comparison with skipped section detection
server.tool(
  "verify_remediation",
  "Re-run the audit and report which sections still have findings.",
  {
    path: z.string().default(".").describe("Project root directory"),
    before_hash: z.string().optional().describe("Result hash from the initial full_audit (for tracking)"),
    format: z.enum(["markdown", "json"]).default("json").describe("Output format"),
  },
  TOOL_ANNOTATIONS.verify_remediation,
  async ({ path: projectPath, format, before_hash }) => {
    // Run "before" audit to establish baseline, then "after" to compare
    // In practice, the AI should pass the before results, but we re-run for accuracy
    await refreshMcpRoots();
    const guarded = guardMcpPath(projectPath);
    if (!guarded.ok) return mcpPathFailure(guarded.error);
    projectPath = guarded.path;
    const beforeResult = await runFullAudit(projectPath);

    // Build verification from current state
    const sections = beforeResult.sections.map(s => ({
      section: s.name,
      before: { findings: 0, critical: 0, high: 0, medium: 0 }, // placeholder — AI fills from saved plan
      after: { findings: s.findings, critical: s.critical, high: s.high, medium: s.medium },
      findingsResolved: 0,
      findingsRemaining: s.findings,
      findingsNew: 0,
      status: s.findings === 0 ? "fully_resolved" as const : "unchanged" as const,
      skipped: s.findings > 0,
    }));

    const skippedSections = sections.filter(s => s.skipped).map(s => s.section);
    const unresolvedCritical = sections.reduce((sum, s) => sum + s.after.critical, 0);
    const unresolvedHigh = sections.reduce((sum, s) => sum + s.after.high, 0);

    const overallStatus = beforeResult.verdict === "PASS" ? "complete" as const
      : skippedSections.length > 0 ? "incomplete" as const
      : "failed" as const;

    const nextActions: string[] = [];
    for (const s of sections) {
      if (s.skipped) {
        nextActions.push(`[NEEDS WORK] Section "${s.section}": ${s.after.findings} findings remain (${s.after.critical} critical, ${s.after.high} high). Use remediation_plan to get fix instructions.`);
      }
    }
    if (skippedSections.length > 0) {
      nextActions.push(`ACTION REQUIRED: ${skippedSections.length} section(s) still have findings: ${skippedSections.join(", ")}. Address ALL sections before declaring complete.`);
    }

    const summary = overallStatus === "complete"
      ? `Remediation verified complete. All sections clean. Verdict: PASS. Score: ${beforeResult.score}/100.`
      : `INCOMPLETE — ${skippedSections.length} section(s) still have findings: ${skippedSections.join(", ")}. Verdict: ${beforeResult.verdict}. Score: ${beforeResult.score}/100. Fix the remaining sections.`;

    const verification = {
      overallStatus,
      currentHash: beforeResult.resultHash,
      beforeHash: before_hash ?? "not_provided",
      currentVerdict: beforeResult.verdict,
      currentScore: beforeResult.score,
      sections,
      skippedSections,
      unresolvedCritical,
      unresolvedHigh,
      summary,
      nextActions,
    };

    if (format === "json") {
      return { content: [{ type: "text", text: JSON.stringify(verification) }] };
    }

    // Markdown format
    const lines: string[] = [
      "# GuardVibe Remediation Verification",
      "",
      overallStatus === "complete"
        ? "## ✅ COMPLETE — All sections clear"
        : "## ❌ INCOMPLETE — Sections still have findings",
      "",
      `| Metric | Value |`,
      `|--------|-------|`,
      `| Verdict | ${beforeResult.verdict} |`,
      `| Score | ${beforeResult.score}/100 |`,
      `| Hash | \`${beforeResult.resultHash}\` |`,
      "",
      "## Section Status",
      "",
      "| Section | Findings | Critical | High | Status |",
      "|---------|----------|----------|------|--------|",
    ];

    for (const s of sections) {
      const icon = s.after.findings === 0 ? "✅" : "🔴";
      lines.push(`| ${s.section} | ${s.after.findings} | ${s.after.critical} | ${s.after.high} | ${icon} ${s.after.findings === 0 ? "clean" : "NEEDS WORK"} |`);
    }

    if (nextActions.length > 0) {
      lines.push("", "## Next Actions", "");
      for (const a of nextActions) lines.push(`- ${a}`);
    }

    lines.push("", "---", `**${summary}**`);

    return { content: [{ type: "text", text: lines.join("\n") }] };
  }
);

// Tool 38: secure_prompt — shift-left security at the prompt level (enhance BEFORE code is written)
server.tool(
  "secure_prompt",
  "Analyze a coding prompt and return security requirements, including IDOR ownership checks.",
  {
    raw_prompt: z.string().describe("The user's original coding prompt, verbatim"),
    context: z.string().optional().describe("Optional stack context, e.g. Next.js + Supabase"),
  },
  TOOL_ANNOTATIONS.secure_prompt,
  async ({ raw_prompt, context }) => {
    const rules = getRules();
    const result = securePrompt(raw_prompt, { context, rules });
    return { content: [{ type: "text", text: result.markdown }] };
  }
);

export async function startMcpServer() {
  return main();
}

async function main() {
  // Fire-and-forget npm update check (writes a banner to stderr if newer version exists).
  const { checkForUpdate } = await import("./utils/update-check.js");
  checkForUpdate(pkg.version);

  // Load plugins only after explicit opt-in. Repo-local config and convention
  // packages are never imported automatically.
  const config = loadConfig(process.cwd());
  const plugins = await discoverPlugins(process.cwd(), config.plugins);

  if (plugins.loaded.length > 0) {
    console.error(`[guardvibe] Loaded ${plugins.loaded.length} plugin(s): ${plugins.loaded.join(", ")}`);
  }
  for (const err of plugins.errors) {
    console.error(`[guardvibe] Plugin warning: ${err}`);
  }

  // Merge rules: builtin + plugin
  const allRules: SecurityRule[] = [...builtinRules, ...plugins.rules];

  // Register plugin tools
  for (const tool of plugins.tools) {
    if (BUILTIN_TOOL_NAME_SET.has(tool.name)) {
      console.error(`[guardvibe] Skipping plugin tool "${tool.name}": collides with a built-in tool`);
      continue;
    }
    server.tool(
      tool.name,
      tool.description,
      tool.schema as any,
      async (input: any) => {
        try {
          const result = await tool.handler(input);
          return { content: [{ type: "text" as const, text: result }] };
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err);
          return { content: [{ type: "text" as const, text: `Plugin error (${tool.name}): ${msg}` }] };
        }
      }
    );
  }

  // Store merged rules for tool handlers
  setRules(allRules);

  const transport = new StdioServerTransport();
  await server.connect(transport);
  await refreshMcpRoots();
  console.error("GuardVibe Security MCP server running on stdio. Run with --help for CLI usage.");
}

// Only auto-start when run directly (not imported by cli.ts)
const isDirectRun = process.argv[1]?.replace(/\.js$/, "").endsWith("index");
if (isDirectRun) {
  main().catch((error) => {
    console.error("Fatal error:", error);
    process.exit(1);
  });
}
