import { readFileSync, existsSync } from "fs";
import { join, resolve } from "path";
import type { HostFinding, DoctorConfig, DoctorScope } from "../server/types.js";
import { formatHostFindings, redactSecrets } from "../server/types.js";
import { auditMcpConfig } from "./audit-mcp-config.js";
import { scanHostConfig } from "./scan-host-config.js";
import { enrichAllRemediations } from "../cli/remediation.js";
import { scanSecrets } from "./scan-secrets.js";
import { analyzeFileAtPath, detectFileLanguage } from "./file-security.js";
import { walkDirectory } from "../utils/walk-directory.js";
import { DEFAULT_EXCLUDES } from "../utils/constants.js";
import { loadConfig } from "../utils/config.js";

/**
 * guardvibe_doctor — Unified host hardening scanner
 *
 * Orchestrates multiple analyzers to provide a comprehensive
 * security assessment of AI coding host configuration.
 *
 * Analyzers:
 * 1. MCP Config (audit_mcp_config) — hooks, servers, tool access
 * 2. Host Environment (scan_host_config) — base URL hijack, env sniffing
 * 3. Permissions (inline) — allowedTools wildcards, sensitive paths
 * 4. File Transport (inline) — file:// references, path traversal
 */
export function doctor(
  projectPath: string,
  scope: DoctorScope = "project",
  format: "markdown" | "json" = "markdown",
): string {
  const root = resolve(projectPath);
  const doctorConfig = loadDoctorConfig(root);
  const allFindings: HostFinding[] = [];
  const allScanned: string[] = [];
  const allSkipped: string[] = [];

  // ── Analyzer 1: MCP Config ──────────────────────────────────────
  const mcpResult = auditMcpConfig(root, doctorConfig);
  allFindings.push(...mcpResult.findings);
  allScanned.push(...mcpResult.scannedFiles);
  allSkipped.push(...mcpResult.skippedFiles);

  // ── Analyzer 2: Host Environment ────────────────────────────────
  const hostResult = scanHostConfig(root, scope, doctorConfig);
  allFindings.push(...hostResult.findings);
  allScanned.push(...hostResult.scannedFiles);
  allSkipped.push(...hostResult.skippedFiles);

  // ── Analyzer 3: Permissions (inline scan) ───────────────────────
  scanPermissions(root, doctorConfig, allFindings, allScanned, allSkipped);

  // ── Analyzer 4: Project .env / secret exposure ──────────────────
  scanProjectSecrets(root, allFindings, allScanned);
  scanProjectSourceSecrets(root, allFindings, allScanned);

  // Missing optional host files are not "skipped" work — only list paths that exist
  // but could not be read, or that the user explicitly ignored.
  const reportedSkipped = allSkipped.filter((file) => existsSync(file));

  // ── Host-Specific Remediation Enrichment ─────────────────────────
  enrichAllRemediations(allFindings);

  // ── Output ──────────────────────────────────────────────────────
  const title = `GuardVibe Doctor — Host Security Audit (scope: ${scope})`;
  const output = formatHostFindings(allFindings, allScanned, reportedSkipped, format, title);

  return redactSecrets(output);
}

/**
 * Load doctor-specific config from .guardviberc
 */
function loadDoctorConfig(root: string): DoctorConfig {
  const configPath = findConfigFileUp(root, ".guardviberc");
  if (!configPath) return {};

  try {
    const content = readFileSync(configPath, "utf-8");
    const parsed = JSON.parse(content);
    return parsed.doctor ?? {};
  } catch {
    return {};
  }
}

function findConfigFileUp(startDir: string, filename: string): string | null {
  let current = startDir;
  const fsRoot = resolve("/");
  while (true) {
    const candidate = join(current, filename);
    if (existsSync(candidate)) return candidate;
    const parent = resolve(current, "..");
    if (parent === current || current === fsRoot) break;
    current = parent;
  }
  return null;
}

/**
 * Inline permissions analyzer — checks for overly permissive
 * configurations that don't fit in other analyzers.
 */
function scanPermissions(
  root: string,
  _doctorConfig: DoctorConfig,
  findings: HostFinding[],
  scannedFiles: string[],
  _skippedFiles: string[],
): void {
  // Check .claude.json for permissive patterns
  const claudeJson = join(root, ".claude.json");
  if (existsSync(claudeJson)) {
    if (!scannedFiles.includes(claudeJson)) scannedFiles.push(claudeJson);
    try {
      const content = readFileSync(claudeJson, "utf-8");
      const parsed = JSON.parse(content);

      // Check for allowedTools with dangerous patterns
      if (Array.isArray(parsed.permissions?.allow)) {
        for (const perm of parsed.permissions.allow) {
          if (typeof perm === "string" && /^(?:Bash|Edit|Write)\([^)*]*\*[^)]*\)$/i.test(perm)) {
            findings.push({
              ruleId: "VG893",
              severity: "medium",
              trustState: "unknown",
              verdict: "risky",
              confidence: "medium",
              source: "core",
              file: claudeJson,
              description: `Broad permission pattern "${perm}" — may grant unintended access`,
              remediation: "Replace broad wildcard permissions with specific, scoped patterns.",
            });
          }
        }
      }

      // Check for deny list being empty when allow list is broad
      if (Array.isArray(parsed.permissions?.allow) && parsed.permissions.allow.length > 10
        && (!parsed.permissions?.deny || parsed.permissions.deny.length === 0)) {
        findings.push({
          ruleId: "VG885",
          severity: "low",
          trustState: "unknown",
          verdict: "observed",
          confidence: "low",
          source: "core",
          file: claudeJson,
          description: "Large allow list with no deny list — consider adding explicit denials for sensitive operations",
          remediation: "Add a deny list to explicitly block dangerous operations (e.g., rm -rf, git push --force).",
        });
      }
    } catch { /* invalid JSON already caught by MCP config scanner */ }
  }
}

/**
 * Doctor is often treated as a project security check. Surface secrets in `.env`
 * and source so a project with live keys is never reported as Clean.
 */
function scanProjectSecrets(
  root: string,
  findings: HostFinding[],
  scannedFiles: string[],
): void {
  try {
    const parsed = JSON.parse(scanSecrets(root, true, "json")) as {
      findings?: Array<{ provider?: string; severity?: string; file?: string; line?: number; match?: string; fix?: string }>;
    };
    for (const f of parsed.findings ?? []) {
      if (f.provider === ".env not in .gitignore") continue;
      if (f.provider === "High-Entropy Secret" && !/(?:KEY|TOKEN|SECRET|PASSWORD|PRIVATE|CREDENTIAL)/i.test(f.match ?? "")) {
        continue;
      }
      const file = f.file ?? root;
      if (!scannedFiles.includes(file)) scannedFiles.push(file);
      const severity = (f.severity === "critical" || f.severity === "high" || f.severity === "medium" || f.severity === "low")
        ? f.severity
        : "high";
      findings.push({
        ruleId: `SECRET:${f.provider ?? "unknown"}`,
        severity,
        trustState: "suspicious",
        verdict: "exploitable",
        confidence: "high",
        source: "core",
        file,
        line: f.line,
        description: `Secret detected (${f.provider ?? "unknown"})${f.match ? `: ${f.match}` : ""}`,
        remediation: f.fix ?? "Move the secret to a secrets manager and keep .env out of git.",
      });
    }
  } catch {
    // Secret scan is best-effort; doctor still reports host findings.
  }
}

const SOURCE_SECRET_RULES = new Set(["VG001", "VG062", "VG003", "VG603", "VG1083"]);

/**
 * Catch hardcoded JWT / API secrets in source files such as src/lib/auth.ts.
 * scan_secrets covers known token shapes; this covers named secret assignments.
 */
function scanProjectSourceSecrets(
  root: string,
  findings: HostFinding[],
  scannedFiles: string[],
): void {
  try {
    const config = loadConfig(root);
    const excludes = new Set([...DEFAULT_EXCLUDES, ...config.scan.exclude]);
    const filePaths: string[] = [];
    walkDirectory(root, true, excludes, filePaths);
    for (const filePath of filePaths) {
      if (/(?:\.(?:[\w-]+-)?(?:spec|test|e2e)\.(?:ts|tsx|js|jsx)$|\/(?:tests?|__tests__|fixtures?)\/)/i.test(filePath)) continue;
      if (!detectFileLanguage(filePath) || detectFileLanguage(filePath) === "env") continue;
      let content: string;
      try {
        content = readFileSync(filePath, "utf-8");
      } catch {
        continue;
      }
      if (!scannedFiles.includes(filePath)) scannedFiles.push(filePath);
      for (const finding of analyzeFileAtPath(content, filePath, root)) {
        const id = finding.rule.id;
        if (!SOURCE_SECRET_RULES.has(id) && !id.startsWith("SECRET:")) continue;
        findings.push({
          ruleId: id,
          severity: finding.rule.severity === "critical" || finding.rule.severity === "high" || finding.rule.severity === "medium" || finding.rule.severity === "low"
            ? finding.rule.severity
            : "high",
          trustState: "suspicious",
          verdict: "exploitable",
          confidence: finding.confidence,
          source: "core",
          file: filePath,
          line: finding.line,
          description: `${finding.rule.name}: ${finding.match}`,
          remediation: finding.rule.fix,
        });
      }
    }
  } catch {
    // Source secret scan is best-effort.
  }
}
