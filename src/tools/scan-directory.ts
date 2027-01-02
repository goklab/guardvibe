import { isCapturing, captureSync } from "../utils/sync-capture.js";
import { createRequire } from "module";
import { readFileSync, statSync } from "fs";
import { basename, resolve } from "path";
import { createHash, randomUUID } from "crypto";
import { type Finding } from "./check-code.js";
import { analyzeFileAtPath } from "./file-security.js";
import { findGitRoot, getGitProtectionStatus } from "./scan-secrets.js";
import { isEnvFile } from "../utils/env-file.js";
import { loadConfig } from "../utils/config.js";
import type { SecurityRule } from "../data/rules/types.js";
import { DEFAULT_EXCLUDES } from "../utils/constants.js";
import { builtinRules } from "../data/rules/index.js";
import { walkDirectory } from "../utils/walk-directory.js";
import { securityBanner } from "../utils/banner.js";
import { calculateScore, scoreToGrade } from "../utils/scoring.js";

/**
 * Local gitignored `.env` files are normal. Directory scans keep those secrets
 * visible at low severity so `scan .` does not fail CI. Tracked or unignored
 * `.env` files, and `.env.example` files that contain real secrets, stay
 * critical/high. `check .env` still reports the original severity.
 */
function downgradeIgnoredEnvSecrets(filePath: string, scanRoot: string, findings: Finding[]): Finding[] {
  if (!isEnvFile(filePath) || findings.length === 0) return findings;
  const name = basename(filePath);
  if (/(?:example|sample|template)/i.test(name)) return findings;
  if (getGitProtectionStatus(filePath, findGitRoot(scanRoot)) !== "ignored") return findings;
  return findings.map((finding) => {
    if (finding.rule.severity !== "critical" && finding.rule.severity !== "high") return finding;
    return { ...finding, rule: { ...finding.rule, severity: "low" } };
  });
}

const require = createRequire(import.meta.url);
const pkg = require("../../package.json") as { version: string };

// GuardVibe version — used in scan metadata
const GUARDVIBE_VERSION = pkg.version;

interface ScanResult {
  path: string;
  findings: Finding[];
}

interface ScanMetadata {
  scanId: string;
  timestamp: string;
  guardvibeVersion: string;
  ruleCount: number;
  scanDurationMs: number;
  filesScanned: number;
  filesSkipped: number;
  fileHashes: Record<string, string>;
}

interface BaselineEntry {
  id: string;
  name: string;
  severity: string;
  file: string;
  line: number;
  match: string;
}

interface BaselineReport {
  scanId: string;
  timestamp: string;
}

interface BaselineDiff {
  new: BaselineEntry[];
  fixed: BaselineEntry[];
  unchanged: BaselineEntry[];
}


function hashContent(content: string): string {
  return createHash("sha256").update(content).digest("hex").substring(0, 16);
}

function findingsToBaseline(scanResults: ScanResult[]): BaselineEntry[] {
  const entries: BaselineEntry[] = [];
  for (const result of scanResults) {
    for (const f of result.findings) {
      entries.push({
        id: f.rule.id,
        name: f.rule.name,
        severity: f.rule.severity,
        file: result.path,
        line: f.line,
        match: f.match,
      });
    }
  }
  return entries;
}

function computeBaselineDiff(current: BaselineEntry[], previous: BaselineEntry[]): BaselineDiff {
  const prevKey = (e: BaselineEntry) => `${e.id}:${e.file}:${e.match}`;
  const currKey = (e: BaselineEntry) => `${e.id}:${e.file}:${e.match}`;

  const prevSet = new Set(previous.map(prevKey));
  const currSet = new Set(current.map(currKey));

  return {
    new: current.filter(e => !prevSet.has(currKey(e))),
    fixed: previous.filter(e => !currSet.has(prevKey(e))),
    unchanged: current.filter(e => prevSet.has(currKey(e))),
  };
}

export function scanDirectory(
  path: string,
  recursive: boolean = true,
  exclude: string[] = [],
  format: "markdown" | "json" = "markdown",
  rules?: SecurityRule[],
  baselinePath?: string,
  full: boolean = false
): string {
  const startTime = performance.now();
  const scanId = randomUUID();
  const scanRoot = resolve(path);
  const config = loadConfig(scanRoot);
  const excludes = new Set([...DEFAULT_EXCLUDES, ...exclude, ...config.scan.exclude]);
  const maxSize = config.scan.maxFileSize;
  const filePaths: string[] = [];
  const unsupportedFiles: string[] = [];
  walkDirectory(scanRoot, recursive, excludes, filePaths, unsupportedFiles);

  const scanResults: ScanResult[] = [];
  const skippedFiles: string[] = [];
  const fileHashes: Record<string, string> = {};
  const effectiveRules = rules ?? [];

  const unsupportedTypeCount = unsupportedFiles.length;

  for (const filePath of filePaths) {
    try {
      const stat = statSync(filePath);
      if (stat.size > maxSize) {
        skippedFiles.push(`${filePath} (too large: ${Math.round(stat.size / 1024)}KB)`);
        continue;
      }

      const content = readFileSync(filePath, "utf-8");
      fileHashes[filePath] = hashContent(content);

      const findings = downgradeIgnoredEnvSecrets(
        filePath,
        scanRoot,
        analyzeFileAtPath(content, filePath, scanRoot, rules),
      );
      if (findings.length > 0) {
        scanResults.push({ path: filePath, findings });
      }
    } catch {
      skippedFiles.push(`${filePath} (read error)`);
    }
  }

  const scanDurationMs = Math.round(performance.now() - startTime);

  const metadata: ScanMetadata = {
    scanId,
    timestamp: new Date().toISOString(),
    guardvibeVersion: GUARDVIBE_VERSION,
    ruleCount: effectiveRules.length > 0 ? effectiveRules.length : builtinRules.length,
    scanDurationMs,
    filesScanned: filePaths.length - skippedFiles.length,
    filesSkipped: skippedFiles.length,
    fileHashes,
  };

  // File ranking — always included in JSON, even when truncated
  const fileRankingMap = new Map<string, number>();
  for (const r of scanResults) {
    fileRankingMap.set(r.path, r.findings.length);
  }
  const fileRanking = Array.from(fileRankingMap.entries())
    .sort((a, b) => b[1] - a[1])
    .slice(0, 10)
    .map(([file, count]) => ({ file, findingCount: count }));

  // Scoring
  const allFindings = scanResults.flatMap(r => r.findings);
  const totalCritical = allFindings.filter(f => f.rule.severity === "critical").length;
  const totalHigh = allFindings.filter(f => f.rule.severity === "high").length;
  const totalMedium = allFindings.filter(f => f.rule.severity === "medium").length;
  const totalIssues = totalCritical + totalHigh + totalMedium;
  const filesScanned = metadata.filesScanned || 1;
  const score = calculateScore(totalCritical, totalHigh, totalMedium, filesScanned, {
    densityModel: config.scoring?.densityModel,
  });
  const grade = scoreToGrade(score);

  // Baseline comparison
  let baselineDiff: BaselineDiff | null = null;
  let previousBaseline: { report: BaselineReport; findings: BaselineEntry[] } | null = null;
  if (baselinePath) {
    try {
      const baselineContent = readFileSync(resolve(baselinePath), "utf-8");
      const parsed = JSON.parse(baselineContent);
      previousBaseline = {
        report: { scanId: parsed.metadata?.scanId ?? "unknown", timestamp: parsed.metadata?.timestamp ?? "unknown" },
        findings: parsed.baseline ?? [],
      };
      const currentEntries = findingsToBaseline(scanResults);
      baselineDiff = computeBaselineDiff(currentEntries, previousBaseline.findings);
    } catch {
      // baseline file unreadable, skip comparison
    }
  }

  if (isCapturing()) {
    captureSync({
      summary: { score },
      metadata: { filesScanned: metadata.filesScanned },
      findings: allFindings.length ? scanResults.flatMap(r => r.findings.map(f => ({
        id: f.rule.id, name: f.rule.name, severity: f.rule.severity,
        owasp: f.rule.owasp, line: f.line, file: r.path,
      }))) : [],
    }, "scan-directory");
  }

  // MCP output size limit — large projects can produce 300K+ characters which
  // exceeds Claude Code's max allowed tokens for tool results.
  // `full=true` (CLI --full flag) bypasses these caps for local debugging where
  // size budget doesn't apply.
  const MAX_JSON_FINDINGS = full ? Number.POSITIVE_INFINITY : 50;
  const MAX_MD_FINDINGS = full ? Number.POSITIVE_INFINITY : 30;

  if (format === "json") {
    const findingsWithFiles = scanResults.flatMap(r =>
      r.findings.map(f => ({ ...f, rule: f.rule, file: r.path }))
    );

    // Sort by severity: critical first, then high, then medium
    const severityRank: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
    findingsWithFiles.sort((a, b) => (severityRank[a.rule.severity] ?? 4) - (severityRank[b.rule.severity] ?? 4));

    const truncated = findingsWithFiles.length > MAX_JSON_FINDINGS;
    const limitedFindings = findingsWithFiles.slice(0, MAX_JSON_FINDINGS);

    const baseJson: Record<string, unknown> = {
      summary: {
        total: allFindings.length,
        critical: totalCritical, high: totalHigh, medium: totalMedium,
        low: allFindings.filter(f => f.rule.severity === "low").length,
        blocked: totalCritical > 0 || totalHigh > 0,
        grade, score,
        ...(truncated ? { truncated: true, showing: MAX_JSON_FINDINGS, totalBeforeTruncation: allFindings.length, message: `Showing top ${MAX_JSON_FINDINGS} of ${allFindings.length} findings (sorted by severity). Use scan_file on individual files for full details.` } : {}),
        filesSkippedReasons: {
          tooLarge: skippedFiles.filter(r => r.includes("too large")).length,
          readError: skippedFiles.filter(r => r.includes("read error")).length,
          unsupportedType: unsupportedTypeCount,
        },
      },
      metadata,
      fileRanking,
      findings: limitedFindings.map(f => ({
        id: f.rule.id, name: f.rule.name, severity: f.rule.severity,
        owasp: f.rule.owasp, line: f.line, match: f.match, file: (f as any).file,
        fix: f.rule.fix,
      })),
      baseline: findingsToBaseline(scanResults),
    };

    if (baselineDiff) {
      baseJson.baselineDiff = {
        previousScanId: previousBaseline?.report.scanId,
        previousTimestamp: previousBaseline?.report.timestamp,
        new: baselineDiff.new.length,
        fixed: baselineDiff.fixed.length,
        unchanged: baselineDiff.unchanged.length,
        newFindings: baselineDiff.new,
        fixedFindings: baselineDiff.fixed,
      };
    }

    return JSON.stringify(baseJson);
  }

  // Markdown output
  const lines: string[] = [
    `# GuardVibe Directory Security Report`,
    ``,
    `Scan ID: ${scanId}`,
    `Timestamp: ${metadata.timestamp}`,
    `Directory: ${scanRoot}`,
    `Files scanned: ${metadata.filesScanned}`,
    `Total issues: ${totalIssues}`,
    `Security Score: ${grade} (${score}/100)`,
    `Scan duration: ${scanDurationMs}ms`,
    `GuardVibe: v${GUARDVIBE_VERSION} (${metadata.ruleCount} rules)`,
    ``,
  ];

  // Baseline diff section
  if (baselineDiff && previousBaseline) {
    lines.push(
      `## Baseline Comparison`,
      ``,
      `Previous scan: ${previousBaseline.report.scanId} (${previousBaseline.report.timestamp})`,
      ``,
      `| Status | Count |`,
      `|--------|-------|`,
      `| New findings | ${baselineDiff.new.length} |`,
      `| Fixed findings | ${baselineDiff.fixed.length} |`,
      `| Unchanged | ${baselineDiff.unchanged.length} |`,
      ``,
    );

    if (baselineDiff.new.length > 0) {
      lines.push(`### New Findings`, ``);
      for (const entry of baselineDiff.new) {
        lines.push(`- [${entry.severity.toUpperCase()}] ${entry.name} (${entry.id}) in ${entry.file}:${entry.line}`);
      }
      lines.push(``);
    }

    if (baselineDiff.fixed.length > 0) {
      lines.push(`### Fixed Findings`, ``);
      for (const entry of baselineDiff.fixed) {
        lines.push(`- ~~[${entry.severity.toUpperCase()}] ${entry.name} (${entry.id}) in ${entry.file}:${entry.line}~~`);
      }
      lines.push(``);
    }
  }

  if (totalIssues > 0) {
    lines.push(`## Summary`, ``, `| Severity | Count |`, `|----------|-------|`);
    if (totalCritical > 0) lines.push(`| Critical | ${totalCritical}     |`);
    if (totalHigh > 0) lines.push(`| High     | ${totalHigh}     |`);
    if (totalMedium > 0) lines.push(`| Medium   | ${totalMedium}     |`);
    lines.push(``);

    // Top 5 Action Items — grouped by rule, sorted by severity, with file counts
    const severityOrder: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
    const ruleGroups = new Map<string, { rule: typeof allFindings[0]["rule"]; files: Set<string>; count: number }>();
    for (const r of scanResults) {
      for (const f of r.findings) {
        const existing = ruleGroups.get(f.rule.id);
        if (existing) {
          existing.files.add(r.path);
          existing.count++;
        } else {
          ruleGroups.set(f.rule.id, { rule: f.rule, files: new Set([r.path]), count: 1 });
        }
      }
    }

    const actionItems = Array.from(ruleGroups.values())
      .sort((a, b) => (severityOrder[a.rule.severity] ?? 99) - (severityOrder[b.rule.severity] ?? 99))
      .slice(0, 5);

    lines.push(`## Top 5 Action Items`, ``);
    actionItems.forEach((item, i) => {
      const fileCount = item.files.size;
      const fileLabel = fileCount === 1 ? "1 file" : `${fileCount} files`;
      lines.push(
        `${i + 1}. **[${item.rule.severity.toUpperCase()}] ${item.rule.name}** (${item.rule.id}) — ${item.count} ${item.count === 1 ? "occurrence" : "occurrences"} in ${fileLabel}`,
        `   ${item.rule.fix}`,
        ``
      );
    });
    lines.push(`---`, ``);

    let findingsPrinted = 0;
    for (const result of scanResults) {
      if (findingsPrinted >= MAX_MD_FINDINGS) {
        const remaining = allFindings.length - findingsPrinted;
        lines.push(``, `> **${remaining} more findings omitted.** Use \`scan_file\` on individual files for full details.`, ``);
        break;
      }
      lines.push(`## File: ${result.path} (${result.findings.length} issues)`, ``);
      for (const f of result.findings) {
        if (findingsPrinted >= MAX_MD_FINDINGS) break;
        const icon = f.rule.severity.toUpperCase();
        lines.push(
          `### [${icon}] ${f.rule.name} (${f.rule.id})`,
          `**Line:** ~${f.line} | **Match:** \`${f.match}\``,
          `**Fix:** ${f.rule.fix}`,
          ``
        );
        findingsPrinted++;
      }
      lines.push(`---`, ``);
    }
  } else {
    lines.push(`## No Issues Found`, ``, `All files passed security checks.`);
  }

  const totalSkipped = skippedFiles.length + unsupportedTypeCount;
  if (totalSkipped > 0) {
    const parts: string[] = [];
    const tooLargeCount = skippedFiles.filter(r => r.includes("too large")).length;
    const readErrorCount = skippedFiles.filter(r => r.includes("read error")).length;
    if (tooLargeCount > 0) parts.push(`${tooLargeCount} too large (>${Math.round(maxSize / 1024)}KB)`);
    if (readErrorCount > 0) parts.push(`${readErrorCount} read error`);
    if (unsupportedTypeCount > 0) parts.push(`${unsupportedTypeCount} unsupported type`);
    lines.push(``, `**${totalSkipped} files skipped:** ${parts.join(", ")}`);
  }

  // ── Priority Summary Table (always at the end, visible in terminal) ──
  if (totalIssues > 0) {
    const severityOrder: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
    const ruleStats = new Map<string, { rule: typeof allFindings[0]["rule"]; files: Set<string>; count: number }>();
    for (const r of scanResults) {
      for (const f of r.findings) {
        const existing = ruleStats.get(f.rule.id);
        if (existing) { existing.files.add(r.path); existing.count++; }
        else ruleStats.set(f.rule.id, { rule: f.rule, files: new Set([r.path]), count: 1 });
      }
    }

    const sorted = Array.from(ruleStats.values())
      .sort((a, b) => (severityOrder[a.rule.severity] ?? 99) - (severityOrder[b.rule.severity] ?? 99))
      .slice(0, 10);

    lines.push(
      ``, `---`,
      `## Priority Summary`,
      ``,
      `| # | Severity | Rule | Issue | Files | Count |`,
      `|---|----------|------|-------|-------|-------|`,
    );
    sorted.forEach((item, i) => {
      const sev = item.rule.severity.toUpperCase();
      lines.push(`| ${i + 1} | ${sev} | ${item.rule.id} | ${item.rule.name} | ${item.files.size} | ${item.count} |`);
    });

    if (ruleStats.size > 10) {
      lines.push(``, `*+ ${ruleStats.size - 10} more rule types not shown*`);
    }
    lines.push(``);
  }

  lines.push(securityBanner({ total: totalIssues, critical: totalCritical, high: totalHigh, medium: totalMedium, score, grade, filesScanned: metadata.filesScanned }));

  return lines.join("\n");
}
