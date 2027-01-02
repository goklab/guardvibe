import { isCapturing, captureSync } from "../utils/sync-capture.js";
/**
 * CLI: guardvibe scan [path], guardvibe diff [base], guardvibe check <file>
 * Also: guardvibe-scan (pre-commit hook / CI entry point)
 */

import { readFileSync, writeFileSync, existsSync, mkdirSync, statSync } from "fs";
import { resolve, extname, basename, join, dirname } from "path";
import { parseArgs, shouldFail, validateFormat, getOutputPath, getStringFlag } from "./args.js";
import { securityBanner } from "../utils/banner.js";
import { resolveContainedFile } from "../utils/safe-path.js";
import type { SarifEntry } from "../tools/export-sarif.js";

function safeWriteOutput(outputFile: string, result: string): void {
  const dir = dirname(outputFile);
  if (!existsSync(dir)) {
    mkdirSync(dir, { recursive: true });
  }
  writeFileSync(outputFile, result, "utf-8");
  console.log(`  [OK] Results written to ${outputFile}`);
}

/**
 * Pre-commit / staged-files scan. Used by the `guardvibe-scan` bin AND by
 * `guardvibe scan --staged` (the generated pre-commit hook calls the latter). This is a
 * GATE: it defaults to `--fail-on critical` so a non-zero exit actually blocks the commit
 * — previously `scan --staged` fell through to a whole-directory scan that exited 0,
 * so the hook never blocked anything.
 */
export async function runStagedScan(flags: Record<string, string | true>): Promise<void> {
  const format = validateFormat(flags, ["markdown", "json", "sarif"]);
  const outputFile = getOutputPath(flags);

  const stagedScanner = await import("../tools/scan-staged.js");
  const stagedFormat = format === "markdown" ? "markdown" : format === "json" ? "json" : "sarif";
  const result = stagedScanner.scanStaged(process.cwd(), stagedFormat, undefined, {
    diffAware: flags["all-lines"] !== true,
  });

  if (outputFile) {
    safeWriteOutput(outputFile, result);
  } else {
    console.log(result);
  }

  // Default to gating on critical — this path is a commit/CI gate, not a report.
  const gateLevel = getStringFlag(flags, "fail-on") ?? "critical";
  if (shouldFail(result, gateLevel)) process.exitCode = 1;
}

export async function runScan(): Promise<void> {
  const { flags } = parseArgs(process.argv.slice(2));
  await runStagedScan(flags);
}

export async function runDirectoryScan(targetPath: string, flags: Record<string, string | true>): Promise<void> {
  const { scanDirectory } = await import("../tools/scan-directory.js");

  const format = validateFormat(flags, ["markdown", "json", "sarif", "agent"]);
  const outputFile = getOutputPath(flags);
  const excludes: string[] = [];
  if (flags.exclude === true) {
    console.error("  [ERR] --exclude requires a file or directory name");
    process.exit(1);
  }
  if (typeof flags.exclude === "string") {
    const values: string[] = [];
    for (let i = 0; i < process.argv.length; i++) {
      if (process.argv[i] === "--exclude" && process.argv[i + 1] && !process.argv[i + 1].startsWith("--")) {
        values.push(process.argv[i + 1]);
      }
    }
    if (!values.length) values.push(flags.exclude);
    for (const value of values) {
      for (const item of value.split(",")) {
        const cleaned = item.trim().replace(/^(\.\/)+/, "").replace(/\/+$/, "");
        if (cleaned) excludes.push(cleaned);
      }
    }
  }
  const baselinePath = getStringFlag(flags, "baseline");
  const saveBaseline = flags["save-baseline"] === true || typeof flags["save-baseline"] === "string";
  const full = flags["full"] === true;
  const scanPath = resolve(targetPath);

  let result: string;

  if (format === "sarif") {
    const { exportSarif } = await import("../tools/export-sarif.js");
    result = excludes.length ? exportSarif(scanPath, undefined, excludes) : exportSarif(scanPath);
  } else if (format === "agent") {
    const parsed = JSON.parse(scanDirectory(scanPath, true, excludes, "json", undefined, baselinePath ?? undefined, full));
    const { buildAgentReport } = await import("../tools/agent-output.js");
    const { detectFileLanguage } = await import("../tools/file-security.js");
    const { analyzeFileAtPath } = await import("../tools/file-security.js");
    const findings: Array<import("../tools/agent-output.js").AgentFinding> = [];
    const byFile = new Map<string, Set<string>>();
    for (const f of parsed.findings ?? []) {
      if (typeof f.file !== "string") continue;
      if (!byFile.has(f.file)) byFile.set(f.file, new Set());
      byFile.get(f.file)!.add(f.id + ":" + f.line);
    }
    for (const [file, wanted] of byFile) {
      try {
        const content = readFileSync(file, "utf8");
        const language = detectFileLanguage(file);
        if (!language) continue;
        const selected = analyzeFileAtPath(content, file, scanPath).filter(f => wanted.has(f.rule.id + ":" + f.line));
        findings.push(...buildAgentReport(selected, content, language, file).findings);
      } catch { /* Skip files that changed or cannot be read. */ }
    }
    result = JSON.stringify({
      schema: "guardvibe.agent.v1",
      file: scanPath,
      total: findings.length,
      autoFixable: findings.filter(f => f.autoFixable).length,
      summary: parsed.summary,
      findings,
    });
  } else {
    result = scanDirectory(scanPath, true, excludes, format === "json" ? "json" : "markdown", undefined, baselinePath ?? undefined, full);
  }

  if (outputFile) {
    safeWriteOutput(outputFile, result);
  } else {
    console.log(result);
  }

  if (saveBaseline && format === "json") {
    const baselineFile = typeof flags["save-baseline"] === "string"
      ? flags["save-baseline"]
      : join(scanPath, ".guardvibe-baseline.json");
    safeWriteOutput(baselineFile, result);
  }

  // Default gate matches --help and `check` / `scan --staged`: critical findings exit 1.
  const gateLevel = getStringFlag(flags, "fail-on") ?? "critical";
  if (shouldFail(result, gateLevel)) process.exitCode = 1;
}

export async function runDiffScan(requestedBase: string | undefined, flags: Record<string, string | true>): Promise<void> {
  const { execFileSync } = await import("child_process");
  const { analyzeFileSecurity } = await import("../tools/file-security.js");
  const { EXTENSION_MAP, CONFIG_FILE_MAP } = await import("../utils/constants.js");
  const { getAddedLinesForDiff, filterToAddedLines, resolveGitBase } = await import("../tools/diff-aware.js");

  const diffFormats = ["markdown", "json", "sarif"] as const;
  const format = validateFormat(flags, [...diffFormats]);
  const wantsSarif = format === "sarif";
  const outputFile = getOutputPath(flags);
  const root = resolve(".");

  // Resolve a usable base: honor an explicit ref (error if it's a typo), otherwise
  // auto-detect (origin/HEAD → main → master → HEAD~1 → HEAD) instead of assuming `main`.
  const resolved = resolveGitBase(root, requestedBase, { strict: requestedBase !== undefined });
  if (!resolved.ok) {
    console.error(`  [ERR] ${resolved.error}`);
    process.exit(1);
  }
  const base = resolved.base!;
  // Diff-aware by default: report only issues on newly-added lines. --all-lines
  // restores the old whole-changed-file behavior (surfaces pre-existing debt too).
  const allLines = flags["all-lines"] === true;

  let changedFiles: string[];
  try {
    const listed = execFileSync(
      "git",
      ["diff", "--name-only", "-z", "--diff-filter=ACMR", "--end-of-options", base],
      { cwd: root, encoding: "utf-8" },
    );
    changedFiles = listed.split("\0").filter((name) => name.length > 0);
  } catch {
    console.error(`  [ERR] git diff against "${base}" failed.`);
    process.exit(1);
  }

  if (changedFiles.length === 0 && !wantsSarif) {
    if (isCapturing()) captureSync({ findings: [], filesScanned: 0 }, "diff");
    console.log("  No changed files to scan.");
    return;
  }

  const selected: SarifEntry[] = [];
  let preExistingHidden = 0;

  for (const relPath of changedFiles) {
    // Never follow a changed symlink that resolves outside the repository.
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
      const findings = analyzeFileSecurity(content, language, undefined, fullPath, root);
      let kept = findings;
      if (!allLines) {
        const added = getAddedLinesForDiff(base, relPath, root);
        kept = filterToAddedLines(findings, added);
        preExistingHidden += findings.length - kept.length;
      }
      for (const keptFinding of kept) {
        selected.push({ file: relPath, line: keptFinding.line, rule: keptFinding.rule });
      }
    } catch { /* skip */ }
  }

  const allFindings = [];
  for (const entry of selected) {
    allFindings.push({
      file: entry.file,
      severity: entry.rule.severity,
      name: entry.rule.name,
      id: entry.rule.id,
      line: entry.line,
      fix: entry.rule.fix,
    });
  }
  if (isCapturing()) captureSync({ findings: allFindings, filesScanned: changedFiles.length }, "diff");
  const mode = allLines ? "all changed lines" : "newly-introduced lines only";

  let result: string;
  if (wantsSarif) {
    const sarif = await import("../tools/export-sarif.js");
    result = sarif.renderSarifDocument(selected);
  } else if (format !== "markdown") {
    const critical = allFindings.filter(f => f.severity === "critical").length;
    const high = allFindings.filter(f => f.severity === "high").length;
    const medium = allFindings.filter(f => f.severity === "medium").length;
    result = JSON.stringify({
      summary: { total: allFindings.length, critical, high, medium, changedFiles: changedFiles.length, blocked: critical > 0 || high > 0, diffAware: !allLines, preExistingHidden },
      findings: allFindings,
    });
  } else {
    const lines = [`# GuardVibe Diff Report`, ``, `Base: ${base}`, `Mode: ${mode}`, `Changed files: ${changedFiles.length}`, `Issues: ${allFindings.length}`, ``];
    if (!allLines && preExistingHidden > 0) {
      lines.push(`> ${preExistingHidden} pre-existing finding(s) on unchanged lines hidden — re-run with \`--all-lines\` to see them.`, ``);
    }
    if (allFindings.length === 0) {
      lines.push(`All changed files passed security checks.`);
    } else {
      const sev: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
      allFindings.sort((a, b) => (sev[a.severity] ?? 99) - (sev[b.severity] ?? 99));
      for (const f of allFindings) {
        lines.push(`- [${f.severity.toUpperCase()}] **${f.name}** (${f.id}) in ${f.file}:${f.line}`);
        lines.push(`  Fix: ${f.fix}`);
      }
    }
    const critical = allFindings.filter(f => f.severity === "critical").length;
    const high = allFindings.filter(f => f.severity === "high").length;
    const medium = allFindings.filter(f => f.severity === "medium").length;
    lines.push(securityBanner({ total: allFindings.length, critical, high, medium, filesScanned: changedFiles.length, context: "Diff" }));
    result = lines.join("\n");
  }

  if (outputFile) {
    safeWriteOutput(outputFile, result);
  } else {
    console.log(result);
  }

  if (flags["fail-on"]) {
    const failOn = getStringFlag(flags, "fail-on") ?? "critical";
    if (failOn !== "none") {
      const failLevels: Record<string, string[]> = {
        low: ["critical", "high", "medium", "low"],
        medium: ["critical", "high", "medium"],
        high: ["critical", "high"],
        critical: ["critical"],
      };
      const levels = failLevels[failOn] || failLevels.critical;
      const gateTripped = allFindings.some((finding) => levels.includes(finding.severity));
      if (gateTripped) process.exitCode = 1;
    }
  }
}

export async function runFileCheck(filePath: string, flags: Record<string, string | true>): Promise<void> {
  const { renderFindings } = await import("../tools/check-code.js");

  const resolved = resolve(filePath);
  if (!existsSync(resolved)) {
    console.error(`  [ERR] File not found: ${resolved}`);
    process.exit(1);
  }

  const content = readFileSync(resolved, "utf-8");
  const { detectFileLanguage, analyzeFileAtPath } = await import("../tools/file-security.js");
  const language = detectFileLanguage(resolved);
  if (!language) {
    const ext = extname(resolved).toLowerCase();
    console.error(`  [ERR] Unsupported file type: ${ext || basename(resolved)}`);
    process.exit(1);
  }

  const format = validateFormat(flags, ["markdown", "json", "sarif", "buddy", "agent"]);
  const findings = analyzeFileAtPath(content, resolved, undefined);
  if (isCapturing()) {
    captureSync({
      filesScanned: 1,
      findings: findings.map(f => ({
        id: f.rule.id, name: f.rule.name, severity: f.rule.severity,
        owasp: f.rule.owasp, line: f.line, file: resolved,
      })),
    }, "file");
  }
  let result: string;
  if (format === "sarif") {
    const sarif = await import("../tools/export-sarif.js");
    result = sarif.renderSarifDocument(
      findings.map((finding) => ({ file: resolved, line: finding.line, rule: finding.rule })),
    );
  } else if (format === "agent") {
    // Agent-native contract: finding + exact-edit + confidence + verify step.
    const { buildAgentReport } = await import("../tools/agent-output.js");
    result = JSON.stringify(buildAgentReport(findings, content, language, resolved));
  } else {
    const formatArg = format === "json" ? "json" as const : format === "buddy" ? "buddy" as const : "markdown" as const;
    result = renderFindings(findings, language, undefined, formatArg, resolved);
  }

  const outputFile = getOutputPath(flags);
  if (outputFile) {
    safeWriteOutput(outputFile, result);
  } else {
    console.log(result);
  }

  // check command defaults to --fail-on critical (security tool should exit 1 for critical findings)
  const gateLevel = getStringFlag(flags, "fail-on") ?? "critical";
  if (shouldFail(result, gateLevel)) process.exitCode = 1;
}

export async function handleScanCommand(args: string[]): Promise<void> {
  const { flags, positional } = parseArgs(args);
  // `scan --staged` is the pre-commit gate (the installed hook calls it). It must run
  // the staged-files scan, not silently fall through to a whole-directory scan.
  if (flags["staged"]) {
    await runStagedScan(flags);
    return;
  }
  const targetPath = positional[0] ?? ".";
  if (targetPath !== "." && existsSync(targetPath) && !statSync(targetPath).isDirectory()) {
    if (getStringFlag(flags, "format") !== "sarif") {
      console.log(`  [INFO] "${targetPath}" is a file. Running: guardvibe check ${targetPath}\n`);
    }
    await runFileCheck(targetPath, flags);
  } else {
    await runDirectoryScan(targetPath, flags);
  }
}

export async function handleDiffCommand(args: string[]): Promise<void> {
  const { flags, positional } = parseArgs(args);
  await runDiffScan(positional[0], flags);
}

export async function handleCheckCommand(args: string[]): Promise<void> {
  const { flags, positional } = parseArgs(args);
  const filePath = positional[0];
  if (!filePath) {
    console.error("  [ERR] Please specify a file: npx guardvibe check <file>");
    process.exit(1);
  }
  await runFileCheck(filePath, flags);
}
