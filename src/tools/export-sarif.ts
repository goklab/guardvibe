import { createRequire } from "module";
import { readFileSync, statSync } from "fs";
import { extname, basename, isAbsolute, resolve } from "path";
import { analyzeCode } from "./check-code.js";
import { loadConfig } from "../utils/config.js";
import type { SecurityRule } from "../data/rules/types.js";
import { EXTENSION_MAP, DEFAULT_EXCLUDES } from "../utils/constants.js";
import { walkDirectory } from "../utils/walk-directory.js";

const _require = createRequire(import.meta.url);
const _pkg = _require("../../package.json") as { version: string };

export interface SarifFinding {
  file: string;
  line: number;
  rule: SecurityRule;
}

function severityToLevel(severity: string): "error" | "warning" | "note" {
  if (severity === "critical" || severity === "high") return "error";
  if (severity === "medium") return "warning";
  return "note";
}

export function exportSarif(path: string, rules?: SecurityRule[]): string {
  const scanRoot = resolve(path);
  const config = loadConfig(scanRoot);
  const excludes = new Set([...DEFAULT_EXCLUDES, ...config.scan.exclude]);
  const filePaths: string[] = [];
  // Accept a single file (for `check <file> --format sarif`) or a directory.
  let isFile = false;
  try { isFile = statSync(scanRoot).isFile(); } catch { /* treat as dir */ }
  if (isFile) filePaths.push(scanRoot);
  else walkDirectory(scanRoot, true, excludes, filePaths);

  const results: SarifFinding[] = [];

  for (const filePath of filePaths) {
    try {
      const stat = statSync(filePath);
      if (stat.size > config.scan.maxFileSize) continue;
      const content = readFileSync(filePath, "utf-8");
      const ext = extname(filePath).toLowerCase();
      let language = EXTENSION_MAP[ext];
      if (!language && basename(filePath).startsWith("Dockerfile")) language = "dockerfile";
      if (!language) continue;

      const findings = analyzeCode(content, language, undefined, filePath, scanRoot, rules);

      for (const { rule, line } of findings) {
        results.push({ file: filePath, rule, line });
      }
    } catch { /* skip */ }
  }

  return formatSarif(results);
}

/** Render the caller's exact selection, including synthetic rules, without source snippets. */
export function formatSarif(findings: SarifFinding[]): string {
  const rules = new Map<string, SecurityRule>();
  const allResults = findings.map(({ file, line, rule }) => {
    rules.set(rule.id, rule);
    // Git paths are repository-relative. Encode each segment so # and ? stay in the filename.
    const uri = isAbsolute(file) ? file : file.split("/").map(encodeURIComponent).join("/");
    return {
      ruleId: rule.id,
      level: severityToLevel(rule.severity),
      // SARIF collapses critical and high to "error". Preserve the exact CLI gate level.
      properties: { severity: rule.severity },
      message: { text: `${rule.name}: ${rule.description} Fix: ${rule.fix}` },
      locations: [{
        physicalLocation: {
          artifactLocation: { uri },
          region: { startLine: line },
        },
      }],
    };
  });
  const sarifRules = [...rules.values()]
    .map(r => ({
      id: r.id,
      name: r.name,
      shortDescription: { text: r.name },
      fullDescription: { text: r.description },
      helpUri: `https://guardvibe.dev`,
      properties: {
        tags: [r.owasp],
        ...(r.compliance ? { compliance: r.compliance } : {}),
      },
    }));

  const sarif = {
    $schema: "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json",
    version: "2.1.0",
    runs: [{
      tool: {
        driver: {
          name: "GuardVibe",
          version: _pkg.version,
          informationUri: "https://guardvibe.dev",
          rules: sarifRules,
        },
      },
      results: allResults,
    }],
  };

  return JSON.stringify(sarif, null, 2);
}
