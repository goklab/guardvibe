import { isCapturing, captureSync } from "../utils/sync-capture.js";
import { createRequire } from "module";
import { readFileSync, statSync } from "fs";
import { isAbsolute, resolve } from "path";
import { analyzeFileAtPath, detectFileLanguage } from "./file-security.js";
import { loadConfig } from "../utils/config.js";
import type { SecurityRule } from "../data/rules/types.js";
import { DEFAULT_EXCLUDES } from "../utils/constants.js";
import { walkDirectory } from "../utils/walk-directory.js";

const _require = createRequire(import.meta.url);
const _pkg = _require("../../package.json") as { version: string };

/** A single finding selected by a caller, with the path it was found in. */
export type SarifEntry = {
  file: string; // path as it should appear in the report
  line: number; // 1-based line of the finding
  rule: SecurityRule; // rule or synthetic rule that produced the finding
};

type SarifLevel = "error" | "warning" | "note";

const SARIF_SCHEMA_URL =
  "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json";
const PROJECT_URL = "https://guardvibe.dev";

function levelForSeverity(severity: string): SarifLevel {
  switch (severity) {
    case "critical":
    case "high":
      return "error";
    case "medium":
      return "warning";
    default:
      return "note";
  }
}

function artifactUri(file: string): string {
  if (isAbsolute(file)) return file;
  return file
    .split("/")
    .map((segment) => encodeURIComponent(segment))
    .join("/");
}

function ruleDescriptor(rule: SecurityRule): Record<string, unknown> {
  const properties: Record<string, unknown> = { tags: [rule.owasp] };
  if (rule.compliance) properties.compliance = rule.compliance;
  return {
    id: rule.id,
    name: rule.name,
    shortDescription: { text: rule.name },
    fullDescription: { text: rule.description },
    helpUri: PROJECT_URL,
    properties,
  };
}

function resultEntry(entry: SarifEntry): Record<string, unknown> {
  const { rule } = entry;
  return {
    ruleId: rule.id,
    level: levelForSeverity(rule.severity),
    properties: { severity: rule.severity },
    message: { text: rule.name + ": " + rule.description + " Fix: " + rule.fix },
    locations: [
      {
        physicalLocation: {
          artifactLocation: { uri: artifactUri(entry.file) },
          region: { startLine: entry.line },
        },
      },
    ],
  };
}

export const exportSarif = (path: string, rules?: SecurityRule[], extraExcludes: string[] = []): string => {
  const scanRoot = resolve(path);
  const config = loadConfig(scanRoot);
  const excludes = new Set([...DEFAULT_EXCLUDES, ...config.scan.exclude, ...extraExcludes]);
  const filePaths: string[] = [];
  // Accept a single file (for `check <file> --format sarif`) or a directory.
  let isFile = false;
  try { isFile = statSync(scanRoot).isFile(); } catch { /* treat as dir */ }
  if (isFile) filePaths.push(scanRoot);
  else walkDirectory(scanRoot, true, excludes, filePaths);

  const entries: SarifEntry[] = [];
  let scannedFiles = 0;

  for (const filePath of filePaths) {
    try {
      const stat = statSync(filePath);
      if (stat.size > config.scan.maxFileSize) continue;
      const content = readFileSync(filePath, "utf-8");
      if (!detectFileLanguage(filePath)) continue;

      const findings = analyzeFileAtPath(content, filePath, scanRoot, rules);
      scannedFiles++;

      for (const finding of findings) {
        entries.push({ file: filePath, line: finding.line, rule: finding.rule });
      }
    } catch { /* skip */ }
  }

  const document = renderSarifDocument(entries);
  if (isCapturing()) {
    captureSync({
      filesScanned: scannedFiles,
      findings: entries.map(e => ({
        id: e.rule.id, name: e.rule.name, severity: e.rule.severity,
        owasp: e.rule.owasp, file: e.file, line: e.line,
      })),
    }, "sarif");
  }
  return document;
};
/**
 * Serializes exactly the findings passed in, keeping their order.
 * Rule descriptors are built from the finding objects, so rules that are not
 * part of the static catalog are listed as well. Source text is never included.
 */
export function renderSarifDocument(entries: readonly SarifEntry[]): string {
  if (isCapturing()) {
    captureSync({
      findings: entries.map(e => ({
        id: e.rule.id, name: e.rule.name, severity: e.rule.severity,
        owasp: e.rule.owasp, file: e.file, line: e.line,
      })),
    }, "sarif");
  }

  const descriptors = new Map<string, SecurityRule>();
  const results: Record<string, unknown>[] = [];
  for (const entry of entries) {
    if (!descriptors.has(entry.rule.id)) descriptors.set(entry.rule.id, entry.rule);
    results.push(resultEntry(entry));
  }
  const document = {
    $schema: SARIF_SCHEMA_URL,
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "GuardVibe",
            version: _pkg.version,
            informationUri: PROJECT_URL,
            rules: Array.from(descriptors.values(), ruleDescriptor),
          },
        },
        results,
      },
    ],
  };

  return JSON.stringify(document, null, 2);
}

/** Backwards-compatible name for the SARIF serializer. */
export const formatSarif = renderSarifDocument;
