/**
 * CLI argument parsing utilities
 */

const VALID_FORMATS = new Set(["markdown", "json", "sarif", "buddy", "agent"]);

export function getStringFlag(flags: Record<string, string | true>, key: string): string | null {
  const val = flags[key];
  if (val === undefined || val === true) return null;
  return val;
}

export function validateFormat(flags: Record<string, string | true>, supported?: string[]): string {
  const format = getStringFlag(flags, "format") ?? "markdown";
  if (!VALID_FORMATS.has(format)) {
    console.error(`  [ERR] Invalid format "${format}". Use: markdown, json, sarif, buddy, or agent`);
    process.exit(1);
  }
  // Command-aware: a format may be globally valid but unsupported by THIS command.
  // Error explicitly rather than silently degrading to markdown (which produced
  // wrong output, e.g. `check --format sarif` writing markdown to a .sarif file).
  if (supported && !supported.includes(format)) {
    console.error(`  [ERR] Format "${format}" is not supported by this command. Supported: ${supported.join(", ")}.`);
    process.exit(1);
  }
  return format;
}

export function getOutputPath(flags: Record<string, string | true>): string | null {
  const val = flags.output;
  if (val === undefined) return null;
  if (val === true) {
    console.error("  [ERR] --output requires a file path. Usage: --output results.json");
    process.exit(1);
  }
  return val;
}

export function parseArgs(args: string[]): { flags: Record<string, string | true>; positional: string[] } {
  const flags: Record<string, string | true> = {};
  const positional: string[] = [];
  for (let i = 0; i < args.length; i++) {
    if (args[i].startsWith("--")) {
      const key = args[i].slice(2);
      const next = args[i + 1];
      if (next && !next.startsWith("--") && key !== "no-upload" && key !== "help") {
        flags[key] = next;
        i++;
      } else {
        flags[key] = true;
      }
    } else {
      positional.push(args[i]);
    }
  }
  return { flags, positional };
}

/**
 * Check if scan results should cause a non-zero exit based on --fail-on flag.
 * Default: "critical" — only exit 1 on critical findings.
 */
export function shouldFail(result: string, failOn: string): boolean {
  if (failOn === "none") return false;
  const levels: Record<string, string[]> = {
    low: ["critical", "high", "medium", "low"],
    medium: ["critical", "high", "medium"],
    high: ["critical", "high"],
    critical: ["critical"],
  };
  const failLevels = levels[failOn] || levels.critical;

  // Try JSON format first
  try {
    const parsed = JSON.parse(result);
    if (isSarifDocument(parsed)) return sarifHasSeverity(parsed, failLevels);
    if (parsed.summary) {
      return failLevels.some(level => (parsed.summary[level] ?? 0) > 0);
    }
    if (parsed.findings) {
      return parsed.findings.some((f: any) => failLevels.includes(f.severity));
    }
  } catch { /* not JSON, try markdown tags */ }

  // Markdown format: check for [SEVERITY] tags
  const tags = failLevels.map(l => `[${l.toUpperCase()}]`);
  return tags.some(tag => result.includes(tag));
}

type SarifLike = { runs: Array<{ results?: Array<{ properties?: { severity?: string } }> }> };

function isSarifDocument(value: unknown): value is SarifLike {
  if (!value || typeof value !== "object") return false;
  const doc = value as { version?: unknown; runs?: unknown };
  return doc.version === "2.1.0" && Array.isArray(doc.runs);
}

function sarifHasSeverity(doc: SarifLike, threshold: string[]): boolean {
  for (const run of doc.runs) {
    for (const result of run.results ?? []) {
      const severity = result.properties?.severity;
      if (severity !== undefined && threshold.includes(severity)) return true;
    }
  }
  return false;
}
