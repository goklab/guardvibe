#!/usr/bin/env node
/**
 * Shared security-alert gate for GuardVibe releases.
 *
 * Used by:
 *   - .github/workflows/publish.yml (security-gate job, fail-closed)
 *   - npm run pre-release-check     (local mandatory pre-release check, fail-closed)
 *   - scripts/release-gate.mjs      (local informational summary with identical classification)
 *
 * Queries all pages of open code-scanning alerts and open high/critical Dependabot
 * alerts via `gh api --paginate --slurp`. Exits non-zero on any API error, malformed
 * response, or blocking alert.
 */
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const REPO_RE = /^[A-Za-z0-9._-]+\/[A-Za-z0-9._-]+$/;
const DEFAULT_REPO = "goklab/guardvibe";
const MAX_BUFFER = 32 * 1024 * 1024;

export function parsePaginatedAlerts(raw, label = "alerts") {
  if (typeof raw !== "string" || raw.trim().length === 0) {
    throw new Error(`Empty response from ${label} API`);
  }
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch (err) {
    throw new Error(`Malformed JSON from ${label} API: ${err instanceof Error ? err.message : String(err)}`);
  }
  if (!Array.isArray(parsed)) {
    throw new Error(`Unexpected non-array JSON payload from ${label} API`);
  }

  let alerts;
  if (parsed.length === 0) {
    alerts = [];
  } else if (parsed.every((item) => Array.isArray(item))) {
    alerts = parsed.flat();
  } else if (parsed.every((item) => item !== null && typeof item === "object" && !Array.isArray(item))) {
    alerts = parsed;
  } else {
    throw new Error(`Malformed paginated array structure from ${label} API`);
  }

  for (const item of alerts) {
    if (item === null || typeof item !== "object" || Array.isArray(item)) {
      throw new Error(`Malformed alert entry in ${label} API response`);
    }
  }
  return alerts;
}

export function describeCodeScanningAlert(alert) {
  const tool = alert?.tool?.name ?? "unknown tool";
  const sev = alert?.rule?.security_severity_level ?? alert?.rule?.severity ?? "unknown";
  const ruleId = alert?.rule?.id ?? "unknown-rule";
  const loc = alert?.most_recent_instance?.location?.path ?? "no file";
  return `#${alert?.number ?? "?"} [${tool}] [${sev}] ${ruleId} (${loc})`;
}

export function classifyCodeScanningAlerts(alerts) {
  const blocking = [];
  const skipped = [];

  for (const alert of alerts) {
    const tool = String(alert?.tool?.name ?? "");
    const sec = String(alert?.rule?.security_severity_level ?? "").toLowerCase();
    const severe = sec === "high" || sec === "critical";
    const locPath = String(alert?.most_recent_instance?.location?.path ?? "");

    if (tool !== "CodeQL") {
      // Only Scorecard findings are informational; any other non-CodeQL tool fails closed when high/critical.
      if (tool === "Scorecard") {
        skipped.push({ alert, reason: "Scorecard (informational)" });
      } else if (!severe) {
        skipped.push({ alert, reason: "not high/critical" });
      } else {
        blocking.push(alert);
      }
      continue;
    }

    if (!severe) {
      skipped.push({ alert, reason: "CodeQL not high/critical" });
      continue;
    }
    if (locPath.startsWith("tests/")) {
      skipped.push({ alert, reason: "CodeQL in tests/" });
      continue;
    }
    blocking.push(alert);
  }

  return { total: alerts.length, blocking, skipped };
}

export function describeDependabotAlert(alert) {
  const sev = alert?.security_advisory?.severity ?? "unknown";
  const pkg = alert?.dependency?.package?.name ?? "unknown";
  return `#${alert?.number ?? "?"} [${sev}] ${pkg}`;
}

export function classifyDependabotAlerts(alerts) {
  const blocking = [];
  for (const alert of alerts) {
    const state = alert?.state == null ? "open" : String(alert.state).toLowerCase();
    if (state !== "open") continue;
    const rawSev = alert?.security_advisory?.severity;
    const sev = rawSev == null ? "unknown" : String(rawSev).toLowerCase();
    // Fail closed if severity is missing/unknown on an alert from the high,critical query.
    if (sev === "high" || sev === "critical" || sev === "unknown") {
      blocking.push(alert);
    }
  }
  return { total: alerts.length, blocking };
}

export function defaultGhRunner(endpoint, { cwd = process.cwd() } = {}) {
  const result = spawnSync("gh", ["api", "--paginate", "--slurp", endpoint], {
    cwd,
    encoding: "utf-8",
    maxBuffer: MAX_BUFFER,
    stdio: ["ignore", "pipe", "pipe"],
  });
  if (result.error) {
    throw new Error(`Failed to execute gh CLI: ${result.error.message}`);
  }
  if (result.status !== 0) {
    const detail = (result.stderr || result.stdout || "").trim() || `exit code ${result.status}`;
    throw new Error(`gh api failed for ${endpoint}: ${detail}`);
  }
  return result.stdout ?? "";
}

export function runSecurityAlertsCheck({
  repo = DEFAULT_REPO,
  verifyDependabotHistory = false,
  ghRunner = defaultGhRunner,
} = {}) {
  const parts = typeof repo === "string" ? repo.split("/") : [];
  if (!REPO_RE.test(repo) || parts.length !== 2 || parts[0] === "." || parts[0] === ".." || parts[1] === "." || parts[1] === "..") {
    throw new Error(`Invalid repository format: ${repo}`);
  }

  const codeRaw = ghRunner(`repos/${repo}/code-scanning/alerts?state=open&per_page=100`);
  const codeAlerts = parsePaginatedAlerts(codeRaw, "code-scanning");
  const codeScanning = classifyCodeScanningAlerts(codeAlerts);

  const depRaw = ghRunner(`repos/${repo}/dependabot/alerts?state=open&severity=high,critical&per_page=100`);
  const depAlerts = parsePaginatedAlerts(depRaw, "dependabot");
  const dependabot = classifyDependabotAlerts(depAlerts);

  let fixedDependabotCount = null;
  if (verifyDependabotHistory) {
    const fixedRaw = ghRunner(`repos/${repo}/dependabot/alerts?state=fixed&per_page=100`);
    const fixedAlerts = parsePaginatedAlerts(fixedRaw, "dependabot-history");
    fixedDependabotCount = fixedAlerts.length;
    if (fixedDependabotCount === 0) {
      throw new Error("Expected at least one historical fixed Dependabot alert to prove API read access, got 0.");
    }
  }

  const ok = codeScanning.blocking.length === 0 && dependabot.blocking.length === 0;
  return { ok, repo, codeScanning, dependabot, fixedDependabotCount };
}

function parseCliArgs(argv) {
  let repo = process.env.REPO || DEFAULT_REPO;
  let verifyDependabotHistory = false;
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--repo") {
      if (i + 1 >= argv.length) throw new Error("--repo requires an owner/repo value");
      repo = argv[++i];
    } else if (arg.startsWith("--repo=")) {
      repo = arg.slice("--repo=".length);
    } else if (arg === "--verify-dependabot-history") {
      verifyDependabotHistory = true;
    } else {
      throw new Error(`Unknown argument: ${arg}`);
    }
  }
  return { repo, verifyDependabotHistory };
}

function main() {
  const { repo, verifyDependabotHistory } = parseCliArgs(process.argv.slice(2));
  const result = runSecurityAlertsCheck({ repo, verifyDependabotHistory });

  const { codeScanning, dependabot, fixedDependabotCount } = result;
  console.log(
    `Open code scanning alerts: ${codeScanning.total} total, ${codeScanning.blocking.length} blocking, ${codeScanning.skipped.length} skipped.`
  );
  if (codeScanning.skipped.length > 0) {
    console.log("Skipped (not blocking):");
    for (const { alert, reason } of codeScanning.skipped) {
      console.log(`  ${describeCodeScanningAlert(alert)} - ${reason}`);
    }
  }
  if (codeScanning.blocking.length > 0) {
    for (const alert of codeScanning.blocking.slice(0, 20)) {
      console.error(`  ${describeCodeScanningAlert(alert)}`);
    }
    console.error("Publish blocked: resolve open CodeQL high/critical alerts in non-test files before releasing.");
  } else {
    console.log("Security gate: no blocking CodeQL high/critical alerts.");
  }

  console.log(`Open Dependabot high/critical alerts: ${dependabot.blocking.length}`);
  if (dependabot.blocking.length > 0) {
    for (const alert of dependabot.blocking.slice(0, 20)) {
      console.error(`  ${describeDependabotAlert(alert)}`);
    }
    console.error("Publish blocked: resolve open Dependabot high/critical alerts before releasing.");
  } else {
    console.log("Security gate: no open Dependabot high/critical alerts.");
  }

  if (fixedDependabotCount !== null) {
    console.log(`Historical fixed Dependabot alerts readable: ${fixedDependabotCount}`);
  }

  if (!result.ok) {
    process.exit(1);
  }
}

const isMain = process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1];
if (isMain) {
  try {
    main();
  } catch (err) {
    console.error(`Security gate error: ${err instanceof Error ? err.message : String(err)}`);
    process.exit(1);
  }
}
