import { createRequire } from "node:module";
import { execFileSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import {
  chmodSync, realpathSync, existsSync, mkdirSync, readFileSync, renameSync,
  statSync, unlinkSync, writeFileSync, lstatSync,
} from "node:fs";
import { homedir } from "node:os";
import { basename, dirname, isAbsolute, join, relative, resolve, posix, win32 } from "node:path";
import { calculateScore } from "./scoring.js";
import { redactSecrets } from "../server/types.js";
import { findProjectRoot } from "./project-root.js";
import { runWithCapture, type SyncContext } from "./sync-capture.js";

const require = createRequire(import.meta.url);
const pkg = require("../../package.json") as { version: string };
const ENDPOINT = "https://www.guardvibe.dev/api/account/reports";
const TIMEOUT_MS = 3000;

type Obj = Record<string, any>;
const isObj = (v: unknown): v is Obj => Boolean(v) && typeof v === "object" && !Array.isArray(v);

export interface SyncCredential {
  key: string;
  source: "GUARDVIBE_API_KEY" | "GUARDVIBE_TOKEN" | "config";
  project?: string;
}

export function syncConfigPath(): string {
  const home = process.env.HOME || homedir();
  let base: string;
  if (process.env.XDG_CONFIG_HOME && isAbsolute(process.env.XDG_CONFIG_HOME)) {
    base = process.env.XDG_CONFIG_HOME;
  } else if (process.platform === "win32") {
    base = process.env.APPDATA || join(process.env.HOME || homedir(), "AppData", "Roaming");
  } else if (process.platform === "darwin") {
    base = join(home, "Library", "Application Support");
  } else {
    base = join(home, ".config");
  }
  return join(base, "guardvibe", "sync.json");
}

export function savedCredential(): SyncCredential | null {
  try {
    const path = syncConfigPath();
    const stat = lstatSync(path);
    if (!stat.isFile() || stat.size > 16384) return null;
    const data = JSON.parse(readFileSync(path, "utf8"));
    if (!isObj(data) || typeof data.apiKey !== "string" || !data.apiKey.trim()) return null;
    return {
      key: data.apiKey.trim(),
      source: "config",
      ...(typeof data.project === "string" && data.project.trim() ? { project: data.project.trim() } : {}),
    };
  } catch {
    return null;
  }
}

export function resolveCredential(): SyncCredential | null {
  const apiKey = process.env.GUARDVIBE_API_KEY?.trim();
  if (apiKey) return { key: apiKey, source: "GUARDVIBE_API_KEY" };
  const token = process.env.GUARDVIBE_TOKEN?.trim();
  if (token) return { key: token, source: "GUARDVIBE_TOKEN" };
  return savedCredential();
}

export function validKeyFormat(key: string): boolean {
  return /^[A-Za-z0-9._~+/=-]{12,4096}$/.test(key);
}

export function maskKey(key: string): string {
  return "****" + key.slice(-4);
}

export function saveCredential(key: string, project?: string): string {
  const path = syncConfigPath();
  const dir = dirname(path);
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  if (lstatSync(dir).isSymbolicLink()) throw new Error("Invalid configuration directory");
  if (process.platform !== "win32") chmodSync(dir, 0o700);
  const temp = join(dir, ".sync-" + randomUUID() + ".tmp");
  try {
    writeFileSync(temp, JSON.stringify({ apiKey: key, ...(project ? { project } : {}) }, null, 2) + "\n", {
      mode: 0o600,
      flag: "wx",
    });
    if (process.platform !== "win32") chmodSync(temp, 0o600);
    renameSync(temp, path);
  } finally {
    try { if (existsSync(temp)) unlinkSync(temp); } catch { /* ignore */ }
  }
  return path;
}

export function removeCredential(): boolean {
  const path = syncConfigPath();
  try {
    lstatSync(path);
    unlinkSync(path);
    return true;
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return false;
    throw error;
  }
}

export interface SyncFinding {
  rule_id: string;
  rule_name: string;
  severity: "critical" | "high" | "medium" | "low" | "info";
  file_path: string;
  line: number | null;
  owasp: string | null;
}

function text(...values: unknown[]): string | null {
  for (const v of values) {
    if (typeof v === "string" && v.trim()) return v.trim();
  }
  return null;
}

function absoluteLike(value: string): boolean {
  return value.startsWith("/") || value.startsWith("\\\\") || /^[A-Za-z]:[\\\\/]/.test(value);
}

export function relativeSyncPath(value: unknown, root: string, fallback = "(unknown)"): string {
  let file = text(value);
  if (!file) return fallback;
  if (file.startsWith("file://")) {
    try { file = decodeURIComponent(new URL(file).pathname); } catch { return fallback; }
    if (/^\/[A-Za-z]:/.test(file)) file = file.slice(1);
  }
  file = file.replace(/\\/g, "/");
  const normalizedRoot = root.replace(/\\/g, "/");
  let rel: string;
  if (absoluteLike(file)) {
    const windows = /^[A-Za-z]:/.test(normalizedRoot);
    rel = windows ? win32.relative(normalizedRoot, file) : posix.relative(normalizedRoot, file);
    rel = rel.replace(/\\/g, "/");
    if (!rel || rel === ".." || rel.startsWith("../") || absoluteLike(rel)) {
      return posix.basename(file) || fallback;
    }
  } else {
    rel = posix.normalize(file);
    if (rel === ".." || rel.startsWith("../")) return posix.basename(file) || fallback;
  }
  return (rel === "." ? fallback : rel).slice(0, 500);
}

function severity(value: unknown): SyncFinding["severity"] {
  const v = typeof value === "string" ? value.toLowerCase() : "";
  if (v === "critical" || v === "high" || v === "medium" || v === "low" || v === "info") return v;
  if (v === "error") return "high";
  if (v === "warning") return "medium";
  return "info";
}

function lineOf(value: unknown): number | null {
  return typeof value === "number" && Number.isInteger(value) && value > 0 ? value : null;
}

function slug(value: string): string {
  return value.toLowerCase().replace(/[^a-z0-9._-]+/g, "-").replace(/^[^a-z0-9]+/, "").slice(0, 120) || "default";
}

function localGit(cwd: string, args: string[]): string | null {
  try {
    const value = execFileSync("git", ["-C", cwd, ...args], {
      encoding: "utf8",
      timeout: 1000,
      maxBuffer: 64 * 1024,
      stdio: ["ignore", "pipe", "ignore"],
      env: { ...process.env, GIT_TERMINAL_PROMPT: "0" },
    }).trim();
    return value || null;
  } catch {
    return null;
  }
}

function repoName(remote: string | null | undefined): string | null {
  if (!remote) return null;
  const value = remote.trim().replace(/\\/g, "/").replace(/\/+$/, "");
  const last = value.split(/[\/:]/).pop() || "";
  const name = last.replace(/\.git$/i, "");
  return name || null;
}

function gitInfo(start: string): { commit: string | null; branch: string | null; repo: string | null; root: string | null } {
  const env = process.env;
  const ciCommit = text(
    env.GITHUB_ACTIONS === "true" || env.GITHUB_SHA ? env.GITHUB_SHA : undefined,
    env.CI_COMMIT_SHA,
    env.BUILD_SOURCEVERSION,
    env.CIRCLE_SHA1,
    env.BITBUCKET_COMMIT,
    env.CI_COMMIT,
    env.VERCEL_GIT_COMMIT_SHA,
    env.TRAVIS_COMMIT,
    env.DRONE_COMMIT_SHA,
    env.BUILDKITE_COMMIT,
    env.GIT_COMMIT,
  );
  const ciBranch = text(
    env.GITHUB_HEAD_REF,
    env.GITHUB_REF_NAME,
    env.CI_MERGE_REQUEST_SOURCE_BRANCH_NAME,
    env.CI_COMMIT_REF_NAME,
    env.CI_COMMIT_BRANCH,
    env.BUILD_SOURCEBRANCH ? env.BUILD_SOURCEBRANCH.replace(/^refs\/(heads|tags)\//, "") : undefined,
    env.CIRCLE_BRANCH,
    env.BITBUCKET_BRANCH,
    env.VERCEL_GIT_COMMIT_REF,
    env.TRAVIS_BRANCH,
    env.DRONE_BRANCH,
    env.BUILDKITE_BRANCH,
    env.GIT_BRANCH ? env.GIT_BRANCH.replace(/^origin\//, "") : undefined,
  );
  const ciRepo = repoName(text(
    env.GITHUB_REPOSITORY,
    env.CI_PROJECT_PATH,
    env.CI_PROJECT_NAME,
    env.VERCEL_GIT_REPO_SLUG,
    env.BITBUCKET_REPO_SLUG,
    env.CIRCLE_PROJECT_REPONAME,
  ));

  const root = localGit(start, ["rev-parse", "--show-toplevel"]);
  const localCommit = root && !ciCommit ? localGit(start, ["rev-parse", "--short=7", "HEAD"]) : null;
  const localBranch = root && !ciBranch ? localGit(start, ["symbolic-ref", "--quiet", "--short", "HEAD"]) : null;
  const localRepo = root ? repoName(localGit(start, ["config", "--get", "remote.origin.url"])) : null;
  const commit = ciCommit || localCommit;
  return {
    commit: commit ? commit.slice(0, 7) : null,
    branch: ciBranch || (localBranch === "HEAD" ? null : localBranch),
    repo: localRepo || ciRepo,
    root,
  };
}
export interface SyncTarget {
  path: string;
  project?: string;
  tags?: string[];
  fallbackFile?: string;
}

function extract(data: Obj, root: string, target: SyncTarget, tag: string): SyncFinding[] {
  const out: SyncFinding[] = [];
  const seen = new Set<string>();

  const add = (raw: unknown, inheritedFile?: unknown) => {
    if (!isObj(raw) || out.length >= 2000) return;
    const ruleObj = isObj(raw.rule) ? raw.rule : {};
    const sink = isObj(raw.sink) ? raw.sink : {};
    const secret = text(raw.provider);
    let id = text(raw.id, raw.ruleId, raw.rule_id, ruleObj.id);
    if (!id && secret) id = "SECRET:" + secret;
    if (!id && text(sink.type)) id = "TAINT:" + text(sink.type);
    if (!id) id = text(raw.category, raw.type, raw.area) || tag.toUpperCase();

    const name = text(raw.name, raw.ruleName, raw.title, ruleObj.name, raw.category, raw.area, secret,
      tag === "types" ? redactSecrets(text(raw.description) || id) : null) || id;
    const fileValue =
      text(raw.file, raw.filePath, raw.file_path, raw.path, sink.file, inheritedFile) ||
      target.fallbackFile ||
      (tag === "scan-hallucinated" || tag.includes("dependencies") ? "package.json" : undefined);
    const line = lineOf(raw.line) ?? lineOf(sink.line);
    const item: SyncFinding = {
      rule_id: id.slice(0, 120),
      rule_name: name.slice(0, 200),
      severity: severity(raw.severity ?? ruleObj.severity ?? raw.risk),
      file_path: relativeSyncPath(fileValue, root, target.fallbackFile ? relativeSyncPath(target.fallbackFile, root) : "(unknown)"),
      line,
      owasp: text(raw.owasp, ruleObj.owasp)?.slice(0, 120) ?? null,
    };
    const key = item.rule_id + "\0" + item.file_path + "\0" + String(item.line);
    if (seen.has(key)) return;
    seen.add(key);
    out.push(item);
  };
  const addAll = (items: unknown, inherited?: unknown) => {
    if (Array.isArray(items)) for (const item of items) add(item, inherited);
  };

  if (Array.isArray(data.runs)) {
    for (const run of data.runs) {
      if (!isObj(run)) continue;
      const rules = run.tool?.driver?.rules;
      for (const r of Array.isArray(run.results) ? run.results : []) {
        if (!isObj(r)) continue;
        const desc = Array.isArray(rules) ? rules.find((x: Obj) => x?.id === r.ruleId) : undefined;
        const loc = r.locations?.[0]?.physicalLocation;
        let uri = loc?.artifactLocation?.uri;
        if (typeof uri === "string" && !absoluteLike(uri)) {
          try { uri = decodeURIComponent(uri); } catch { /* keep original */ }
        }
        add({
          id: r.ruleId,
          name: desc?.name ?? r.ruleId,
          severity: r.properties?.severity ?? r.level,
          file: uri,
          line: loc?.region?.startLine,
          owasp: Array.isArray(desc?.properties?.tags) ? desc.properties.tags[0] : undefined,
        });
      }
    }
    return out;
  }

  addAll(data.findings);
  if (Array.isArray(data.sections)) {
    for (const section of data.sections) if (isObj(section)) addAll(section.sectionFindings);
  }
  if (Array.isArray(data.issues)) {
    for (const issue of data.issues) {
      if (!isObj(issue)) continue;
      if (Array.isArray(issue.files) && issue.files.length) {
        for (const f of issue.files) {
          if (typeof f === "string") add(issue, f);
          else if (isObj(f)) add({ ...issue, line: f.line }, text(f.file, f.path, f.filePath));
        }
      } else add(issue);
    }
  }
  addAll(data.crossFileFindings);
  if (Array.isArray(data.perFileFindings)) {
    for (const group of data.perFileFindings) if (isObj(group)) addAll(group.findings, group.file);
  }
  if (Array.isArray(data.packages)) {
    for (const p of data.packages) {
      if (!isObj(p) || !Array.isArray(p.vulnerabilities)) continue;
      for (const v of p.vulnerabilities) {
        if (!isObj(v)) continue;
        add({
          id: text(v.id) || "DEPENDENCY",
          name: "Vulnerable dependency: " + (text(p.name, p.package) || "package"),
          severity: v.severity,
          file: text(p.file, p.manifest, p.manifestPath) || target.fallbackFile || "package.json",
        });
      }
    }
  }
  if (Array.isArray(data.unprotectedList)) {
    for (const route of data.unprotectedList) {
      if (!isObj(route)) continue;
      add({ id: "AUTH:unprotected-route", name: "Unprotected route", severity: "medium", file: route.filePath });
    }
  }
  if (Array.isArray(data.sensitiveAreas)) {
    for (const area of data.sensitiveAreas) {
      if (!isObj(area)) continue;
      const files = Array.isArray(area.files) && area.files.length ? area.files : [undefined];
      for (const f of files) add({ id: "POSTURE:" + (text(area.name) || "area"), name: area.name, severity: area.risk, file: f });
    }
  }
  if (tag === "check-command" && data.risk && data.risk !== "none") {
    add({ id: "COMMAND:" + (text(data.category) || "check"), name: "Command safety check", severity: data.risk, file: "(command)" });
  }
  if (!Array.isArray(data.findings) && isObj(data.controls)) {
    for (const controls of Object.values(data.controls)) addAll(controls);
  }
  return out;
}

export function buildSyncPayload(data: unknown, target: SyncTarget, credential?: SyncCredential | null, tag = "primary"): Obj {
  let root = resolve(target.path || ".");
  let fallbackFile = target.fallbackFile;
  let singleFile = false;
  try { singleFile = statSync(root).isFile(); } catch { /* use directory */ }
  if (singleFile) {
    fallbackFile ||= root;
    root = findProjectRoot(root);
  }
  const obj: Obj = isObj(data) ? data : {};
  const findings = extract(obj, root, { ...target, fallbackFile }, tag);
  const git = gitInfo(root);
  if (git.root) {
    try {
      const projectRoot = realpathSync(git.root);
      const actual = realpathSync(root);
      const prefix = relative(projectRoot, actual).replace(/\\/g, "/");
      if (prefix && prefix !== ".." && !prefix.startsWith("../") && !isAbsolute(prefix)) {
        for (const f of findings) {
          // Absolute paths were already converted relative to the scan root.
          if (!["(unknown)", "(inline)", "(command)"].includes(f.file_path)) {
            f.file_path = posix.join(prefix, f.file_path).slice(0, 500);
          }
        }
      }
    } catch { /* Keep paths relative to the scan root. */ }
  }
  const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of findings) counts[f.severity]++;

  const summary = isObj(obj.summary) ? obj.summary : {};
  const metadata = isObj(obj.metadata) ? obj.metadata : {};
  const coverage = isObj(obj.coverage) ? obj.coverage : {};
  const filesScanned = [metadata.filesScanned, obj.filesScanned, coverage.filesScanned, summary.filesScanned, summary.files, summary.changedFiles]
    .find((v): v is number => typeof v === "number" && Number.isFinite(v) && v >= 0) ?? (singleFile ? 1 : 0);

  const originalScore = [obj.score, summary.score, summary.complianceScore]
    .find((v): v is number => typeof v === "number" && Number.isFinite(v));
  const score = Math.round(Math.max(0, Math.min(100,
    originalScore ?? calculateScore(counts.critical, counts.high, counts.medium, Math.max(1, filesScanned)))));

  const project = text(target.project, process.env.GUARDVIBE_PROJECT, credential?.project, git.repo, git.root ? basename(git.root) : undefined, basename(root)) || "default";
  return {
    project_slug: slug(project),
    project_name: project.slice(0, 160),
    commit_sha: git.commit,
    branch: git.branch?.slice(0, 120) ?? null,
    scanner_version: pkg.version,
    source: process.env.GITHUB_ACTIONS === "true" ? "github-actions" : "cli",
    score,
    files_scanned: Math.floor(filesScanned),
    counts: { ...counts, total: findings.length },
    findings,
  };
}

let pausedUntil = 0;

export async function sendSyncPayload(payload: Obj, key: string): Promise<void> {
  const controller = new AbortController();
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    if (Date.now() < pausedUntil) return;
    let body = JSON.stringify(payload);
    while (Buffer.byteLength(body) > 4 * 1024 * 1024 && payload.findings.length > 0) {
      payload.findings = payload.findings.slice(0, Math.floor(payload.findings.length / 2));
      body = JSON.stringify(payload);
    }
    const timeout = new Promise<never>((_, reject) => {
      timer = setTimeout(() => {
        controller.abort();
        reject(new Error("timeout"));
      }, TIMEOUT_MS);
    });
    const request = (async () => {
      const response = await fetch(ENDPOINT, {
        method: "POST",
        headers: {
          "Authorization": "Bearer " + key,
          "Content-Type": "application/json",
        },
        body,
        redirect: "error",
        signal: controller.signal,
      });
      try { await response.body?.cancel(); } catch { /* ignore */ }
      if (!response.ok) throw new Error("HTTP " + response.status);
    })();
    await Promise.race([request, timeout]);
  } catch {
    pausedUntil = Date.now() + 15000;
    console.error("[guardvibe] Dashboard sync failed; local scan results are unchanged.");
  } finally {
    if (timer) clearTimeout(timer);
  }
}

export async function withDashboardSync<T>(target: SyncTarget, fn: () => T | Promise<T>, disabled = false): Promise<T> {
  if (disabled || process.env.GUARDVIBE_NO_UPLOAD === "1") return fn();
  let credential: SyncCredential | null = null;
  try { credential = resolveCredential(); } catch { /* treat as disabled */ }
  if (!credential) return fn();

  const ctx: SyncContext = { reports: [] };
  let flushed = false;
  ctx.flush = async () => {
    if (flushed) return;
    flushed = true;
    try {
      const reports = target.tags
        ? ctx.reports.filter(r => target.tags!.includes(r.tag))
        : ctx.reports;
      const selected = reports[reports.length - 1];
      if (!selected || !credential) return;
      if (isObj(selected.data) && selected.data.error) return;
      const payload = buildSyncPayload(selected.data, target, credential, selected.tag);
      await sendSyncPayload(payload, credential.key);
    } catch {
      console.error("[guardvibe] Dashboard sync failed; local scan results are unchanged.");
    }
  };

  return await runWithCapture(ctx, async () => {
    const result = await fn();
    await ctx.flush!();
    return result;
  });
}
