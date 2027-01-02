import { basename } from "path";
import { cveVersionRules } from "../data/rules/cve-versions.js";

export interface LockedVersion {
  name: string;
  version: string;
  index: number;
  line: number;
}

const lockVersionRules = new Set([
  ...cveVersionRules.map(rule => rule.id),
  "VG1056",
  "VG1074",
]);

export function isLockVersionRule(id: string): boolean {
  return lockVersionRules.has(id);
}

export function lockfileName(filePath?: string): string | null {
  if (!filePath) return null;
  const name = basename(filePath.replace(/\\/g, "/"));
  return ["package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml"].includes(name) ? name : null;
}

interface Frame {
  array: boolean;
  path: string[];
  key: string | null;
  readingKey: boolean;
}

function isV1Path(path: string[], terminal: boolean): boolean {
  // dependencies -> package -> [dependencies -> package ...] -> [version | name]
  const n = terminal ? path.length - 1 : path.length;
  if (n < 2 || n % 2 !== 0) return false;
  for (let i = 0; i < n; i += 2) {
    if (path[i] !== "dependencies") return false;
  }
  return true;
}

function pnpmPackage(key: string): { name: string; version: string } | null {
  let k = key.trim();
  if ((k.startsWith("'") && k.endsWith("'")) || (k.startsWith('"') && k.endsWith('"'))) k = k.slice(1, -1);
  if (k.startsWith("/")) k = k.slice(1);

  // Scoped package names begin with @.
  const at = k.indexOf("@", k.startsWith("@") ? 1 : 0);
  if (at > 0) {
    const name = k.slice(0, at);
    const version = k.slice(at + 1).split("(")[0];
    if (/^v?\d/.test(version)) return { name, version: version.replace(/^v/, "") };
    return null;
  }

  // pnpm v5: /package/1.2.3 or /@scope/package/1.2.3_peer
  const slash = k.lastIndexOf("/");
  if (slash > 0) {
    const version = k.slice(slash + 1).split("(")[0].split("_")[0];
    if (/^v?\d/.test(version)) return { name: k.slice(0, slash), version: version.replace(/^v/, "") };
  }
  return null;
}

function npmAlias(version: string): { name: string; version: string } | null {
  if (!version.startsWith("npm:")) return null;
  return pnpmPackage(version.slice(4));
}

function parseNpm(text: string, add: (name: string, version: string, index: number) => void): boolean {
  let data: Record<string, unknown>;
  try { data = JSON.parse(text); } catch { return false; }
  if (!data || typeof data !== "object" || Array.isArray(data)) return false;

  const modern = Boolean(data.packages && typeof data.packages === "object" && !Array.isArray(data.packages));
  if (!modern && !(data.dependencies && typeof data.dependencies === "object" && !Array.isArray(data.dependencies))) return false;

  interface Entry {
    name: string;
    actualName?: string;
    version?: string;
    index: number;
  }
  const entries: Entry[] = [];
  const stack: (Frame & { entry?: Entry })[] = [];
  const tokens = /"(?:\\[\s\S]|[^"\\])*"|[{}\[\],:]|true|false|null|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?/g;
  let m: RegExpExecArray | null;

  while ((m = tokens.exec(text)) !== null) {
    const t = m[0];
    const parent = stack[stack.length - 1];

    if (t === "{" || t === "[") {
      const path = parent ? [...parent.path, parent.array ? "[]" : (parent.key ?? "")] : [];
      const frame: Frame & { entry?: Entry } = { array: t === "[", path, key: null, readingKey: t === "{" };
      if (!frame.array) {
        if (modern && path.length === 2 && path[0] === "packages") {
          const marker = path[1].lastIndexOf("node_modules/");
          if (marker === 0 || (marker > 0 && path[1][marker - 1] === "/")) {
            frame.entry = { name: path[1].slice(marker + "node_modules/".length), index: m.index };
            entries.push(frame.entry);
          }
        } else if (!modern && isV1Path(path, false)) {
          frame.entry = { name: path[path.length - 1], index: m.index };
          entries.push(frame.entry);
        }
      }
      stack.push(frame);
    } else if (t === "}" || t === "]") {
      stack.pop();
    } else if (t === ",") {
      if (parent && !parent.array) parent.readingKey = true;
    } else if (t.startsWith('"')) {
      const value = JSON.parse(t) as string;
      if (parent && !parent.array && parent.readingKey) {
        parent.key = value;
        parent.readingKey = false;
      } else if (parent?.entry) {
        if (parent.key === "version") {
          parent.entry.version = value;
          parent.entry.index = m.index;
        } else if (parent.key === "name") {
          parent.entry.actualName = value;
        }
      }
    }
  }

  for (const e of entries) {
    if (!e.version) continue;
    const alias = npmAlias(e.version);
    if (alias) add(alias.name, alias.version, e.index);
    else add(e.actualName || e.name, e.version.replace(/^v(?=\d)/, ""), e.index);
  }
  return true;
}

function yarnName(header: string): string | null {
  let first = header.trim().replace(/:$/, "");
  // Split on commas outside quotes is unnecessary: a descriptor itself has no comma.
  first = first.split(",")[0].trim().replace(/^["']|["']$/g, "");
  if (!first || first === "__metadata") return null;
  const at = first.indexOf("@", first.startsWith("@") ? 1 : 0);
  if (at <= 0) return null;
  const name = first.slice(0, at);
  const spec = first.slice(at + 1);
  if (spec.startsWith("npm:@") || (spec.startsWith("npm:") && spec.slice(4).indexOf("@") > 0)) {
    const target = spec.slice(4);
    const targetAt = target.indexOf("@", target.startsWith("@") ? 1 : 0);
    if (targetAt > 0) return target.slice(0, targetAt);
  }
  return name;
}

function parseTextLock(text: string, kind: string, add: (name: string, version: string, index: number) => void): boolean {
  const lines = text.split("\n");
  let offset = 0;
  let current: string | null = null;
  let section = "";
  let recognized = kind === "yarn.lock" ? /^#.*yarn lockfile|^__metadata:/m.test(text) : /^lockfileVersion\s*:|^packages\s*:/m.test(text);
  let childIndent = -1;

  for (const raw of lines) {
    const line = raw.replace(/\r$/, "");
    const trimmed = line.trim();
    if (trimmed && !trimmed.startsWith("#") && trimmed !== "---") {
      if (kind === "yarn.lock") {
        if (!/^\s/.test(line)) {
          current = trimmed.endsWith(":") ? yarnName(line) : null;
        } else if (current && /^ {1,2}\S/.test(line)) {
          const v = /^\s+version(?:\s+|:\s*)["']?([^"'\s]+)["']?\s*$/.exec(line);
          if (v) {
            add(current, v[1], offset + line.indexOf(trimmed));
            recognized = true;
            current = null;
          }
        }
      } else {
        if (!/^\s/.test(line)) {
          section = trimmed.replace(/:.*$/, "");
          childIndent = -1;
        } else if (section === "packages" || section === "snapshots") {
          const indent = line.length - line.trimStart().length;
          if (childIndent < 0) childIndent = indent;
          if (indent === childIndent) {
            let value = trimmed;
            if (value.endsWith("{}") || value.endsWith("{ }")) {
              value = value.slice(0, value.lastIndexOf("{")).trimEnd();
            }
            if (value.endsWith(":")) {
              const key = value.slice(0, -1).trimEnd();
              const pkg = pnpmPackage(key);
              if (pkg) add(pkg.name, pkg.version, offset + indent);
            }
          }
        }
      }
    }
    offset += raw.length + 1;
  }
  return recognized;
}

const cache = new Map<string, { kind: string; result: LockedVersion[] | null }>();

/** Return installed versions only. null means the content is not a recognized lockfile. */
export function parseLockedVersions(text: string, filePath: string): LockedVersion[] | null {
  const kind = lockfileName(filePath);
  if (!kind) return null;
  const cached = cache.get(text);
  if (cached && cached.kind === kind) return cached.result;

  const result: LockedVersion[] = [];
  const seen = new Set<string>();
  const newlines: number[] = [];
  for (let i = 0; i < text.length; i++) if (text.charCodeAt(i) === 10) newlines.push(i);
  const lineAt = (index: number): number => {
    let lo = 0, hi = newlines.length;
    while (lo < hi) {
      const mid = (lo + hi) >>> 1;
      if (newlines[mid] < index) lo = mid + 1;
      else hi = mid;
    }
    return lo + 1;
  };

  const add = (name: string, version: string, index: number) => {
    // Preserve separate installed copies, but deduplicate pnpm package/snapshot pairs.
    const pkg = kind === "pnpm-lock.yaml" ? name + "\0" + version : "";
    if (pkg) {
      if (seen.has(pkg)) return;
      seen.add(pkg);
    }
    result.push({ name, version, index, line: lineAt(index) });
  };

  const ok = kind === "package-lock.json" || kind === "npm-shrinkwrap.json"
    ? parseNpm(text.replace(/^\uFEFF/, ""), add)
    : parseTextLock(text, kind, add);

  // Keep indexes aligned when a UTF-8 BOM is present.
  if (text.charCodeAt(0) === 0xfeff && (kind === "package-lock.json" || kind === "npm-shrinkwrap.json")) {
    for (const item of result) {
      item.index++;
      item.line = lineAt(item.index);
    }
  }

  const parsed = ok ? result : null;
  if (cache.size >= 4) {
    const first = cache.keys().next().value;
    if (first !== undefined) cache.delete(first);
  }
  cache.set(text, { kind, result: parsed });
  return parsed;
}
