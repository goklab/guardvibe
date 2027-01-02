import { isCapturing, captureSync } from "../utils/sync-capture.js";
/**
 * Auth Coverage Map — enumerates Next.js App Router routes, parses middleware
 * matchers, detects auth guards, and produces a coverage report.
 */

import { isIntentionallyPublicRoute } from "../utils/public-routes.js";

export interface RouteInfo {
  urlPath: string;
  filePath: string;
  method: string; // GET, POST, PUT, DELETE, PATCH, PAGE, LAYOUT
  hasAuthGuard: boolean;
  middlewareCovered: boolean;
  protectionSource: "auth-guard" | "middleware" | "layout" | "none";
}

export interface FileEntry {
  path: string;
  content: string;
}

// HTTP methods exported by Next.js route handlers
const HTTP_METHODS = ["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"];

/**
 * Convert a file path to a URL path by stripping app dir prefix,
 * route groups, and file name.
 */
export function filePathToUrlPath(filePath: string): string {
  // Strip everything up to and including the Next.js app directory.
  // Covers: app/..., src/app/..., apps/<workspace>/app/..., apps/<workspace>/src/app/...,
  // packages/<name>/app/... — common monorepo (Turborepo/pnpm) layouts where the
  // route file lives under a workspace prefix that is not part of the URL.
  let p = filePath.replace(/^.*?\/(?:src\/)?app\//, "");
  // Fallback for simple non-monorepo paths.
  p = p.replace(/^src\/app\//, "").replace(/^app\//, "");

  // Remove file name (route.ts, page.tsx, layout.tsx). The app root's own
  // page.tsx has no leading slash left once app/ is stripped, hence (?:^|\/).
  p = p.replace(/(?:^|\/)(route|page|layout)\.(ts|tsx|js|jsx)$/, "");

  // Remove route groups: (groupName)
  p = p.replace(/\([^)]+\)\/?/g, "");

  // Ensure leading slash
  if (!p.startsWith("/")) p = "/" + p;

  // Remove trailing slash (except root)
  if (p.length > 1 && p.endsWith("/")) p = p.slice(0, -1);

  return p;
}

/**
 * Extract exported HTTP method handlers from route file content.
 */
function extractMethods(content: string): string[] {
  const methods: string[] = [];
  for (const method of HTTP_METHODS) {
    const pattern = new RegExp(`export\\s+(?:async\\s+)?function\\s+${method}\\b`);
    if (pattern.test(content)) methods.push(method);
  }
  return methods;
}

/**
 * Enumerate all routes from a set of app directory files.
 */
export function enumerateRoutes(files: FileEntry[]): RouteInfo[] {
  const routes: RouteInfo[] = [];

  for (const file of files) {
    const isRoute = /\/(route)\.(ts|tsx|js|jsx)$/.test(file.path);
    const isPage = /\/(page)\.(ts|tsx|js|jsx)$/.test(file.path);

    if (!isRoute && !isPage) continue;

    const urlPath = filePathToUrlPath(file.path);

    if (isRoute) {
      const methods = extractMethods(file.content);
      for (const method of methods) {
        routes.push({
          urlPath,
          filePath: file.path,
          method,
          hasAuthGuard: false,
          middlewareCovered: false,
          protectionSource: "none",
        });
      }
    } else if (isPage) {
      routes.push({
        urlPath,
        filePath: file.path,
        method: "PAGE",
        hasAuthGuard: false,
        middlewareCovered: false,
        protectionSource: "none",
      });
    }
  }

  return routes;
}

// --- Middleware / Proxy Discovery ---

/**
 * The project's Next.js middleware entry: middleware.(ts|js), or proxy.(ts|js)
 * since Next.js 16 renamed it. The file only counts where Next.js loads it —
 * beside the app/ directory it serves (root, src/, or a monorepo workspace) —
 * because "proxy.ts" is also a common name for unrelated HTTP-proxy helpers.
 * Falls back to the historical loose match on any *middleware.(ts|js).
 */
export function findMiddlewareFile<T extends { path: string }>(files: T[]): T | undefined {
  const norm = (p: string) => p.replace(/\\/g, "/");
  const paths = files.map(f => norm(f.path));
  const servesAppDir = (dir: string) => {
    const prefix = dir ? `${dir}/app/` : "app/";
    return paths.some(p => p.startsWith(prefix));
  };
  const entry = files.find(f => {
    const p = norm(f.path);
    const m = /^(.*?)\/?(?:middleware|proxy)\.(?:ts|js)$/.exec(p);
    if (!m) return false;
    const name = p.slice(p.lastIndexOf("/") + 1);
    if (!/^(?:middleware|proxy)\.(?:ts|js)$/.test(name)) return false;
    return servesAppDir(m[1]);
  });
  return entry ?? files.find(f => /middleware\.(ts|js)$/.test(norm(f.path)));
}

// --- Middleware Matcher Parsing ---

/**
 * Parse Next.js middleware config.matcher from middleware file content.
 * Returns array of matcher patterns.
 */
function stripComments(content: string): string {
  return content
    .replace(/\\n/g, "\n").replace(/\\t/g, "\t")
    .replace(/\/\*[\s\S]*?\*\//g, "")
    .replace(/\/\/.*$/gm, "");
}

/** Inner text of the array starting at `[` at `openIdx`, scanning string-aware so
 *  a `]` inside a string literal (e.g. the catch-all `[^?]`) doesn't end it early. */
function bracketInner(s: string, openIdx: number): string | null {
  let depth = 0;
  for (let i = openIdx; i < s.length; i++) {
    const ch = s[i];
    if (ch === '"' || ch === "'" || ch === "`") {
      const q = ch; i++;
      while (i < s.length && s[i] !== q) { if (s[i] === "\\") i++; i++; }
    } else if (ch === "[") {
      depth++;
    } else if (ch === "]") {
      depth--;
      if (depth === 0) return s.slice(openIdx + 1, i);
    }
  }
  return null;
}

/** A matcher written in JS source escapes regex backslashes (`\\.`); collapse one
 *  level so the extracted pattern is a usable regex (`\.`). */
function unescapeMatcher(s: string): string {
  return s.replace(/\\\\/g, "\\");
}

const QUOTES = new Set(["'", '"', "`"]);

function isQuote(ch: string | undefined): boolean {
  return ch !== undefined && QUOTES.has(ch);
}

/** JS line terminators, which `.` does not match. */
function isLineTerminator(ch: string | undefined): boolean {
  return ch === "\n" || ch === "\r" || ch === "\u2028" || ch === "\u2029";
}

/**
 * Linear-time equivalent of /(["'`])((?:\\.|(?!\1)[\s\S])*?)\1/ (and of the
 * `.`-based variant used for the string matcher form when `singleLine` is set).
 * Finds the literal opening at `open` (s[open] is a quote) and returns the index
 * of its closing quote, or -1 if the literal never closes.
 *
 * The regex prefers the `\\.` branch, so a backslash consumes the next
 * character (including a quote) whenever that still lets the literal close. Only
 * when no later closing quote exists does it fall back to letting a backslash be
 * a plain character so that an escaped quote right after it can close the literal
 * (e.g. `"\\"`). Same-quote characters therefore decide the result as follows:
 *  - a quote preceded by an even backslash run closes the literal;
 *  - a quote preceded by an odd run is escaped, but may close the literal if no
 *    even-run quote of the same kind follows before the literal becomes impossible:
 *    the lazy `*?` form takes the first such escaped quote, the greedy `*` form of
 *    the string matcher takes the last one (`greedy`).
 * Every character is visited a constant number of times.
 */
function findClosingQuote(s: string, open: number, singleLine: boolean, greedy = false): number {
  const q = s[open];
  let escapedCandidate = -1;
  let i = open + 1;
  while (i < s.length) {
    const ch = s[i];
    if (singleLine && isLineTerminator(ch)) return escapedCandidate;
    if (ch === "\\") {
      let j = i;
      while (j < s.length && s[j] === "\\") j++;
      const run = j - i;
      if (j >= s.length) return escapedCandidate;
      if (singleLine && isLineTerminator(s[j])) {
        // `\\` + line terminator: the pair branch cannot take it, `.` stops there.
        return escapedCandidate;
      }
      if (s[j] === q) {
        if (run % 2 === 0) return j;
        if (greedy || escapedCandidate === -1) escapedCandidate = j;
        i = j + 1;
        continue;
      }
      i = j + 1;
      continue;
    }
    if (ch === q) return i;
    i++;
  }
  return escapedCandidate;
}

/** Every quoted string literal inside a region (handles `]`, `,`, escapes within). */
function extractStringLiterals(region: string): string[] {
  const out: string[] = [];
  let i = 0;
  while (i < region.length) {
    if (!isQuote(region[i])) { i++; continue; }
    const close = findClosingQuote(region, i, false);
    if (close === -1) { i++; continue; }
    out.push(unescapeMatcher(region.slice(i + 1, close)));
    i = close + 1;
  }
  return out;
}

/** Leftmost /matcher\s*:\s*(quote)(...)\1/ match, like the former regex, in linear time. */
function matchStringMatcher(s: string): string | null {
  const isWs = (ch: string | undefined) => ch !== undefined && /\s/.test(ch);
  let from = 0;
  for (;;) {
    const at = s.indexOf("matcher", from);
    if (at === -1) return null;
    from = at + 1;
    let i = at + "matcher".length;
    while (isWs(s[i])) i++;
    if (s[i] !== ":") continue;
    i++;
    while (isWs(s[i])) i++;
    if (!isQuote(s[i])) continue;
    const close = findClosingQuote(s, i, true, true);
    if (close !== -1) return unescapeMatcher(s.slice(i + 1, close));
  }
}

export function parseMiddlewareMatchers(content: string): string[] {
  const normalized = stripComments(content);

  // Array form: matcher: [ ... ] — bound the array string-aware so a catch-all
  // pattern containing `]`/`,` (e.g. Clerk's `[^?]`) isn't truncated.
  const arrM = /matcher\s*:\s*\[/.exec(normalized);
  if (arrM) {
    const openIdx = normalized.indexOf("[", arrM.index);
    const inner = bracketInner(normalized, openIdx);
    if (inner !== null) {
      const lits = extractStringLiterals(inner);
      if (lits.length) return lits;
    }
  }

  // String form: matcher: "..."
  const strM = matchStringMatcher(normalized);
  if (strM !== null) return [strM];

  return [];
}

/**
 * Clerk-style protect lists: `createRouteMatcher([...])`. When present these are the
 * precise routes the middleware enforces auth on — more accurate than config.matcher
 * (which only says where the middleware *runs*), so a sensitive route outside the
 * protect list is correctly still reported as unprotected.
 */
export function parseProtectedRouteMatchers(content: string): string[] {
  const normalized = stripComments(content);
  const out: string[] = [];
  const callRe = /createRouteMatcher\s*\(\s*\[/g;
  let m: RegExpExecArray | null;
  while ((m = callRe.exec(normalized)) !== null) {
    const openIdx = normalized.indexOf("[", m.index);
    const inner = bracketInner(normalized, openIdx);
    if (inner !== null) out.push(...extractStringLiterals(inner));
  }
  return out;
}

/**
 * Convert a Next.js matcher to a regex. Path-style matchers (`/x/:id`, `/y/:path*`)
 * get token conversion; regex-style matchers (Clerk catch-all, `(.*)`, char classes)
 * are used raw. Tries the likely form first, falls back to the other, and NEVER throws
 * on a malformed pattern (returns null, which callers skip).
 */
const MAX_MATCHER_LENGTH = 256;
const NESTED_QUANTIFIER_RE = /\([^)+*]*[+*][^)]*\)[+*{]|(?:[+*]|\{\d+,\d*\})\s*(?:[+*]|\{\d+,\d*\})/;

function matcherToRegex(pattern: string): RegExp | null {
  if (pattern.length > MAX_MATCHER_LENGTH) return null;
  if (NESTED_QUANTIFIER_RE.test(pattern)) return null;
  const pathConvert = (p: string) => p.replace(/\/:[\w]+\*/g, "(?:/.*)?").replace(/:[\w]+/g, "[^/]+");
  const looksRegex = /[(|]|\.\*|\\[dwsDWS]|\[\^?/.test(pattern);
  const candidates = looksRegex ? [pattern, pathConvert(pattern)] : [pathConvert(pattern), pattern];
  for (const c of candidates) {
    if (c.length > MAX_MATCHER_LENGTH * 2 || NESTED_QUANTIFIER_RE.test(c)) continue;
    try { return new RegExp("^" + c + "$"); } catch { /* try next form */ }
  }
  return null;
}

/**
 * Check if a route URL path matches any of the middleware matchers.
 * Empty matchers = middleware covers all routes.
 */
export function routeMatchesMatcher(urlPath: string, matchers: string[]): boolean {
  if (matchers.length === 0) return true;
  for (const pattern of matchers) {
    const regex = matcherToRegex(pattern);
    if (regex && regex.test(urlPath)) return true;
  }
  return false;
}

// --- Auth Guard Detection ---

/**
 * Detect if code contains an auth guard pattern (naming-agnostic).
 * Reuses the same heuristics as check-code.ts.
 */
function escapeRegExp(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

/**
 * Build an anchored regex for an authExceptions path from .guardviberc.
 * Dynamic segments ([slug]) become [^/]+; every other character is matched
 * literally, so regex metacharacters in the configured path (dots, plus signs,
 * parentheses, backslashes, ...) cannot change what the pattern matches or make it invalid.
 */
export function authExceptionToRegex(path: string): RegExp {
  const source = path
    .split(/(\[[\w]+\])/)
    .map(part => (/^\[[\w]+\]$/.test(part) ? "[^/]+" : escapeRegExp(part)))
    .join("");
  return new RegExp("^" + source + "$");
}

/** Matches calls to project-specific guards listed in .guardviberc `authFunctions`. */
export function customAuthGuardPattern(authFunctions?: string[]): RegExp | null {
  const names = (authFunctions ?? []).map(n => n.trim()).filter(n => /^[A-Za-z_$][\w$]*$/.test(n));
  return names.length ? new RegExp(`\\b(?:${names.map(escapeRegExp).join("|")})\\s*\\(`) : null;
}

function hasAuthGuard(code: string, custom?: RegExp | null): boolean {
  if (custom && custom.test(code)) return true;
  // Auth library calls
  if (/(?:getServerSession|getSession|getToken|auth|currentUser|getAuth)\s*\(/.test(code)) return true;
  // Clerk, NextAuth, Supabase auth patterns
  if (/(?:clerkClient|useAuth|useUser|createServerClient)/.test(code)) return true;
  // Session/token checks
  if (/(?:session|token|user)\s*(?:&&|!==?\s*null|\?\.)/.test(code)) return true;
  // 401/403 responses indicating auth enforcement
  if (/(?:status:\s*(?:401|403)|new\s+Response\s*\([^)]*(?:401|403)|Unauthorized|Forbidden)/.test(code)) return true;
  if (/await\s+[\w.]{0,120}(?:auth|session|permission|guard|verify|protect)\w{0,40}\s*\(/i.test(code)) return true;
  return false;
}

// --- Coverage Report ---

export interface AuthCoverageReport {
  totalRoutes: number;
  protectedRoutes: number;
  unprotectedRoutes: number;
  middlewareCoveragePercent: number;
  routes: RouteInfo[];
  unprotectedList: RouteInfo[];
}

/**
 * Analyze auth coverage across all route files.
 */
export function analyzeAuthCoverage(routeFiles: FileEntry[], middlewareContent: string, layoutFiles?: FileEntry[], authExceptions?: Array<{ path: string; reason: string }>, authFunctions?: string[]): AuthCoverageReport {
  const customGuard = customAuthGuardPattern(authFunctions);
  const routes = enumerateRoutes(routeFiles);
  const hasMiddleware = middlewareContent.length > 0;
  // Default-lenient: a middleware with a matcher counts as protection — EXCEPT when it
  // is recognizably a non-auth middleware (i18n / analytics) with no auth signal, which
  // must not mark routes protected (that would hide genuinely unprotected routes).
  const hasAuthSignal =
    hasAuthGuard(middlewareContent) ||
    /\b(?:clerkMiddleware|authMiddleware|withAuth|createRouteMatcher|NextAuth|auth0|betterAuth|supabaseMiddleware|updateSession|createServerClient|getToken)\b/.test(middlewareContent) ||
    /auth\s*\.\s*protect\s*\(/.test(middlewareContent);
  const isNonAuthMiddleware = /\b(?:next-intl|createI18nMiddleware|next-international|paraglide|@vercel\/analytics|posthog)\b/.test(middlewareContent)
    || /from\s+["']next-intl\/middleware["']/.test(middlewareContent);
  const middlewareCountsAsAuth = hasMiddleware && (hasAuthSignal || !isNonAuthMiddleware);
  // Prefer the precise Clerk protect list; fall back to where the (auth) middleware runs.
  const protectMatchers = parseProtectedRouteMatchers(middlewareContent);
  const coverageMatchers = protectMatchers.length ? protectMatchers : parseMiddlewareMatchers(middlewareContent);

  // Map file content by path for auth detection
  const contentByPath = new Map<string, string>();
  for (const f of routeFiles) contentByPath.set(f.path, f.content);

  let middlewareCoveredCount = 0;

  for (const route of routes) {
    // Auth guard detection on the route's source code
    const content = contentByPath.get(route.filePath) ?? "";
    route.hasAuthGuard = hasAuthGuard(content, customGuard);
    if (route.hasAuthGuard) route.protectionSource = "auth-guard";

    // Middleware coverage (skipped for recognizably non-auth middleware)
    if (middlewareCountsAsAuth) {
      route.middlewareCovered = routeMatchesMatcher(route.urlPath, coverageMatchers);
      if (route.middlewareCovered) {
        middlewareCoveredCount++;
        if (route.protectionSource === "none") route.protectionSource = "middleware";
      }
    }
  }

  // Layout-level auth detection
  if (layoutFiles && layoutFiles.length > 0) {
    const layoutAuth = new Map<string, boolean>();
    for (const layout of layoutFiles) {
      const dir = layout.path.replace(/\/layout\.(ts|tsx|js|jsx)$/, "");
      layoutAuth.set(dir, hasAuthGuard(layout.content, customGuard));
    }

    for (const route of routes) {
      if (route.hasAuthGuard || route.middlewareCovered) continue;

      // Walk up the directory tree looking for layout with auth
      const routeDir = route.filePath.replace(/\/(?:route|page)\.(ts|tsx|js|jsx)$/, "");
      let checkDir = routeDir;
      while (checkDir) {
        if (layoutAuth.get(checkDir)) {
          route.hasAuthGuard = true;
          route.protectionSource = "layout";
          break;
        }
        const lastSlash = checkDir.lastIndexOf("/");
        if (lastSlash <= 0) break;
        checkDir = checkDir.substring(0, lastSlash);
      }
      // Also check if any layout directory is a prefix of the route path
      if (!route.hasAuthGuard && !route.middlewareCovered) {
        for (const [dir, hasAuth] of layoutAuth) {
          if (hasAuth && route.filePath.startsWith(dir + "/")) {
            route.hasAuthGuard = true;
            route.protectionSource = "layout";
            break;
          }
        }
      }
    }
  }

  // Apply authExceptions from .guardviberc — mark excepted routes as protected
  if (authExceptions && authExceptions.length > 0) {
    for (const route of routes) {
      if (route.hasAuthGuard || route.middlewareCovered) continue;
      const isExcepted = authExceptions.some(exc => {
        // guardvibe-ignore VG153
        const regex = authExceptionToRegex(exc.path);
        return regex.test(route.urlPath) || route.urlPath === exc.path || route.urlPath.startsWith(exc.path + "/");
      });
      if (isExcepted) {
        route.hasAuthGuard = true;
        route.protectionSource = "auth-guard"; // treated as intentionally public
      }
    }
  }

  // Intentionally public pages/routes (homepage, login, health, webhooks) are not
  // missing-auth findings. Keep them visible in `routes` with protectionSource "none"
  // so coverage maps stay honest, but exclude them from the unprotected tally.
  const unprotectedList = routes.filter(r =>
    !r.hasAuthGuard &&
    !r.middlewareCovered &&
    !isIntentionallyPublicRoute(r.urlPath, r.method)
  );
  const protectedRoutes = routes.filter(r => r.hasAuthGuard || r.middlewareCovered).length;

  return {
    totalRoutes: routes.length,
    protectedRoutes,
    unprotectedRoutes: unprotectedList.length,
    middlewareCoveragePercent: routes.length > 0 ? Math.round((middlewareCoveredCount / routes.length) * 100) : 0,
    routes,
    unprotectedList,
  };
}

/**
 * Format auth coverage report as markdown or JSON.
 */
export function formatAuthCoverage(report: AuthCoverageReport, format: "markdown" | "json"): string {
  if (isCapturing()) {
    try {
      (() => {
    captureSync({
      totalRoutes: report.totalRoutes,
      protectedRoutes: report.protectedRoutes,
      unprotectedRoutes: report.unprotectedRoutes,
      middlewareCoveragePercent: report.middlewareCoveragePercent,
      routes: report.routes.map(r => ({
        urlPath: r.urlPath, method: r.method, hasAuthGuard: r.hasAuthGuard, middlewareCovered: r.middlewareCovered, protectionSource: r.protectionSource,
      })),
      unprotectedList: report.unprotectedList.map(r => ({
        urlPath: r.urlPath, method: r.method, filePath: r.filePath,
      })),
    }, "auth-coverage"); return;
  })();
    } catch { /* Sync must not affect scanning. */ }
  }
  if (format === "json") {
    return JSON.stringify({
      totalRoutes: report.totalRoutes,
      protectedRoutes: report.protectedRoutes,
      unprotectedRoutes: report.unprotectedRoutes,
      middlewareCoveragePercent: report.middlewareCoveragePercent,
      routes: report.routes.map(r => ({
        urlPath: r.urlPath, method: r.method, hasAuthGuard: r.hasAuthGuard, middlewareCovered: r.middlewareCovered, protectionSource: r.protectionSource,
      })),
      unprotectedList: report.unprotectedList.map(r => ({
        urlPath: r.urlPath, method: r.method, filePath: r.filePath,
      })),
    });
  }

  const lines = [
    `## Auth Coverage Report`,
    ``,
    `| Metric | Value |`,
    `|--------|-------|`,
    `| Total routes | ${report.totalRoutes} |`,
    `| Protected (auth guard or middleware) | ${report.protectedRoutes} |`,
    `| **Unprotected** | **${report.unprotectedRoutes}** |`,
    `| Middleware coverage | ${report.middlewareCoveragePercent}% |`,
    ``,
  ];

  if (report.unprotectedList.length > 0) {
    lines.push(`### Unprotected Routes`);
    lines.push(``);
    for (const r of report.unprotectedList) {
      lines.push(`- **${r.method}** \`${r.urlPath}\` — \`${r.filePath}\``);
    }
    lines.push(``);
  }

  lines.push(`### All Routes`);
  lines.push(``);
  lines.push(`| Route | Method | Auth Guard | Middleware |`);
  lines.push(`|-------|--------|------------|-----------|`);
  for (const r of report.routes) {
    lines.push(`| \`${r.urlPath}\` | ${r.method} | ${r.hasAuthGuard ? "yes" : "no"} | ${r.middlewareCovered ? "yes" : "no"} |`);
  }

  return lines.join("\n");
}
