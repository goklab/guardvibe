// guardvibe-ignore
// Contextual checks that distinguish fixed local data from untrusted input.
import { createRequire } from "module";
import { lstatSync, readFileSync } from "fs";
import { dirname, isAbsolute, join, relative, resolve } from "path";
import type TSType from "typescript";

let tsModule: typeof TSType | null = null;
function getTs(): typeof TSType | null {
  if (tsModule) return tsModule;
  try {
    tsModule = createRequire(import.meta.url)("typescript") as typeof TSType;
  } catch {
    return null;
  }
  return tsModule;
}

export type PrecisionResult = "keep" | "skip" | "low";

export function isTestPath(filePath?: string): boolean {
  if (!filePath) return false;
  const p = filePath.replace(/\\/g, "/");
  return /(?:^|\/)(?:tests?|__tests__)(?:\/|$)/i.test(p) ||
    /\.(?:[\w-]+-)?(?:test|spec)\.[^/]+$/i.test(p) ||
    /(?:^|\/)test_[^/]+\.py$|_test\.(?:go|py)$/i.test(p);
}

function isDummySecret(value: string): boolean {
  const v = value.trim().toLowerCase();
  if (/^(?:x{4,}|\*{4,}|0{8,}|12345678|<.*>|\$\{.*\})$/.test(v)) return true;
  if (/^(?:changeme|change[-_]me|your[-_](?:[\w]+))$/.test(v)) {
    const parts = v.split(/[-_]/);
    return parts.every(p => p.length <= 12);
  }
  // Only readable dummy labels, not arbitrary values that merely contain "test".
  const stripped = v.replace(/^whsec_/, "");
  const m = /^(test|testing|dummy|fake|mock|example|placeholder|sample|my[-_]test)(?:[-_.]([a-z0-9_.-]+))?$/.exec(stripped);
  if (!m) return false;
  const parts = (m[2] ?? "").split(/[-_.]/).filter(Boolean);
  return parts.every(p =>
    /^\d{1,4}$/.test(p) ||
    /^(?:test|dummy|fake|mock|example|placeholder|sample|secret|token|key|api|password|passwd|private|value|auth|access|refresh|webhook|signing|session|user|admin|stats|dev|local|jwt|invalid|wrong|correct|service|role|client|bearer|credentials?|credential|signature|hash|cookie|id|abc|xyz)$/.test(p)
  );
}

// Values such as "secret-test" are also common test fixtures.
function isDummy(value: string): boolean {
  if (isDummySecret(value)) return true;
  return /^(?:secret|token|password|api[-_]key|webhook[-_]secret)[-_](?:test|dummy|fake|mock|example)(?:[-_]\d{1,4})?$/i.test(value.trim());
}

const SECRET_ENTRY = /(?:SECRET|TOKEN|API_KEY|PASSWORD|PRIVATE)[\w-]*(?:\s*["'])?\s*[:=]\s*(["'])([^"']{8,})\1/gi;

function envObject(code: string, index: number): string | null {
  const open = code.indexOf("{", index);
  if (open < 0) return null;
  let depth = 0;
  let quote = "";
  for (let i = open; i < code.length; i++) {
    const c = code[i];
    if (quote) {
      if (c === "\\") { i++; continue; }
      if (c === quote) quote = "";
      continue;
    }
    if (c === "'" || c === '"' || c === "`") { quote = c; continue; }
    if (c === "{") depth++;
    else if (c === "}") {
      depth--;
      if (depth === 0) return code.slice(open + 1, i);
    }
  }
  return null;
}

const manifestCache = new Map<string, { mtime: number; size: number; text: string }>();

function readRegular(path: string): string | null {
  try {
    const s = lstatSync(path);
    if (!s.isFile() || s.size > 20 * 1024 * 1024) return null;
    const cached = manifestCache.get(path);
    if (cached && cached.mtime === s.mtimeMs && cached.size === s.size) return cached.text;
    const text = readFileSync(path, "utf8");
    if (manifestCache.size >= 32) {
      const first = manifestCache.keys().next().value;
      if (first !== undefined) manifestCache.delete(first);
    }
    manifestCache.set(path, { mtime: s.mtimeMs, size: s.size, text });
    return text;
  } catch {
    return null;
  }
}

/** true = legacy, false = modern, null = unknown */
function classifyVersion(spec: string): boolean | null {
  const s = spec.trim().replace(/^npm:js-yaml@/, "");
  if (!s) return null;
  if (s.includes("||")) {
    const results = s.split("||").map(classifyVersion);
    if (results.includes(true)) return true;
    if (results.every(r => r === false)) return false;
    return null;
  }
  const lower = /(?:^|\s)(?:>=|>)\s*v?(\d+)/.exec(s);
  if (lower) return Number(lower[1]) < 4;
  const m = /^(?:[~^=]|v)?\s*v?(\d+)(?:\.|$|[xX*]|-)/.exec(s);
  if (!m) return null;
  return Number(m[1]) < 4;
}

function lockVersion(dir: string, lockDir: string): string[] {
  const result: string[] = [];
  for (const name of ["package-lock.json", "npm-shrinkwrap.json"]) {
    const text = readRegular(join(lockDir, name));
    if (!text) continue;
    try {
      const data = JSON.parse(text);
      const rel = relative(lockDir, dir).replace(/\\/g, "/");
      const nested = rel ? data.packages?.[`${rel}/node_modules/js-yaml`] : undefined;
      const root = data.packages?.["node_modules/js-yaml"];
      const v = nested?.version ?? root?.version ?? (!data.packages ? data.dependencies?.["js-yaml"]?.version : undefined);
      if (typeof v === "string") result.push(v);
      if (!result.length && data.packages) {
        for (const [key, val] of Object.entries(data.packages as Record<string, { version?: string }>)) {
          if (key.endsWith("node_modules/js-yaml") && typeof val?.version === "string") result.push(val.version);
        }
      }
    } catch { /* Ignore malformed manifests. */ }
  }
  if (result.length) return result;

  const pnpm = readRegular(join(lockDir, "pnpm-lock.yaml"));
  if (pnpm) {
    for (const m of pnpm.matchAll(/(?:^|\n)\s*["']?\/?js-yaml[@/](\d+\.\d+\.\d+[^:"'\s(]*)/g)) result.push(m[1]);
  }
  const yarn = readRegular(join(lockDir, "yarn.lock"));
  if (yarn) {
    const lines = yarn.split(/\r?\n/);
    for (let i = 0; i < lines.length; i++) {
      if (!/^\S/.test(lines[i]) || !/(?:^|[\s,"'])js-yaml@/.test(lines[i])) continue;
      for (let j = i + 1; j < lines.length && /^\s/.test(lines[j]); j++) {
        const m = /^\s+version:?\s+["']?(\d+\.\d+\.\d+)/.exec(lines[j]);
        if (m) { result.push(m[1]); break; }
      }
    }
  }
  return result;
}

function legacyYaml(filePath?: string, configDir?: string): boolean | null {
  if (!filePath && !configDir) return null;
  const base = configDir ? resolve(configDir) : process.cwd();
  let dir: string;
  if (filePath) {
    const full = isAbsolute(filePath) ? filePath : resolve(base, filePath);
    dir = dirname(full);
  } else dir = base;

  const dirs: string[] = [];
  for (let i = 0; i < 30; i++) {
    dirs.push(dir);
    const parent = dirname(dir);
    if (parent === dir) break;
    // Do not walk above the explicitly scanned project, unless a single file
    // was scanned with its own directory as the configuration directory.
    if (configDir && dir === base) {
      const singleFileDir = filePath ? dirname(isAbsolute(filePath) ? filePath : resolve(base, filePath)) : "";
      if (singleFileDir !== base || readRegular(join(dir, "package.json")) !== null) break;
      // Continue upward for a single file below the project root.
    }
    if (!filePath && dir !== base) break;
    dir = parent;
  }

  for (let i = 0; i < dirs.length; i++) {
    const text = readRegular(join(dirs[i], "package.json"));
    if (!text) continue;
    let pkg: {
    dependencies?: Record<string, string>;
    devDependencies?: Record<string, string>;
    optionalDependencies?: Record<string, string>;
    peerDependencies?: Record<string, string>;
  };
    try { pkg = JSON.parse(text); } catch { continue; }
    const declared = pkg.dependencies?.["js-yaml"] ?? pkg.devDependencies?.["js-yaml"] ??
      pkg.optionalDependencies?.["js-yaml"] ?? pkg.peerDependencies?.["js-yaml"];

    for (let j = i; j < dirs.length; j++) {
      const versions = lockVersion(dirs[i], dirs[j]);
      if (versions.length) {
        const classes = versions.map(classifyVersion);
        if (classes.includes(true)) return true;
        if (classes.every(c => c === false)) return false;
        break;
      }
      const hasLock = ["package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "yarn.lock"]
        .some(n => {
          try { return lstatSync(join(dirs[j], n)).isFile(); } catch { return false; }
        });
      if (hasLock) break;
    }
    if (typeof declared === "string") return classifyVersion(declared);
    if (pkg.dependencies || pkg.devDependencies) {
      // A workspace root may still declare the dependency.
      continue;
    }
  }
  return null;
}

export class PrecisionContext {
  private sf: TSType.SourceFile | null | undefined;
  private nodes: TSType.Node[] = [];
  private yamlCache: boolean | null | undefined;
  private idCache = new Map<string, TSType.Identifier[]>();

  constructor(
    private code: string,
    private language: string,
    private filePath?: string,
    private configDir?: string,
  ) {}

  private parse(): TSType.SourceFile | null {
    if (this.sf !== undefined) return this.sf;
    const ts = getTs();
    if (!ts) { this.sf = null; return null; }
    const f = (this.filePath ?? "").toLowerCase();
    const kind = f.endsWith(".tsx") || f.endsWith(".jsx") ? ts.ScriptKind.TSX :
      this.language === "javascript" ? ts.ScriptKind.JSX : ts.ScriptKind.TS;
    this.sf = ts.createSourceFile(this.filePath ?? "input.ts", this.code, ts.ScriptTarget.Latest, true, kind);
    const visit = (n: TSType.Node) => {
      this.nodes.push(n);
      ts.forEachChild(n, visit);
    };
    visit(this.sf);
    return this.sf;
  }

  private identifiers(name: string): TSType.Identifier[] {
    const cached = this.idCache.get(name);
    if (cached) return cached;
    const ts = getTs()!;
    const result = this.nodes.filter((n): n is TSType.Identifier => {
      if (!ts.isIdentifier(n) || n.text !== name) return false;
      const p = n.parent;
      if (ts.isPropertyAccessExpression(p) && p.name === n) return false;
      if ((ts.isPropertyAssignment(p) || ts.isPropertyDeclaration(p) || ts.isMethodDeclaration(p) ||
           ts.isPropertySignature(p) || ts.isMethodSignature(p)) && p.name === n) return false;
      if (ts.isTypeReferenceNode(p) || ts.isTypeQueryNode(p)) return false;
      return true;
    });
    this.idCache.set(name, result);
    return result;
  }

  evaluate(id: string, index: number, matched: string): PrecisionResult {
    try {
      if (id === "VG703") return this.secret(index, matched);
      if (id === "VG010" || id === "VG123") {
        if (this.language !== "javascript" && this.language !== "typescript") return "keep";
        return this.constantSql(index, matched) ? "skip" : "keep";
      }
      if (id === "VG441" || id === "VG966") {
        if (this.language !== "javascript" && this.language !== "typescript") return "keep";
        return this.protectedAuth(id, index, matched) ? "skip" : "keep";
      }
      if (id === "VG070" || id === "VG141") {
        if (/^yaml\./i.test(matched)) return this.yaml(index, matched);
        if (id === "VG070" && /^JSON\.parse/i.test(matched)) return this.localJson(index) ? "skip" : "keep";
      }
      return "keep";
    } catch {
      return "keep";
    }
  }

  private secret(index: number, matched: string): PrecisionResult {
    if (!isTestPath(this.filePath)) return "keep";
    const block = envObject(this.code, index);
    const text = block ?? matched;
    const entries = [...text.matchAll(SECRET_ENTRY)];
    // Also support the original rule's narrower key pattern.
    if (!entries.length) return "keep";
    if (entries.some(e => !isDummy(e[2]))) return "keep";
    return "skip";
  }

  private unwrap(n: TSType.Node): TSType.Node {
    const ts = getTs()!;
    while (ts.isParenthesizedExpression(n) || ts.isAsExpression(n) || ts.isSatisfiesExpression(n) ||
           ts.isNonNullExpression(n) || ts.isTypeAssertionExpression(n)) {
      n = n.expression;
    }
    return n;
  }

  private bindings(name: string): TSType.Node[] {
    const ts = getTs()!;
    return this.nodes.filter(n => {
      if (ts.isVariableDeclaration(n) || ts.isParameter(n) || ts.isBindingElement(n) ||
          ts.isFunctionDeclaration(n) || ts.isFunctionExpression(n) || ts.isClassDeclaration(n) ||
          ts.isImportClause(n) || ts.isImportSpecifier(n) || ts.isNamespaceImport(n) ||
          ts.isImportEqualsDeclaration(n) || ts.isEnumDeclaration(n)) {
        const declName = (n as TSType.NamedDeclaration).name;
        return !!declName && ts.isIdentifier(declName) && declName.text === name;
      }
      return false;
    });
  }

  private constantExpression(node: TSType.Node, seen = new Set<string>()): boolean {
    const ts = getTs()!;
    const n = this.unwrap(node);
    if (ts.isStringLiteral(n) || ts.isNoSubstitutionTemplateLiteral(n) || ts.isNumericLiteral(n)) return true;
    if (ts.isTemplateExpression(n)) return n.templateSpans.every(s => this.constantExpression(s.expression, seen));
    if (ts.isBinaryExpression(n) && n.operatorToken.kind === ts.SyntaxKind.PlusToken) {
      return this.constantExpression(n.left, seen) && this.constantExpression(n.right, seen);
    }
    if (ts.isConditionalExpression(n)) {
      return this.constantExpression(n.whenTrue, seen) && this.constantExpression(n.whenFalse, seen);
    }
    if (ts.isIdentifier(n)) {
      if (seen.has(n.text)) return false;
      const next = new Set(seen);
      next.add(n.text);
      const bindings = this.bindings(n.text);
      if (bindings.length !== 1) return false;
      const d = bindings[0];
      if (!ts.isVariableDeclaration(d) || !d.initializer || !ts.isVariableDeclarationList(d.parent)) return false;
      if ((d.parent.flags & ts.NodeFlags.Const) === 0) return false;
      let init = this.unwrap(d.initializer);
      if (ts.isCallExpression(init) && init.expression.getText() === "Object.freeze" && init.arguments.length === 1) {
        init = this.unwrap(init.arguments[0]);
      }
      if (ts.isArrayLiteralExpression(init)) return this.constantArray(n.text, init, next);
      if (!this.constantExpression(init, next)) return false;
      // A const binding cannot be reassigned.
      for (const ref of this.identifiers(n.text)) {
        const p = ref.parent;
        if (ts.isBinaryExpression(p) && p.left === ref &&
            p.operatorToken.kind >= ts.SyntaxKind.FirstAssignment &&
            p.operatorToken.kind <= ts.SyntaxKind.LastAssignment) return false;
      }
      return true;
    }
    if (ts.isCallExpression(n) && ts.isPropertyAccessExpression(n.expression)) {
      const method = n.expression.name.text;
      const receiver = this.unwrap(n.expression.expression);
      if (method === "join") {
        if (!n.arguments.every(a => this.constantExpression(a, seen))) return false;
        if (ts.isIdentifier(receiver)) return this.constantExpression(receiver, seen);
        if (ts.isArrayLiteralExpression(receiver)) {
          return receiver.elements.every(e => !ts.isSpreadElement(e) && this.constantExpression(e, seen));
        }
        if (ts.isCallExpression(receiver) && ts.isPropertyAccessExpression(receiver.expression) &&
            receiver.expression.name.text === "map") {
          return this.placeholderMap(receiver);
        }
      }
    }
    return false;
  }

  private placeholderMap(n: TSType.CallExpression): boolean {
    const ts = getTs()!;
    if (n.arguments.length !== 1) return false;
    const fn = n.arguments[0];
    if (!ts.isArrowFunction(fn) || ts.isBlock(fn.body)) return false;
    const body = this.unwrap(fn.body);
    return (ts.isStringLiteral(body) || ts.isNoSubstitutionTemplateLiteral(body)) && body.text === "?";
  }

  private constantArray(name: string, init: TSType.ArrayLiteralExpression, seen: Set<string>): boolean {
    const ts = getTs()!;
    if (!init.elements.every(e => !ts.isSpreadElement(e) && this.constantExpression(e, seen))) return false;
    for (const ref of this.identifiers(name)) {
      const p = ref.parent;
      if (ts.isVariableDeclaration(p) && p.name === ref) continue;
      if (ts.isExportSpecifier(p)) continue;
      if (ts.isPropertyAccessExpression(p) && p.expression === ref) {
        const prop = p.name.text;
        const call = p.parent;
        if (prop === "length") {
          const gp = p.parent;
          if (ts.isBinaryExpression(gp) && gp.left === p && gp.operatorToken.kind >= ts.SyntaxKind.FirstAssignment &&
              gp.operatorToken.kind <= ts.SyntaxKind.LastAssignment) return false;
          continue;
        }
        if (!ts.isCallExpression(call) || call.expression !== p) return false;
        if (prop === "push" || prop === "unshift") {
          if (!call.arguments.every(a => this.constantExpression(a, seen))) return false;
          continue;
        }
        if (prop === "join" || prop === "includes" || prop === "indexOf") continue;
        if (prop === "map" && this.placeholderMap(call)) continue;
        return false;
      }
      // Used only as a truthiness test.
      if (ts.isPrefixUnaryExpression(p) && p.operator === ts.SyntaxKind.ExclamationToken) continue;
      if (ts.isBinaryExpression(p) && p.operatorToken.kind === ts.SyntaxKind.PlusToken) continue;
      if (ts.isTemplateSpan(p)) continue;
      return false;
    }
    return true;
  }

  private constantSql(index: number, matched: string): boolean {
    const ts = getTs();
    if (!ts || !this.parse()) return false;
    const q = matched.search(/[\x60"']/);
    if (q < 0) return false;
    const pos = index + q;
    let node = this.nodes.find(n =>
      (ts.isStringLiteral(n) || ts.isNoSubstitutionTemplateLiteral(n) || ts.isTemplateExpression(n)) &&
      n.getStart(this.sf!) === pos
    ) as TSType.Node | undefined;
    if (!node) return false;
    let parent = node.parent;
    while (parent) {
      if (ts.isBinaryExpression(parent) && parent.operatorToken.kind === ts.SyntaxKind.PlusToken) {
        node = parent;
      } else if (ts.isParenthesizedExpression(parent) || ts.isAsExpression(parent) || ts.isSatisfiesExpression(parent)) {
        node = parent;
      } else break;
      parent = node.parent;
    }
    if (parent && ts.isTaggedTemplateExpression(parent)) return false;
    return this.constantExpression(node);
  }

  private handlerScope(index: number, matched: string): TSType.Node | null {
    const ts = getTs()!;
    if (!this.parse()) return null;
    const end = index + matched.length - 1;
    const functions = this.nodes.filter(n =>
      ts.isFunctionDeclaration(n) || ts.isFunctionExpression(n) || ts.isArrowFunction(n) || ts.isMethodDeclaration(n)
    );
    const containing = functions.filter(n => n.getStart(this.sf!) <= end && n.getEnd() > end);
    const nameOf = (n: TSType.Node): string => {
      if (ts.isFunctionDeclaration(n) && n.name) return n.name.text;
      if (ts.isVariableDeclaration(n.parent) && ts.isIdentifier(n.parent.name)) return n.parent.name.text;
      return "";
    };
    const get = containing.find(n => nameOf(n) === "GET");
    if (get) return get;

    // VG441 may end at the first nested closing brace inside GET.
    const getMatch = /export\s+(?:async\s+)?function\s+GET\s*\(/.exec(matched);
    if (getMatch) {
      const start = index + getMatch.index;
      const handler = functions.find(n => ts.isFunctionDeclaration(n) &&
        n.getStart(this.sf!) >= start && n.getStart(this.sf!) <= start + 20 && nameOf(n) === "GET");
      if (handler) return handler;
    }
    if (containing.length) {
      // Prefer the outermost function, which represents the route handler.
      // If the match itself begins before a later handler, the containing
      // function of the match end still identifies that later handler.
      return containing[0];
    }
    return this.sf ?? null;
  }

  private protectedAuth(id: string, index: number, matched: string): boolean {
    const ts = getTs();
    if (!ts) return false;
    const scope = this.handlerScope(index, matched);
    if (!scope) return false;
    let protectedExchange = false;
    let manualExchange = false;
    let pkce = false;
    const visit = (n: TSType.Node) => {
      if (ts.isCallExpression(n)) {
        const callee = n.expression.getText(this.sf!);
        const last = callee.split(".").pop() ?? "";
        if ((last === "exchangeCodeForSession" || last === "verifyOtp") &&
            (/\.auth\.(?:exchangeCodeForSession|verifyOtp)$/.test(callee) || /^(?:auth\.)/.test(callee))) {
          protectedExchange = true;
        } else if (/^(?:exchangeCodeForToken|exchangeAuthorizationCode|validateAuthorizationCode|exchangeCode|getToken|getOAuthToken|exchangeOAuthCode)$/i.test(last)) {
          manualExchange = true;
        }
      }
      if (ts.isStringLiteral(n) || ts.isNoSubstitutionTemplateLiteral(n) || ts.isTemplateHead(n)) {
        if (/(?:\/oauth2?\/(?:access_)?token|\/oauth\/token|login\/oauth\/access_token|\/token\b)/i.test(n.text)) manualExchange = true;
      }
      if ((ts.isPropertyAssignment(n) || ts.isShorthandPropertyAssignment(n)) &&
          n.name && (ts.isIdentifier(n.name) || ts.isStringLiteral(n.name)) && n.name.text === "code_verifier") {
        pkce = true;
      } else if (ts.isStringLiteral(n) && (n.text === "code_verifier" || /(?:^|[?&])code_verifier=/.test(n.text))) {
        pkce = true;
      }
      ts.forEachChild(n, visit);
    };
    visit(scope);
    if (id === "VG441") return protectedExchange;
    if (protectedExchange && !manualExchange) return true;
    return pkce;
  }

  private callAt(index: number): TSType.CallExpression | null {
    const ts = getTs();
    if (!ts || !this.parse()) return null;
    const candidates = this.nodes.filter((n): n is TSType.CallExpression =>
      ts.isCallExpression(n) && n.getStart(this.sf!) === index
    );
    if (candidates.length) return candidates[0];
    // The match may start at a member, e.g. the regex begins with the method.
    return this.nodes.find((n): n is TSType.CallExpression =>
      ts.isCallExpression(n) &&
      (n.expression.getStart(this.sf!) === index ||
       (ts.isPropertyAccessExpression(n.expression) && n.expression.name.getStart(this.sf!) === index))
    ) as TSType.CallExpression | null ?? null;
  }

  private declarationBefore(name: string, pos: number): TSType.VariableDeclaration | null {
    const ts = getTs()!;
    let found: TSType.VariableDeclaration | null = null;
    for (const b of this.bindings(name)) {
      if (ts.isVariableDeclaration(b) && b.getStart(this.sf!) < pos) {
        if (!found || b.getStart(this.sf!) > found.getStart(this.sf!)) found = b;
      }
    }
    return found;
  }

  private assignments(name: string): TSType.Node[] {
    const ts = getTs()!;
    const result: TSType.Node[] = [];
    for (const ref of this.identifiers(name)) {
      const p = ref.parent;
      if (ts.isBinaryExpression(p) && p.left === ref &&
          p.operatorToken.kind >= ts.SyntaxKind.FirstAssignment &&
          p.operatorToken.kind <= ts.SyntaxKind.LastAssignment) result.push(p.right);
    }
    return result;
  }

  private localJson(index: number): boolean {
    const ts = getTs();
    if (!ts) return false;
    const call = this.callAt(index);
    if (!call || !call.arguments.length) return false;
    const arg = this.unwrap(call.arguments[0]);
    if (ts.isStringLiteral(arg) || ts.isNoSubstitutionTemplateLiteral(arg)) return true;

    const texts: string[] = [];
    const seen = new Set<string>();
    let start = index;
    let external = false;
    let localFile = false;

    const trace = (node: TSType.Node, pos: number, depth: number) => {
      if (depth > 8) return;
      const text = node.getText(this.sf!);
      texts.push(text);
      if (/\b(?:req|request|ctx\.request|event\.data|localStorage|sessionStorage|fetch|axios)\b/.test(text)) external = true;
      if (/\b(?:readFileSync|readFile)\s*\(/.test(text)) localFile = true;
      const visit = (n: TSType.Node) => {
        if (ts.isIdentifier(n)) {
          const p = n.parent;
          const property = ts.isPropertyAccessExpression(p) && p.name === n;
          if (!property && !seen.has(n.text)) {
            seen.add(n.text);
            const bindings = this.bindings(n.text);
            const scopeSize = (b: TSType.Node): number => {
              let p: TSType.Node | undefined = b.parent;
              while (p) {
                if (ts.isParameter(b)) {
                  if (p === b.parent) return p.getEnd() - p.getStart(this.sf!);
                } else if (ts.isSourceFile(p) || ts.isBlock(p) || ts.isModuleBlock(p) ||
                           ts.isForStatement(p) || ts.isForOfStatement(p) || ts.isForInStatement(p)) {
                  return p.getStart(this.sf!) <= n.getStart(this.sf!) && p.getEnd() >= n.getEnd()
                    ? p.getEnd() - p.getStart(this.sf!) : Number.POSITIVE_INFINITY;
                }
                p = p.parent;
              }
              return Number.POSITIVE_INFINITY;
            };
            const visible = bindings.filter(b => {
              if (ts.isParameter(b)) {
                const p = b.parent;
                return p.getStart(this.sf!) <= n.getStart(this.sf!) && p.getEnd() >= n.getEnd();
              }
              return Number.isFinite(scopeSize(b));
            }).sort((a, b) => scopeSize(a) - scopeSize(b));
            const nearest = visible[0] ?? bindings
              .filter(b => b.getStart(this.sf!) < pos)
              .sort((a, b) => b.getStart(this.sf!) - a.getStart(this.sf!))[0];
            if (nearest) {
              if (ts.isVariableDeclaration(nearest)) {
                const init = nearest.initializer;
                if (init) {
                  start = Math.min(start, nearest.getStart(this.sf!));
                  trace(init, nearest.getStart(this.sf!), depth + 1);
                }
              }
            }
            for (const a of this.assignments(n.text)) {
              // Later reassignments cannot affect the value being parsed.
              if (a.getStart(this.sf!) < index) {
                if (nearest) {
                  let scope: TSType.Node = nearest.parent;
                  while (scope.parent && !ts.isFunctionLike(scope) && !ts.isSourceFile(scope)) scope = scope.parent;
                  if (a.getStart(this.sf!) < scope.getStart(this.sf!) || a.getEnd() > scope.getEnd()) continue;
                }
                trace(a, a.getStart(this.sf!), depth + 1);
              }
            }
          }
        } else {
          ts.forEachChild(n, visit);
        }
      };
      visit(node);
    };

    // A direct request argument is never local.
    if (/^(?:req|request)\b/.test(arg.getText(this.sf!))) return false;
    trace(arg, index, 0);
    if (external) return false;

    const argText = arg.getText(this.sf!);
    if (/^(?:await\s+)?(?:fs|fsp|fs\.promises|promises)?\.?(?:readFileSync|readFile)\s*\(/.test(argText)) return true;
    if (localFile) return true;

    const region = this.code.slice(Math.max(0, start - 300), index);
    const combined = texts.join("\n");
    const extracted = /\.(?:slice|substring|substr|match|matchAll|exec|textContent|innerHTML|innerText)\b/.test(combined + "\n" + argText) ||
      /\[\s*\d+\s*\]/.test(combined + argText);
    if (extracted && /application\\?\/ld\\?\+json/i.test(region + "\n" + combined)) return true;

    if (ts.isIdentifier(arg)) {
      const d = this.declarationBefore(arg.text, index);
      if (d?.initializer && this.constantExpression(d.initializer)) return true;
    }
    return false;
  }

  private resolveValue(node: TSType.Node, depth = 0): string {
    const ts = getTs()!;
    const n = this.unwrap(node);
    let text = n.getText(this.sf!);
    if (depth >= 4) return text;
    if (ts.isIdentifier(n)) {
      const d = this.declarationBefore(n.text, n.getStart(this.sf!));
      if (d?.initializer) text += "\n" + this.resolveValue(d.initializer, depth + 1);
      for (const a of this.assignments(n.text)) text += "\n" + this.resolveValue(a, depth + 1);
    } else if (ts.isObjectLiteralExpression(n)) {
      for (const p of n.properties) {
        if (ts.isPropertyAssignment(p) && p.name.getText(this.sf!).replace(/["']/g, "") === "schema") {
          text += "\n" + this.resolveValue(p.initializer, depth + 1);
        } else if (ts.isShorthandPropertyAssignment(p) && p.name.text === "schema") {
          text += "\n" + this.resolveValue(p.name, depth + 1);
        } else if (ts.isSpreadAssignment(p)) {
          text += "\n" + this.resolveValue(p.expression, depth + 1);
        }
      }
    }
    return text;
  }

  private yaml(index: number, matched: string): PrecisionResult {
    if (this.language !== "javascript" && this.language !== "typescript") return "keep";
    if (/^yaml\.(?:unsafe_load|unsafeLoad)/i.test(matched)) return "keep";
    const ts = getTs();
    if (!ts) return "keep";
    const call = this.callAt(index);

    let options = "";
    let schema = "";
    let hasSchema = false;
    if (call && call.arguments.length > 1) {
      options = this.resolveValue(call.arguments[1]);
      const opt = this.unwrap(call.arguments[1]);
      let obj: TSType.Node = opt;
      if (ts.isIdentifier(opt)) {
        const d = this.declarationBefore(opt.text, opt.getStart(this.sf!));
        if (d?.initializer) obj = this.unwrap(d.initializer);
      }
      if (ts.isObjectLiteralExpression(obj)) {
        for (const p of obj.properties) {
          if (ts.isPropertyAssignment(p) && p.name.getText(this.sf!).replace(/["']/g, "") === "schema") {
            hasSchema = true;
            schema = this.resolveValue(p.initializer);
          } else if (ts.isShorthandPropertyAssignment(p) && p.name.text === "schema") {
            hasSchema = true;
            schema = this.resolveValue(p.name);
          }
        }
      }
      if (!hasSchema && /["']?\bschema\b["']?\s*:/.test(options)) {
        hasSchema = true;
        schema = options;
      }
    } else if (!call) {
      return "keep";
    }

    if (this.yamlCache === undefined) this.yamlCache = legacyYaml(this.filePath, this.configDir);
    const legacy = this.yamlCache === true;

    const safeSchema = hasSchema &&
      /^(?:[\w$]+\.)?(?:JSON_SCHEMA|FAILSAFE_SCHEMA|CORE_SCHEMA)$/.test(schema.split("\n").pop()!.trim());
    if (safeSchema) return "skip";

    if (legacy) return "keep";
    if (hasSchema) {
      const unsafe = /(?:unsafe|!!js\/|js\/(?:function|regexp|undefined)|constructor\s*:|\bconstruct\s*(?::|\()|new\s+(?:[\w$]+\.)?Schema\s*\(|\.extend\s*\()/i.test(schema);
      if (unsafe) return "keep";
    }
    return "skip";
  }
}
