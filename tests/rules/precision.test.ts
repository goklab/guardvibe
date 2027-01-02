import { describe, it, after } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync, rmSync, mkdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { analyzeCode } from "../../src/tools/check-code.js";
import { owaspRules } from "../../src/data/rules/index.js";

const root = mkdtempSync(join(tmpdir(), "rule-precision-"));
after(() => rmSync(root, { recursive: true, force: true }));

function project(name: string, version?: string, locked?: string): string {
  const dir = join(root, name);
  mkdirSync(dir, { recursive: true });
  writeFileSync(join(dir, "package.json"), JSON.stringify({ dependencies: version ? { "js-yaml": version } : {} }));
  if (locked) writeFileSync(join(dir, "package-lock.json"), JSON.stringify({
    lockfileVersion: 3,
    packages: { "": {}, "node_modules/js-yaml": { version: locked } },
  }));
  return dir;
}

const dirs: Record<string, string> = {
  root,
  yaml3: project("yaml3", "^3.14.0"),
  yaml4: project("yaml4", "^4.1.0", "4.3.3"),
  lockedOld: project("locked-old", "^4.1.0", "3.14.1"),
};

interface Case {
  name: string;
  id: string;
  code: string;
  flagged: boolean;
  file: string;
  language: string;
  dir: string;
}

const cases: Case[] = [
  {"name": "combined email callback with nested blocks", "id": "VG441", "code": "async function clearDestination() {\n  cookies.set(\"next\", \"\", { path: \"/account/auth/callback\" });\n}\n\nexport async function GET(req: NextRequest) {\n  const params = req.nextUrl.searchParams;\n  if (params.has(\"error\")) {\n    return NextResponse.redirect(new URL(\"/sign-in\", req.url));\n  }\n  const tokenHash = params.get(\"token_hash\");\n  if (tokenHash) {\n    const session = await supabase.auth.verifyOtp({ token_hash: tokenHash, type: \"email\" });\n    return NextResponse.json(session);\n  }\n  const result = await supabase.auth.exchangeCodeForSession(params.get(\"authorization\") ?? \"\");\n  return NextResponse.json(result);\n}", "flagged": false, "file": "src/app/auth/callback/route.ts", "language": "typescript", "dir": "root"},
  {"name": "combined email callback with nested blocks", "id": "VG966", "code": "async function clearDestination() {\n  cookies.set(\"next\", \"\", { path: \"/account/auth/callback\" });\n}\n\nexport async function GET(req: NextRequest) {\n  const params = req.nextUrl.searchParams;\n  if (params.has(\"error\")) {\n    return NextResponse.redirect(new URL(\"/sign-in\", req.url));\n  }\n  const tokenHash = params.get(\"token_hash\");\n  if (tokenHash) {\n    const session = await supabase.auth.verifyOtp({ token_hash: tokenHash, type: \"email\" });\n    return NextResponse.json(session);\n  }\n  const result = await supabase.auth.exchangeCodeForSession(params.get(\"authorization\") ?? \"\");\n  return NextResponse.json(result);\n}", "flagged": false, "file": "src/app/auth/callback/route.ts", "language": "typescript", "dir": "root"},
  {"name":"constant column list","id":"VG010","code":"const COLS = 'id, name';\ndb.prepare('SELECT ' + COLS + ' FROM users WHERE id = ?').bind(userId);","flagged":false,"file":"src/app.ts","language":"typescript","dir":"root"},
  {"name":"constant template interpolation","id":"VG010","code":"const COLS = \"id, name\";\ndb.prepare(`SELECT ${COLS} FROM users WHERE id = ?`).all(userId);","flagged":false,"file":"src/app.ts","language":"typescript","dir":"root"},
  {"name":"constant template interpolation","id":"VG123","code":"const COLS = \"id, name\";\ndb.prepare(`SELECT ${COLS} FROM users WHERE id = ?`).all(userId);","flagged":false,"file":"src/app.ts","language":"typescript","dir":"root"},
  {"name":"literal concatenation","id":"VG010","code":"db.prepare(\"SELECT \" +\n \"id, name \" +\n \"FROM users WHERE id = ?1\").bind(id);","flagged":false,"file":"src/app.ts","language":"typescript","dir":"root"},
  {"name":"constant list of assignments","id":"VG010","code":"const sets: string[] = [];\nif (change) sets.push('name = ?');\nsets.push('updated_at = ?');\ndb.prepare('UPDATE users SET ' + sets.join(', ') + ' WHERE id = ?').bind(...values, id);","flagged":false,"file":"src/app.ts","language":"typescript","dir":"root"},
  {"name":"user input concatenation","id":"VG010","code":"db.prepare('SELECT * FROM users WHERE id = ' + req.query.id);","flagged":true,"file":"src/app.ts","language":"typescript","dir":"root"},
  {"name":"mixed constant and user input","id":"VG010","code":"const COLS = 'id';\ndb.prepare('SELECT ' + COLS + ' FROM users WHERE name = ' + req.query.name + ' AND id = ?').bind(id);","flagged":true,"file":"src/app.ts","language":"typescript","dir":"root"},
  {"name":"reassigned columns","id":"VG010","code":"let cols = 'id';\ncols = req.query.cols;\ndb.prepare('SELECT ' + cols + ' FROM users WHERE id = ?').bind(id);","flagged":true,"file":"src/app.ts","language":"typescript","dir":"root"},
  {"name":"dynamic array contents","id":"VG010","code":"const sets: string[] = [];\nsets.push(req.body.column + ' = ?');\ndb.prepare('UPDATE users SET ' + sets.join(', ') + ' WHERE id = ?').bind(id);","flagged":true,"file":"src/app.ts","language":"typescript","dir":"root"},
  {"name":"shadowed constant","id":"VG010","code":"const COLS = 'id';\nfunction f(COLS: string) { return db.prepare('SELECT ' + COLS + ' FROM users WHERE id = ?').bind(id); }","flagged":true,"file":"src/app.ts","language":"typescript","dir":"root"},
  {"name":"user input template","id":"VG010","code":"db.prepare(`SELECT * FROM users WHERE id = ${req.query.id}`);","flagged":true,"file":"src/app.ts","language":"typescript","dir":"root"},
  {"name":"user input template","id":"VG123","code":"db.prepare(`SELECT * FROM users WHERE id = ${req.query.id}`);","flagged":true,"file":"src/app.ts","language":"typescript","dir":"root"},
  {"name":"empty env does not match a later statement","id":"VG703","code":"await createLink({\n  env: {},\n});\nassert.equal(false, false);\ntest('later', () => {\n  const secret = \"whsec_test_secret_123\";\n});","flagged":false,"file":"src/app.ts","language":"typescript","dir":"root"},
  {"name":"empty env in test file","id":"VG703","code":"await createLink({\n  env: {},\n});\nassert.equal(false, false);\ntest('later', () => {\n  const secret = \"whsec_test_secret_123\";\n});","flagged":false,"file":"tests/account.test.mjs","language":"typescript","dir":"root"},
  {"name":"dummy token in tests/auth.mjs","id":"VG703","code":"const x = { env: { STATS_TOKEN: 'test-token' } };","flagged":false,"file":"tests/auth.mjs","language":"typescript","dir":"root"},
  {"name":"dummy webhook secret in tests/auth.mjs","id":"VG703","code":"const x = { env: { WEBHOOK_SECRET: \"whsec_test_secret_123\" } };","flagged":false,"file":"tests/auth.mjs","language":"typescript","dir":"root"},
  {"name":"dummy token in src/auth.test.ts","id":"VG703","code":"const x = { env: { STATS_TOKEN: 'test-token' } };","flagged":false,"file":"src/auth.test.ts","language":"typescript","dir":"root"},
  {"name":"dummy webhook secret in src/auth.test.ts","id":"VG703","code":"const x = { env: { WEBHOOK_SECRET: \"whsec_test_secret_123\" } };","flagged":false,"file":"src/auth.test.ts","language":"typescript","dir":"root"},
  {"name":"dummy token in src/auth.spec.js","id":"VG703","code":"const x = { env: { STATS_TOKEN: 'test-token' } };","flagged":false,"file":"src/auth.spec.js","language":"typescript","dir":"root"},
  {"name":"dummy webhook secret in src/auth.spec.js","id":"VG703","code":"const x = { env: { WEBHOOK_SECRET: \"whsec_test_secret_123\" } };","flagged":false,"file":"src/auth.spec.js","language":"typescript","dir":"root"},
  {"name":"dummy token in src/__tests__/auth.ts","id":"VG703","code":"const x = { env: { STATS_TOKEN: 'test-token' } };","flagged":false,"file":"src/__tests__/auth.ts","language":"typescript","dir":"root"},
  {"name":"dummy webhook secret in src/__tests__/auth.ts","id":"VG703","code":"const x = { env: { WEBHOOK_SECRET: \"whsec_test_secret_123\" } };","flagged":false,"file":"src/__tests__/auth.ts","language":"typescript","dir":"root"},
  {"name":"hardcoded secret","id":"VG703","code":"const x = { env: { API_SECRET: 'SECRET_VALUE' } };","flagged":true,"file":"src/app.ts","language":"typescript","dir":"root"},
  {"name":"hardcoded JSON secret","id":"VG703","code":"{\"env\": {\"API_TOKEN\": \"SECRET_VALUE\"}}","flagged":true,"file":"eas.json","language":"json","dir":"root"},
  {"name":"real secret after dummy in test","id":"VG703","code":"const x = { env: { API_TOKEN: 'test-token', API_SECRET: 'SECRET_VALUE' } };","flagged":true,"file":"tests/auth.test.ts","language":"typescript","dir":"root"},
  {"name":"production placeholder behavior unchanged","id":"VG703","code":"const x = { env: { STATS_TOKEN: 'test-token' } };","flagged":true,"file":"src/app.ts","language":"typescript","dir":"root"},
  {"name":"Supabase PKCE callback","id":"VG441","code":"async function clearDestination() {\n  cookies.set(\"next\", \"\", { path: \"/account/auth/callback\" });\n}\n\nexport async function GET(req: NextRequest) {\n  const params = req.nextUrl.searchParams;\n  const code = params.get(\"code\");\n  if (code) {\n    const { data, error } = await supabase.auth.exchangeCodeForSession(code);\n    return NextResponse.json({ data, error });\n  }\n}","flagged":false,"file":"src/app/auth/callback/route.ts","language":"typescript","dir":"root"},
  {"name":"Supabase OTP callback","id":"VG441","code":"async function clearDestination() {\n  cookies.set(\"next\", \"\", { path: \"/account/auth/callback\" });\n}\nexport async function GET(request: Request) {\n  const tokenHash = new URL(request.url).searchParams.get(\"token_hash\");\n  if (tokenHash) {\n    const session = await supabase.auth.verifyOtp({ token_hash: tokenHash, type: \"email\" });\n    return Response.json(session);\n  }\n}","flagged":false,"file":"src/app/auth/callback/route.ts","language":"typescript","dir":"root"},
  {"name":"Supabase PKCE callback","id":"VG966","code":"async function clearDestination() {\n  cookies.set(\"next\", \"\", { path: \"/account/auth/callback\" });\n}\n\nexport async function GET(req: NextRequest) {\n  const params = req.nextUrl.searchParams;\n  const code = params.get(\"code\");\n  if (code) {\n    const { data, error } = await supabase.auth.exchangeCodeForSession(code);\n    return NextResponse.json({ data, error });\n  }\n}","flagged":false,"file":"src/app/auth/callback/route.ts","language":"typescript","dir":"root"},
  {"name":"Supabase OTP callback","id":"VG966","code":"async function clearDestination() {\n  cookies.set(\"next\", \"\", { path: \"/account/auth/callback\" });\n}\nexport async function GET(request: Request) {\n  const tokenHash = new URL(request.url).searchParams.get(\"token_hash\");\n  if (tokenHash) {\n    const session = await supabase.auth.verifyOtp({ token_hash: tokenHash, type: \"email\" });\n    return Response.json(session);\n  }\n}","flagged":false,"file":"src/app/auth/callback/route.ts","language":"typescript","dir":"root"},
  {"name":"Supabase PKCE top-level callback","id":"VG966","code":"// /auth/callback\nconst code = searchParams.get(\"code\");\nconst session = await supabase.auth.exchangeCodeForSession(code);","flagged":false,"file":"src/app.ts","language":"typescript","dir":"root"},
  {"name":"callback without exchange","id":"VG441","code":"// /auth/callback\nexport async function GET(request: Request) {\n  const url = new URL(request.url);\n  return NextResponse.redirect(url.origin);\n}","flagged":true,"file":"src/app/auth/callback/route.ts","language":"typescript","dir":"root"},
  {"name":"OAuth callback without state","id":"VG966","code":"// /auth/callback\nexport async function GET(request: Request) {\n  const code = searchParams.get(\"code\");\n  const token = await exchangeCodeForToken(code);\n  return createSession(token);\n}","flagged":true,"file":"src/app/auth/callback/route.ts","language":"typescript","dir":"root"},
  {"name":"manual OAuth exchange alongside Supabase","id":"VG966","code":"// /auth/callback\nexport async function GET(request: Request) {\n  const code = searchParams.get(\"code\");\n  const token = await exchangeCodeForToken(code);\n  await supabase.auth.exchangeCodeForSession(code);\n}","flagged":true,"file":"src/app/auth/callback/route.ts","language":"typescript","dir":"root"},
  {"name":"Astro ^7.2.8","id":"VG1130","code":"{\"dependencies\": {\"astro\": \"^7.2.8\"}}","flagged":false,"file":"package.json","language":"json","dir":"root"},
  {"name":"Astro 7.3.0","id":"VG1130","code":"{\"dependencies\": {\"astro\": \"7.3.0\"}}","flagged":false,"file":"package.json","language":"json","dir":"root"},
  {"name":"Astro 5.14.1","id":"VG1130","code":"{\"dependencies\": {\"astro\": \"5.14.1\"}}","flagged":true,"file":"package.json","language":"json","dir":"root"},
  {"name":"Astro 7.2.7","id":"VG1130","code":"{\"dependencies\": {\"astro\": \"7.2.7\"}}","flagged":true,"file":"package.json","language":"json","dir":"root"},
  {"name":"public package names","id":"VG872","code":"{\"dependencies\": {\"common-ancestor-path\": \"^1.0.1\", \"base-64\": \"^1.0.0\", \"core-js\": \"^3.0.0\", \"@acme/internal-auth\": \"^1.0.0\"}}","flagged":false,"file":"package.json","language":"json","dir":"root"},
  {"name":"internal package internal-auth","id":"VG872","code":"{\"dependencies\": {\"internal-auth\": \"^2.1.0\"}}","flagged":true,"file":"package.json","language":"json","dir":"root"},
  {"name":"internal package acme-internal","id":"VG872","code":"{\"dependencies\": {\"acme-internal\": \"^2.1.0\"}}","flagged":true,"file":"package.json","language":"json","dir":"root"},
  {"name":"internal package private-billing","id":"VG872","code":"{\"dependencies\": {\"private-billing\": \"^2.1.0\"}}","flagged":true,"file":"package.json","language":"json","dir":"root"},
  {"name":"local JSON-LD in build script","id":"VG070","code":"export function transformHtml(input) {\n  while ((m = protectedBlocks.exec(input))) {\n    let block = m[0];\n    if (/^<script\\b[^>]*type\\s*=\\s*[\"']application\\/ld\\+json[\"']/i.test(block)) {\n      const open = block.indexOf('>') + 1;\n      const close = block.toLowerCase().lastIndexOf('<\\/script');\n      const body = block.slice(open, close);\n      const data = JSON.parse(body);\n    }\n  }\n}","flagged":false,"file":"scripts/build.mjs","language":"javascript","dir":"root"},
  {"name":"local JSON file","id":"VG070","code":"const body = fs.readFileSync('data.json', 'utf8');\nconst data = JSON.parse(body);","flagged":false,"file":"src/app.ts","language":"typescript","dir":"root"},
  {"name":"request JSON","id":"VG070","code":"const data = JSON.parse(req.body.data);","flagged":true,"file":"src/app.ts","language":"typescript","dir":"root"},
  {"name":"request JSON alias","id":"VG070","code":"const body = req.body.payload;\nconst data = JSON.parse(body);","flagged":true,"file":"src/app.ts","language":"typescript","dir":"root"},
  {"name":"request JSON-LD","id":"VG070","code":"const block = req.body.html;\nif (block.includes(\"application/ld+json\")) {\n const body = block.slice(1);\n const data = JSON.parse(body);\n}","flagged":true,"file":"src/app.ts","language":"typescript","dir":"root"},
  {"name":"pickle","id":"VG070","code":"data = pickle.loads(req_data)","flagged":true,"file":"src/app.py","language":"python","dir":"root"},
  {"name":"js-yaml 4 default loading","id":"VG141","code":"import yaml from 'js-yaml';\nconst fm = yaml.load(input) as Record<string, any>;","flagged":false,"file":"src/app.ts","language":"typescript","dir":"yaml4"},
  {"name":"js-yaml 4 default loading","id":"VG070","code":"import yaml from 'js-yaml';\nconst fm = yaml.load(input) as Record<string, any>;","flagged":false,"file":"src/app.ts","language":"typescript","dir":"yaml4"},
  {"name":"js-yaml 3 safe schema","id":"VG141","code":"import yaml from 'js-yaml';\nconst fm = yaml.load(input, { schema: yaml.JSON_SCHEMA });","flagged":false,"file":"src/app.ts","language":"typescript","dir":"yaml3"},
  {"name":"js-yaml 3 safe schema","id":"VG070","code":"import yaml from 'js-yaml';\nconst fm = yaml.load(input, { schema: yaml.JSON_SCHEMA });","flagged":false,"file":"src/app.ts","language":"typescript","dir":"yaml3"},
  {"name":"js-yaml 3 default loading","id":"VG141","code":"import yaml from 'js-yaml';\nconst fm = yaml.load(input);","flagged":true,"file":"src/app.ts","language":"typescript","dir":"yaml3"},
  {"name":"js-yaml 3 default loading","id":"VG070","code":"import yaml from 'js-yaml';\nconst fm = yaml.load(input);","flagged":true,"file":"src/app.ts","language":"typescript","dir":"yaml3"},
  {"name":"legacy locked js-yaml","id":"VG141","code":"import yaml from 'js-yaml';\nconst fm = yaml.load(input);","flagged":true,"file":"src/app.ts","language":"typescript","dir":"lockedOld"},
  {"name":"legacy locked js-yaml","id":"VG070","code":"import yaml from 'js-yaml';\nconst fm = yaml.load(input);","flagged":true,"file":"src/app.ts","language":"typescript","dir":"lockedOld"},
  {"name":"unsafe custom schema","id":"VG141","code":"import yaml from 'js-yaml';\nconst custom = yaml.DEFAULT_SCHEMA.extend([new yaml.Type('tag:yaml.org,2002:js/function', { kind: 'scalar', construct: (v: string) => v })]);\nconst fm = yaml.load(input, { schema: custom });","flagged":true,"file":"src/app.ts","language":"typescript","dir":"yaml4"},
  {"name":"unsafe custom schema","id":"VG070","code":"import yaml from 'js-yaml';\nconst custom = yaml.DEFAULT_SCHEMA.extend([new yaml.Type('tag:yaml.org,2002:js/function', { kind: 'scalar', construct: (v: string) => v })]);\nconst fm = yaml.load(input, { schema: custom });","flagged":true,"file":"src/app.ts","language":"typescript","dir":"yaml4"},
  {"name":"Python YAML loading","id":"VG141","code":"data = yaml.load(user_input)","flagged":true,"file":"src/app.py","language":"python","dir":"yaml4"},
  {"name":"Python YAML loading","id":"VG070","code":"data = yaml.load(user_input)","flagged":true,"file":"src/app.py","language":"python","dir":"yaml4"}
];

describe("rule precision", () => {
  for (const c of cases) {
    it(c.id + ": " + c.name, () => {
      const dir = dirs[c.dir];
      const rules = owaspRules.filter(r => r.id === c.id);
      const code = c.code.replaceAll("SECRET_VALUE", ["q8Zr", "5Lm2", "Vx9P", "t4Ns"].join(""));
      const findings = analyzeCode(code, c.language, undefined, join(dir, c.file), dir, rules)
        .filter(f => f.rule.id === c.id);
      assert.equal(findings.length > 0, c.flagged);
      if (c.id === "VG703" && c.flagged) assert.equal(findings[0].rule.severity, "critical");
    });
  }

  it("VG1130 description agrees with the advisory", () => {
    const rule = owaspRules.find(r => r.id === "VG1130")!;
    assert.match(rule.description, /all astro versions before 7\.2\.8/i);
  });

  it("lowers severity of ordinary code issues in test files", () => {
    const code = "const data = JSON.parse(req.body.data);";
    const severity = (file: string) => analyzeCode(code, "typescript", undefined, file, root, owaspRules)
      .find(f => f.rule.id === "VG070")?.rule.severity;
    assert.equal(severity(join(root, "src/app.ts")), "high");
    assert.equal(severity(join(root, "tests/app.test.ts")), "medium");
    assert.equal(severity("tests/app.test.ts"), "medium");
  });

  it("retains all rules", () => {
    assert(owaspRules.length >= 782);
    for (const id of ["VG010", "VG703", "VG441", "VG966", "VG1130", "VG872", "VG070", "VG141"]) {
      assert.equal(owaspRules.filter(r => r.id === id).length, 1, id);
    }
  });
});
