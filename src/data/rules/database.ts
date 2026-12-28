import type { SecurityRule } from "./types.js";

// Security rules for Supabase, Prisma, and Drizzle ORM
export const databaseRules: SecurityRule[] = [
  {
    id: "VG430",
    name: "Supabase Anon Key on Server",
    severity: "high",
    owasp: "A01:2025 Broken Access Control",
    description:
      "Using the anon/public key server-side with createClient bypasses Row Level Security. Use the service_role key, or use createServerClient from @supabase/ssr for cookie-based auth.",
    pattern: /(?<!createServer)createClient\s*\([\s\S]{0,200}?(?:NEXT_PUBLIC_SUPABASE_ANON_KEY|supabaseAnonKey)(?![\s\S]{0,300}?cookies)/g,
    languages: ["javascript", "typescript"],
    fix: "Use SUPABASE_SERVICE_ROLE_KEY on the server, or use createServerClient from @supabase/ssr for cookie-based auth with the anon key.",
    fixCode:
      '// Option 1: Service role key (admin access)\nconst supabase = createClient(\n  process.env.SUPABASE_URL!,\n  process.env.SUPABASE_SERVICE_ROLE_KEY!\n);\n\n// Option 2: SSR client with cookies (RLS-aware)\nimport { createServerClient } from "@supabase/ssr";\nconst supabase = createServerClient(url, anonKey, { cookies: { ... } });',
    compliance: ["SOC2:CC6.6", "HIPAA:§164.312(a)"],
  },
  // VG431 removed — "Supabase Missing RLS Warning" triggered on every single
  // supabase.from().select() call, creating extreme noise (1000+ hits in real projects).
  // RLS is a database-level config, not detectable from application code patterns.
  {
    id: "VG432",
    name: "Prisma Raw Query Injection (call-form)",
    severity: "critical",
    owasp: "A03:2025 Injection",
    description:
      "Prisma $queryRaw / $executeRaw invoked as a function with a non-Prisma.sql backtick string argument. The tagged-template form (prisma.$queryRaw`...${var}...`) is auto-parameterized by Prisma and is safe; the call-form (prisma.$queryRaw(`...${var}...`)) interpolates the variable in JS first and bypasses parameterization. Prisma rejects the non-Prisma.sql call-form at runtime, but if it slipped past review it would be a critical injection vector.",
    pattern: /\.\$(?:queryRaw|executeRaw)\s*\(\s*`[^`]*\$\{(?!Prisma\.)/g,
    languages: ["javascript", "typescript"],
    fix: "Use the tagged-template form (prisma.$queryRaw`SELECT ... ${var}`) or wrap the argument in Prisma.sql (prisma.$queryRaw(Prisma.sql`SELECT ... ${var}`)). Both are auto-parameterized.",
    fixCode:
      "// Tagged template (preferred — auto-parameterized)\nconst rows = await prisma.$queryRaw`SELECT * FROM users WHERE id = ${userId}`;\n\n// Or with Prisma.sql wrapper\nimport { Prisma } from \"@prisma/client\";\nconst rows = await prisma.$queryRaw(Prisma.sql`SELECT * FROM users WHERE id = ${userId}`);",
    compliance: ["SOC2:CC7.1", "PCI-DSS:Req6.5.1"],
  },
  {
    id: "VG433",
    name: "Prisma queryRawUnsafe Usage",
    severity: "critical",
    owasp: "A03:2025 Injection",
    description:
      "$queryRawUnsafe and $executeRawUnsafe pass raw SQL strings without parameterization. Extremely dangerous with user input.",
    pattern: /\.\$(?:queryRawUnsafe|executeRawUnsafe)\s*\(/g,
    languages: ["javascript", "typescript"],
    fix: "Replace with $queryRaw using Prisma.sql tagged template.",
    fixCode:
      "const result = await prisma.$queryRaw(\n  Prisma.sql`SELECT * FROM users WHERE id = ${userId}`\n);",
    compliance: ["SOC2:CC7.1", "PCI-DSS:Req6.5.1"],
  },
  {
    id: "VG434",
    name: "Drizzle sql.raw() Injection",
    severity: "critical",
    owasp: "A03:2025 Injection",
    description:
      "sql.raw() interpolated into an executed Drizzle query bypasses parameter binding, enabling SQL injection. Drizzle's sql`${value}` tag binds interpolations safely — only sql.raw() escapes that.",
    pattern: /(?:db\.execute|db\.run|db\.get|db\.all)\s*\(\s*sql`[^`]*\$\{\s*sql\.raw\b/g,
    languages: ["javascript", "typescript"],
    fix: "Avoid sql.raw() with dynamic input. Use bound ${value} interpolation, or restrict raw fragments to a hardcoded allowlist of column/table identifiers.",
    fixCode:
      'import { sql } from "drizzle-orm";\n\nconst result = await db.execute(\n  sql`SELECT * FROM users WHERE id = ${sql.placeholder("id")}`,\n  { id: userId }\n);',
    compliance: ["SOC2:CC7.1", "PCI-DSS:Req6.5.1"],
  },
  {
    id: "VG435",
    name: "Database URL Client Exposure",
    severity: "critical",
    owasp: "A07:2025 Sensitive Data Exposure",
    description:
      "DATABASE_URL or DIRECT_URL is accessed in client-side code. This exposes your database connection string to the browser.",
    pattern: /["']use client["'][\s\S]{0,500}?process\.env\.(?:DATABASE_URL|DIRECT_URL)/g,
    languages: ["javascript", "typescript"],
    fix: "Never access database URLs in client components. Use Server Components or API routes.",
    fixCode:
      "// Access database only server-side (no 'use client')\nexport default async function Page() {\n  const data = await prisma.user.findMany();\n  return <UserList users={data} />;\n}",
    compliance: ["SOC2:CC6.1", "PCI-DSS:Req2.3", "HIPAA:§164.312(a)"],
  },
  {
    id: "VG436",
    name: "NEXT_PUBLIC Database URL",
    severity: "critical",
    owasp: "A07:2025 Sensitive Data Exposure",
    description:
      "Database URL is prefixed with NEXT_PUBLIC_, exposing it in the client bundle.",
    pattern:
      /NEXT_PUBLIC_\w*(?:DATABASE|DB|POSTGRES|MYSQL|MONGO|REDIS|SUPABASE_DB)\w*URL\s*=/gi,
    languages: ["javascript", "typescript", "shell"],
    fix: "Remove NEXT_PUBLIC_ prefix. Database URLs must only be server-side.",
    fixCode:
      "# WRONG: exposed to client\n# NEXT_PUBLIC_DATABASE_URL=postgresql://...\n\n# CORRECT: server-side only\nDATABASE_URL=postgresql://...",
    compliance: ["SOC2:CC6.1", "PCI-DSS:Req2.3", "HIPAA:§164.312(a)"],
  },
  {
    id: "VG437",
    name: "Supabase Service Role / Secret Key in Client",
    severity: "critical",
    owasp: "A07:2025 Sensitive Data Exposure",
    description:
      "A Supabase key that bypasses Row Level Security is reachable from client-side code: the legacy SUPABASE_SERVICE_ROLE_KEY, the new secret key (SUPABASE_SECRET_KEY / an sb_secret_… literal — Supabase retires the legacy anon and service_role keys by the end of 2026), or a \"use client\" file that imports the module holding the admin client (supabase/admin, supabaseAdmin, service-role). Anything a client component imports is bundled for the browser, so the key or the admin client ships with it and grants full database access.",
    pattern: /["']use client["'][\s\S]{0,500}?(?:SUPABASE_SERVICE_ROLE_KEY|SERVICE_ROLE|SUPABASE_SECRET_KEY|sb_secret_[A-Za-z0-9_-]{8,}|from\s+["'][^"'\n]*(?:supabase[\/._-]admin|supabaseAdmin|service[-_]?role)(?:\.[jt]s)?["'])/g,
    languages: ["javascript", "typescript"],
    fix: "Never use the service role or secret key in client code, and never import the admin-client module from a client component. Add `import \"server-only\"` to the module that creates the admin client so the build fails if a client file reaches it.",
    fixCode:
      '// lib/supabase/admin.ts — server-side only\nimport "server-only";\nexport const adminClient = createClient(url, process.env.SUPABASE_SECRET_KEY!);',
    compliance: ["SOC2:CC6.1", "HIPAA:§164.312(a)"],
  },
  {
    id: "VG438",
    name: "Supabase Public Storage Bucket",
    severity: "high",
    owasp: "A01:2025 Broken Access Control",
    description:
      "Supabase storage bucket created with public: true. Without proper RLS policies, all files are accessible to anyone.",
    pattern: /createBucket\s*\(\s*['"][^'"]+['"]\s*,\s*\{[\s\S]{0,200}?public\s*:\s*true/g,
    languages: ["javascript", "typescript"],
    fix: "Add storage RLS policies in Supabase Dashboard. Limit file types and sizes.",
    fixCode:
      '// Create bucket with auth requirement\nconst { data } = await supabase.storage.createBucket("avatars", {\n  public: false, // require auth\n  fileSizeLimit: 5 * 1024 * 1024, // 5MB\n  allowedMimeTypes: ["image/png", "image/jpeg"],\n});',
    compliance: ["SOC2:CC6.1"],
  },
  {
    id: "VG439",
    name: "Postgres View Without SECURITY INVOKER",
    severity: "high",
    owasp: "A01:2025 Broken Access Control",
    description:
      "PostgreSQL view is created without security_invoker = true. By default, views execute with the permissions of the view creator (SECURITY DEFINER), bypassing Row Level Security policies. In Supabase and any RLS-dependent system, this silently exposes all rows to any user who can query the view.",
    pattern: /CREATE\s+(?:OR\s+REPLACE\s+)?VIEW\s+\S(?:(?!security_invoker\s*=\s*true)[\s\S]){4,}?(?:AS\s+SELECT)/gi,
    languages: ["sql"],
    fix: "Add WITH (security_invoker = true) to all views that should respect RLS policies.",
    fixCode:
      '-- GOOD: view respects RLS\nCREATE VIEW user_orders\n  WITH (security_invoker = true)\n  AS SELECT * FROM orders;\n\n-- BAD: bypasses RLS\n-- CREATE VIEW user_orders AS SELECT * FROM orders;',
    compliance: ["SOC2:CC6.1"],
  },
  {
    id: "VG448",
    name: "Supabase RPC Call May Bypass RLS",
    severity: "high",
    owasp: "A01:2025 Broken Access Control",
    description:
      "supabase.rpc() calls execute PostgreSQL functions which may bypass Row Level Security if the function is defined as SECURITY DEFINER or if called with the service role key. Ensure the function uses SECURITY INVOKER or validate permissions manually.",
    pattern: /supabase\.rpc\s*\(\s*["']\w+["']/g,
    languages: ["javascript", "typescript"],
    fix: "Ensure PostgreSQL functions called via rpc() use SECURITY INVOKER, or add explicit permission checks. Never call rpc() with the service role key from client-accessible code.",
    fixCode:
      '-- PostgreSQL: use SECURITY INVOKER\nCREATE OR REPLACE FUNCTION get_user_data(user_id uuid)\nRETURNS TABLE (id uuid, name text)\nLANGUAGE sql\nSECURITY INVOKER  -- respects RLS!\nAS $$\n  SELECT id, name FROM users WHERE id = user_id;\n$$;\n\n// TypeScript: call with anon key (not service role)\nconst { data } = await supabase.rpc("get_user_data", { user_id: userId });',
    compliance: ["SOC2:CC6.1"],
  },
  {
    id: "VG1002",
    name: "MongoDB NoSQL Injection via Query Operators",
    severity: "high",
    owasp: "A02:2025 Injection",
    description:
      "MongoDB query operators ($where, $regex, $gt, $ne, $nin) used in database queries may be vulnerable to NoSQL injection if user input is passed directly without validation. Attackers can manipulate query logic to bypass authentication or extract data.",
    pattern: /\.(find|findOne|updateOne|deleteOne|aggregate)\(\s*\{[^}]*(\$where|\$regex|\$gt|\$ne|\$nin)/g,
    languages: ["javascript", "typescript"],
    fix: "Validate and sanitize all user input before using it in MongoDB queries. Use a schema validation library (zod, joi) to ensure query parameters match expected types. Never pass raw request body directly to MongoDB queries.",
    fixCode:
      'import { z } from "zod";\n\n// Validate input before query\nconst schema = z.object({ id: z.string().regex(/^[a-f0-9]{24}$/) });\nconst { id } = schema.parse(req.body);\n\n// Safe query — no raw operators from user input\nconst user = await db.collection("users").findOne({ _id: new ObjectId(id) });',
    compliance: ["SOC2:CC7.1", "PCI-DSS:Req6.5.1"],
  },
  {
    id: "VG1011",
    name: "Drizzle sql.identifier() / .as() with User Input",
    severity: "critical",
    owasp: "A02:2025 Injection",
    description:
      "Drizzle ORM's sql.identifier() and .as() accept raw strings for table/column names and aliases. Unlike sql`` tagged templates (which parameterize values), these functions interpolate directly into the SQL string. If user input reaches sql.identifier() or .as(), attackers can inject arbitrary SQL fragments — including UNION SELECT, subqueries, or DDL statements — bypassing ORM-level protections entirely.",
    pattern:
      /(?:sql\.identifier|\.as)\s*\(\s*[^\s"'`)][^)]*(?:req\.|params\.|query\.|body\.|input|args|user|ctx\.|formData|searchParams)/gi,
    languages: ["javascript", "typescript"],
    fix: "Never pass user input to sql.identifier() or .as(). Use a strict allowlist of valid table/column names and validate against it.",
    fixCode:
      'import { sql } from "drizzle-orm";\n\n// BAD: user input in identifier\nconst col = req.query.sortBy;\ndb.select().from(sql.identifier(col)); // SQL injection!\n\n// GOOD: allowlist valid identifiers\nconst ALLOWED_COLUMNS = ["name", "email", "created_at"] as const;\nconst col = ALLOWED_COLUMNS.find(c => c === req.query.sortBy);\nif (!col) throw new Error("Invalid column");\ndb.select().from(users).orderBy(users[col]);',
    compliance: ["SOC2:CC7.1", "PCI-DSS:Req6.5.1"],
  },
  {
    id: "VG1073",
    name: "Drizzle sql.raw / sql.identifier with Interpolation or Concatenation (CVE-2026-39356 follow-on)",
    severity: "critical",
    owasp: "A02:2025 Injection",
    description:
      "A sql.raw(...) or sql.identifier(...) call receives either a backtick template with ${...} interpolation or a string built with + concatenation. Both bypass Drizzle's parameterizer — the constructed string is fed straight into the executed query, exposing the same identifier-escape gap CVE-2026-39356 patched (drizzle-orm < 0.45.2 / 1.0.0-beta.20). On older builds it is a hard SQL injection; on patched builds sql.raw still has no escape at all. The supported safe shape is the tagged template `sql`... ${value}`` (auto-parameterized) plus a strict allowlist for any identifier the caller must vary. Distinct from VG1011, which catches the variable-name form sql.identifier(req.X) only; this rule covers the template-literal and string-concatenation shapes plus the previously-uncovered sql.raw call.",
    pattern:
      /\bsql\s*\.\s*(?:raw|identifier)\s*\(\s*(?:`[^`]{0,400}\$\{|[\s\S]{0,200}?(?<![=!<>])\+(?!\+|=))/g,
    languages: ["javascript", "typescript"],
    fix: "Replace sql.raw / sql.identifier interpolation with the tagged-template form sql`... ${value}` (auto-parameterized) for values, and a hardcoded allowlist for any table/column identifier you must vary by request. Upgrade drizzle-orm to 0.45.2+ (stable) or 1.0.0-beta.20+ (beta) to close the escape gap covered by VG1052.",
    fixCode:
      "// BAD — template-literal interpolation feeds attacker input straight in\nawait db.execute(sql.raw(`SELECT * FROM ${table} WHERE id = ${id}`));\n\n// BAD — string concatenation into sql.raw\nawait db.execute(sql.raw('SELECT * FROM users WHERE name = \\'' + name + '\\''));\n\n// GOOD — tagged template auto-parameterizes the value\nimport { sql } from 'drizzle-orm';\nawait db.execute(sql`SELECT * FROM users WHERE id = ${id}`);\n\n// GOOD — strict allowlist when the identifier really must vary\nconst ALLOWED_TABLES = ['users', 'orders'] as const;\nif (!ALLOWED_TABLES.includes(table as never)) throw new Error('Invalid table');\nawait db.execute(sql`SELECT * FROM ${sql.identifier(table)}`);",
    compliance: ["SOC2:CC7.1", "PCI-DSS:Req6.5.1"],
    exploit:
      "Attacker controls a request field that becomes the value of `table` or `id`. A payload like `users WHERE 1=1; DROP TABLE users; --` is concatenated into the raw query string; Drizzle hands the whole string to the driver and the driver executes the injected statements with the application's database role.",
  },
];
