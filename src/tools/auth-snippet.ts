/**
 * Framework-aware authentication snippets for exact-edit suggestions.
 * Picks Supabase / Clerk / Auth.js / Express from file and project context
 * so a Supabase app is never handed a Clerk import.
 */

import { existsSync, readFileSync } from "fs";
import { join } from "path";
import { findProjectRoot } from "../utils/project-root.js";

export type AuthFramework = "supabase" | "clerk" | "nextauth" | "express" | "generic";

export interface AuthSnippet {
  framework: AuthFramework;
  lines: string[];
  imports: string[];
}

function readPackageDeps(filePath?: string): Set<string> {
  const names = new Set<string>();
  if (!filePath) return names;
  try {
    const root = findProjectRoot(filePath);
    const pkgPath = join(root, "package.json");
    if (!existsSync(pkgPath)) return names;
    const pkg = JSON.parse(readFileSync(pkgPath, "utf-8")) as {
      dependencies?: Record<string, string>;
      devDependencies?: Record<string, string>;
    };
    for (const section of [pkg.dependencies, pkg.devDependencies]) {
      for (const name of Object.keys(section ?? {})) names.add(name);
    }
  } catch {
    // Best-effort: fall back to file-content detection.
  }
  return names;
}

export function detectAuthFramework(code: string, filePath?: string): AuthFramework {
  const deps = readPackageDeps(filePath);
  const haystack = `${code}\n${[...deps].join("\n")}`;

  if (
    deps.has("@supabase/supabase-js") ||
    deps.has("@supabase/ssr") ||
    /@supabase\/(?:supabase-js|ssr)/.test(code) ||
    /\bsupabase\b/.test(code)
  ) {
    return "supabase";
  }
  if (deps.has("@clerk/nextjs") || /@clerk\//.test(haystack)) return "clerk";
  if (deps.has("next-auth") || deps.has("@auth/core") || /next-auth|getServerSession/.test(haystack)) {
    return "nextauth";
  }
  if (deps.has("express") || /(?:app|router)\.(?:get|post|put|delete|patch)\s*\(/.test(code)) {
    return "express";
  }
  return "generic";
}

export interface AuthSnippetOptions {
  code?: string;
  requestName?: string;
}

function usesSupabaseSsr(code: string): boolean {
  return /@supabase\/ssr|createServerClient\s*\(|from\s+["'][^"']*supabase\/server["']/.test(code);
}

export function authSnippetFor(framework: AuthFramework, opts: AuthSnippetOptions = {}): AuthSnippet {
  switch (framework) {
    case "supabase": {
      const reqName = opts.requestName === undefined
        ? "request"
        : (/^[A-Za-z_$][\w$]*$/.test(opts.requestName) ? opts.requestName : "");
      if ((opts.code && usesSupabaseSsr(opts.code)) || (opts.requestName !== undefined && !reqName)) {
        return {
          framework,
          imports: [
            'import { createServerClient } from "@supabase/ssr"',
            'import { cookies } from "next/headers"',
          ],
          lines: [
            "const cookieStore = await cookies();",
            "const supabaseAuth = createServerClient(process.env.NEXT_PUBLIC_SUPABASE_URL!, process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY!, { cookies: { getAll: () => cookieStore.getAll(), setAll: () => {} } });",
            "const { data: { user } } = await supabaseAuth.auth.getUser();",
            'if (!user) return new Response("Unauthorized", { status: 401 });',
          ],
        };
      }
      return {
        framework,
        imports: [],
        lines: [
          `const authHeader = ${reqName}.headers.get("authorization");`,
          'const token = authHeader?.replace(/^Bearer\\s+/i, "");',
          'if (!token) return new Response("Unauthorized", { status: 401 });',
          "const { data: { user }, error: authError } = await supabase.auth.getUser(token);",
          'if (authError || !user) return new Response("Unauthorized", { status: 401 });',
        ],
      };
    }
    case "clerk":
      return {
        framework,
        imports: ['import { auth } from "@clerk/nextjs/server"'],
        lines: [
          "const { userId } = await auth();",
          'if (!userId) return new Response("Unauthorized", { status: 401 });',
        ],
      };
    case "nextauth":
      return {
        framework,
        imports: ['import { getServerSession } from "next-auth"'],
        lines: [
          "const session = await getServerSession();",
          'if (!session) return new Response("Unauthorized", { status: 401 });',
        ],
      };
    case "express":
      return {
        framework,
        imports: [],
        lines: [
          'if (!req.user && !req.session?.user) return res.status(401).json({ error: "Unauthorized" });',
        ],
      };
    default:
      return {
        framework: "generic",
        imports: [],
        lines: [
          "const session = await getSession();",
          'if (!session?.user) return new Response("Unauthorized", { status: 401 });',
        ],
      };
  }
}

const HANDLER_RE =
  /(?:export\s+)?(?:async\s+)?function\s+[\w$]+\s*\(|(?:app|router)\.(?:get|post|put|delete|patch|use)\s*\(/;

/**
 * Locate the route-handler signature that encloses `line` (1-based) and the
 * line that opens its body. Returns null when the finding is not inside a
 * Next.js route handler.
 */
export function findHandlerBodyOpen(
  lines: string[],
  line: number,
): { signatureIndex: number; braceIndex: number; bodyIndent: string } | null {
  const start = Math.min(Math.max(line - 1, 0), lines.length - 1);
  let signatureIndex = -1;
  for (let i = start; i >= 0; i--) {
    if (HANDLER_RE.test(lines[i] ?? "")) {
      signatureIndex = i;
      break;
    }
  }
  if (signatureIndex < 0) return null;

  for (let i = signatureIndex; i < lines.length; i++) {
    const text = lines[i] ?? "";
    const brace = text.indexOf("{");
    if (brace >= 0) {
      const indentMatch = (lines[i + 1] ?? "").match(/^(\s*)/);
      const bodyIndent = indentMatch && indentMatch[1].length > 0
        ? indentMatch[1]
        : `${(text.match(/^(\s*)/)?.[1] ?? "")}  `;
      return { signatureIndex, braceIndex: i, bodyIndent };
    }
  }
  return null;
}

function usesServiceRoleClient(code: string): boolean {
  return /(?:SUPABASE_SERVICE_ROLE_KEY|SUPABASE_SECRET_KEY|sb_secret_)/.test(code);
}

function hasRequestBoundSupabaseAuth(body: string, code: string): boolean {
  if (/getUser\s*\(\s*[^)\s]/.test(body)) return true;
  // A service_role client has no caller identity unless the request token is passed in.
  if (usesServiceRoleClient(code)) return false;
  const cookieBound =
    /(?:createServerClient\s*\(|@supabase\/ssr|cookies\s*\()/.test(code) ||
    /from\s+["'][^"']*supabase\/server["']/.test(code);
  return cookieBound && /(?:getUser\s*\(|supabase\.auth)/.test(body);
}

/** True when the handler body around `line` already contains an auth guard. */
export function handlerBodyHasAuth(code: string, line: number): boolean {
  const lines = code.split("\n");
  const loc = findHandlerBodyOpen(lines, line);
  if (!loc) return false;
  const body = lines.slice(loc.braceIndex, Math.min(lines.length, loc.braceIndex + 40)).join("\n");
  if (/(?:auth\s*\(|getServerSession|currentUser\s*\(|requireAuth|getSession\s*\()/.test(body)) return true;
  if (/(?:getUser\s*\(|supabase\.auth)/.test(body)) return hasRequestBoundSupabaseAuth(body, code);
  return false;
}

/** First parameter name of the handler enclosing `line`, or empty when the handler takes none. */
export function handlerRequestName(code: string, line: number): string {
  const lines = code.split("\n");
  const loc = findHandlerBodyOpen(lines, line);
  if (!loc) return "";
  const signature = lines.slice(loc.signatureIndex, loc.braceIndex + 1).join(" ");
  const m = /\(\s*([A-Za-z_$][\w$]*)/.exec(signature);
  return m?.[1] ?? "";
}

export function missingImports(code: string, imports: string[]): string[] {
  return imports.filter((imp) => {
    const from = /from\s+["']([^"']+)["']/.exec(imp)?.[1];
    return from ? !code.includes(from) : !code.includes(imp);
  });
}
