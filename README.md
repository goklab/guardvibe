# GuardVibe: Vibe Coding Security Scanner and MCP Server

<p align="center">
  <a href="https://www.npmjs.com/package/guardvibe"><img src="https://img.shields.io/npm/v/guardvibe" alt="npm version"></a>
  <a href="https://www.npmjs.com/package/guardvibe"><img src="https://img.shields.io/npm/dt/guardvibe" alt="npm downloads"></a>
  <a href="https://github.com/goklab/guardvibe/stargazers"><img src="https://img.shields.io/github/stars/goklab/guardvibe?style=flat" alt="GitHub stars"></a>
  <a href="https://opensource.org/licenses/Apache-2.0"><img src="https://img.shields.io/badge/License-Apache%202.0-blue.svg" alt="License: Apache-2.0"></a>
  <a href="https://github.com/goklab/guardvibe/actions/workflows/ci.yml"><img src="https://github.com/goklab/guardvibe/actions/workflows/ci.yml/badge.svg" alt="Node.js CI"></a>
  <a href="https://www.npmjs.com/package/guardvibe"><img src="https://img.shields.io/badge/provenance-verified-brightgreen" alt="npm provenance"></a>
  <a href="https://codecov.io/gh/goklab/guardvibe"><img src="https://codecov.io/gh/goklab/guardvibe/graph/badge.svg" alt="codecov"></a>
  <a href="https://scorecard.dev/viewer/?uri=github.com/goklab/guardvibe"><img src="https://api.scorecard.dev/projects/github.com/goklab/guardvibe/badge" alt="OpenSSF Scorecard"></a>
  <a href="https://mcpservers.org/servers/goklab/guardvibe"><img src="https://mcpservers.org/badge.svg" alt="Listed on mcpservers.org"></a>
</p>

<p align="center">
  <a href="https://www.guardvibe.dev">https://www.guardvibe.dev</a>
</p>

<p align="center">
  <b>Vibe coding security scanner and MCP server for Claude Code, Cursor and Codex.</b><br>
  782 rules, 39 tools, daily CVE intel beyond your model's training cutoff, whole-repo scanning, and secure_prompt checks before code generation. Runs locally; your code is not uploaded by default. GuardVibe checks npm for updates and makes public CVE/advisory and package-registry lookups. Only the optional deep scan sends code to an LLM provider, and only if you configure an API key. See the <a href="https://github.com/goklab/guardvibe/blob/main/docs/configuration.md#security-model">security model</a> for details.
</p>

<p align="center">
  <img src="https://raw.githubusercontent.com/goklab/guardvibe/main/docs/assets/demo.png" alt="GuardVibe terminal scan demo" width="900">
</p>

## Quick Start

Scan a project right now — no install, no account ([network use](https://github.com/goklab/guardvibe/blob/main/docs/configuration.md#security-model)):

```bash
npx guardvibe scan .
```

Wire it into your AI coding agent (one line each):

```bash
npx guardvibe init claude    # Claude Code — .mcp.json + auto-scan hooks + CLAUDE.md
npx guardvibe init cursor    # Cursor — .cursor/mcp.json + .cursorrules
```

Gemini CLI, Codex, VS Code (Copilot), Windsurf, all platforms at once, pre-commit hook and GitHub Actions: **[Platform setup →](https://github.com/goklab/guardvibe/blob/main/docs/platforms.md)**

---

> **Deterministic security MCP for vibe coding.**
> No matter how good your coding agent gets, it can't know the CVE published after its training cutoff, it can't deterministically guarantee the same check every run, it can't hold your whole repo in context, and it can't objectively review its own code. GuardVibe does all four — the deterministic, post-cutoff-current, whole-repo, author-independent verification layer for AI-written code.

- **🗓️ Knows what your AI doesn't.** CVE rules refreshed **daily** from GHSA / OSV.dev / CISA KEV — GuardVibe flags vulnerable dependencies published *after* your model's training cutoff. (391 CVE rules, `npm run intel` daily triage.)
- **🎯 Deterministic, not probabilistic.** Same code = same result, every run (content-hashed). Your AI guesses; GuardVibe doesn't.
- **🗺️ Sees the whole repo.** Cross-file taint + auth-coverage across every route — catches the unprotected endpoint your agent's narrow context missed.
- **🔍 An independent second pair of eyes.** The thing that wrote the code can't review itself. GuardVibe is the outside checker on AI-written code — in the loop *while* your AI codes (real-time edit hook), not after.
- **⬅️ NEW: Starts before the first line of code.** Most scanners, including your agent reviewing itself, run *after* the code exists. [`secure_prompt`](https://github.com/goklab/guardvibe/blob/main/docs/tools.md#prompt-level-security-shift-left) acts *before*: it analyzes the coding prompt itself, detects the stack and attack surfaces it implies, and embeds severity-ranked GuardVibe requirements into the prompt your AI executes. This helps reduce common security issues before code is written. Deterministic, zero LLM calls — and if the prompt is already secure, it passes through untouched.

**The security MCP built for vibe coding.** 782 security rules, 39 tools covering the entire AI-generated code journey — from the prompt itself to production deployment.

Works with **Claude Code, Cursor, Gemini CLI, Codex, VS Code (Copilot), Windsurf**, and any MCP-compatible coding agent.

## Why a tool, when your AI is so good?

"More rules" was never the moat — a strong model already knows most security rules by heart. What it *can't* do is be deterministic, know the CVE published after its training cutoff, hold your whole repo in context, or objectively review the code it just wrote. Those four gaps are structural; they don't close as models improve. GuardVibe is the layer that fills them — running *while* your AI codes, not in a separate audit later. And since v3.19, it runs *before* your AI codes too: `secure_prompt` rewrites the task itself so the security requirements are in the prompt, not in the post-mortem.

## Why GuardVibe

Most security tools are built for enterprise security teams. GuardVibe is built for **you** — the developer using AI to build and ship web apps fast.

- **782 security rules, 39 tools** purpose-built for the stacks AI agents generate
- **Zero setup friction** — `npx guardvibe` and you're scanning
- **No account required** — runs locally, no API keys needed for standard scans; your code is not uploaded unless you use the optional deep scan ([network use](https://github.com/goklab/guardvibe/blob/main/docs/configuration.md#security-model))
- **Understands your stack** — not generic SAST, but rules that know Next.js, Supabase, Stripe, Clerk, and the tools you actually use
- **CVE version intelligence** — detects 391 known vulnerable package versions in package.json, refreshed every day from GHSA / OSV.dev / CISA KEV
- **AI agent & MCP security** — detects MCP server vulnerabilities, tool-description prompt injection (OWASP MCP Top 10), model-controlled sandbox-disable flags, excessive AI permissions, indirect prompt injection
- **Auto-fix suggestions** — `fix_code` tool returns concrete patches and structured edits the AI agent can apply mechanically. Coverage: hardcoded credentials → env-var migration; public-prefix LLM keys (`NEXT_PUBLIC_/VITE_/EXPO_PUBLIC_/REACT_APP_`) → prefix removal; CORS wildcards → env allowlist; `dangerouslyAllowBrowser` flags → drop; sandbox bypass flags (`unsafe`/`noSandbox`/`allowEval`) → drop; agent loops → add `maxSteps`; raw-HTML React props → `<ReactMarkdown>`; missing auth checks → insert auth guard; SQL injection → parameterized queries; missing rate limiters / CSRF / security headers → snippet templates.
- **Pre-commit hook** — block insecure code before it reaches your repo
- **CI/CD ready** — GitHub Actions workflow with SARIF upload to Security tab
- **Agent-friendly output** — JSON format for AI agents, Markdown for humans, SARIF for CI/CD
- **Plugin system** — extend with community rule packs
- **Taint analysis that knows sanitizers** — dataflow stops at DOMPurify, escape functions and parameterized queries, so sanitized paths don't raise findings
- **One score for the whole project** — code, dependencies, config, secrets, auth coverage and taint analysis all count toward it

## What's new

- **v3.110.2** — Improved login prompt and messages. Updated scoring and lockfile checks.

- **v3.110.1** — Improved rule precision; login and status output no longer show any part of the key

- **v3.110.0** — Optional dashboard sync for CLI and MCP, login and logout commands, --exclude for directory scans
- **v3.109.1** — Internal refactor of SARIF reporting; documentation updates.
- **v3.109.0** — Exact-version malware IOCs for four trojanized MCP server forks (mcp-sequential-thinking-kit, mcp-memory-kit, mcp-everything-kit, mcp-filesystem-kit) and mcp-usdt-invoice
- **v3.108.0** — Exact-version malware IOCs for @dforge-core/dforge-mcp, gadgethumans-mcp, @ironwallet/mcp-server, sanka-baileyss and @oneprolabs/hyperbdr-workflow

New CVE rules ship almost every day. Full history: [CHANGELOG.md](https://github.com/goklab/guardvibe/blob/main/CHANGELOG.md) · [Releases](https://github.com/goklab/guardvibe/releases)

## How GuardVibe Compares

GuardVibe is purpose-built for the AI coding workflow. Traditional tools are excellent for enterprise CI/CD pipelines — GuardVibe fills a different gap.

| Capability | GuardVibe | Other SAST / dependency scanners |
|-----------|-----------|-----------------|
| Runs inside AI agents (MCP) | Native | Varies by tool |
| Setup | `npx guardvibe`, no account | Varies by tool |
| Vibecoding stack rules (Next.js, Supabase, Clerk, tRPC, Hono) | 100+ dedicated | Varies by tool |
| AI/LLM security (prompt injection, MCP, tool abuse) | 68 rules | Varies by tool |
| AI host security (CVE-2025-59536, CVE-2026-21852) | `guardvibe doctor` | Varies by tool |
| Auto-fix suggestions for AI agents | `fix_code` tool | Varies by tool |
| CVE version detection | 391 packages, refreshed daily | Common in dependency scanners |
| Compliance mapping (SOC2, PCI-DSS, HIPAA) | Built-in (mapping only, not a certification) | Varies by tool |
| SARIF CI/CD export | Yes | Common |
| Rule count | 782 (focused, 68 AI-native) | Varies by tool |

Capabilities of other tools change over time; check each tool's current documentation.

**When to use GuardVibe:** You're building with AI agents and want security scanning integrated into your coding workflow — no dashboard, no account, no CI setup.

**When to use traditional tools:** You need deep AST analysis, enterprise dashboards, org-wide policy enforcement, or coverage across hundreds of languages.

## Security Rules (782 rules across 25 modules)

The full breakdown by category. What each area covers in depth: **[Rules & coverage →](https://github.com/goklab/guardvibe/blob/main/docs/rules.md)**

| Category | Rules | Coverage |
|----------|-------|----------|
| Core OWASP | 39 | SQL injection, XSS, CSRF, command injection, CORS, SSRF, hardcoded secrets |
| Next.js App Router | 18 | Server Actions, secret exposure, auth bypass, CSP, redirects |
| Auth (Clerk / Auth.js / Supabase Auth) | 17 | Middleware, secret keys, session storage, role checks, SSR cookies |
| Database (Supabase / Prisma / Drizzle) | 13 | Raw queries, client exposure, service role leaks, NoSQL injection, Drizzle identifier injection (CVE-2026-39356) |
| OWASP API Security | 11 | BOLA/IDOR, mass assignment, pagination, rate limiting, error leaks |
| Modern Stack | 47 | Zod, tRPC, Hono, GraphQL, Uploadthing, Turso, Convex, OAuth, CSP, webhooks, AI SDK, React Server Action validation (React2Shell) |
| Deployment Config | 21 | Vercel, Next.js config, Docker Compose, Fly, Render, Netlify, Cloudflare, K8s secrets |
| Payments (Stripe / Polar / Lemon) | 9 | Webhook signatures, key exposure, price manipulation |
| Services (Resend / Upstash / Pinecone / PostHog) | 11 | API key leaks, PII tracking, email injection |
| Web Security | 20 | Webhooks, CSP, .env safety, AI key exposure, cookie handling |
| React Native / Expo | 10 | AsyncStorage secrets, deep links, ATS, hardcoded URLs |
| Firebase | 7 | Firestore rules, admin SDK, storage, custom tokens |
| AI / LLM Security | 33 | Prompt injection, MCP SSRF, excessive agency, indirect injection |
| **AI Host Security** | **14** | **CVE-2025-59536 hook injection, CVE-2026-21852 base URL hijack, MCP config audit** |
| **AI Tool Runtime** | **14** | **MCP tool output sanitization, obfuscated descriptions, safety bypass** |
| CVE Version Intelligence | 391 | Known vulnerable versions in package.json — incl. Vite dev-server cmd injection (CVE-2024-52011), React Router 7 cluster (CVE-2026-33245/42211/42342), DOMPurify XSS (CVE-2026-47423), Better Auth bypass (CVE-2026-45340), Axios supply-chain backdoor |
| Shell / Bash | 5 | Pipe to bash, chmod 777, rm -rf, sudo password |
| SQL | 4 | DROP/DELETE without WHERE, stacked queries, GRANT ALL |
| Supply Chain | 35 | Malicious install scripts, lockfile integrity, dependency confusion, typosquat detection |
| Go | 6 | SQL injection, command injection, template escaping |
| Dockerfile | 7 | Root user, secrets in ENV, untagged images, non-root user |
| CI/CD (GitHub Actions) | 8 | Secrets interpolation, unpinned actions, write-all permissions |
| Terraform | 6 | Public S3, open security groups, IAM wildcards |
| Advanced Security | 31 | ReDoS, CRLF injection, race conditions, XXE, brute force, audit logging |
| Other Services | 5 | AWS, GCP, MongoDB, Convex, Sentry, Twilio |

### CVE Version Intelligence (391 CVEs, refreshed daily)

Known vulnerable package versions, refreshed **daily** from GHSA / OSV.dev / CISA KEV — the full list by ecosystem is in **[Rules & coverage →](https://github.com/goklab/guardvibe/blob/main/docs/rules.md#cve-version-intelligence)**.

## CLI Commands

Every command and option (`scan`, `check`, `diff`, `audit`, `secure-this`, `doctor`, `deep-scan`, `slopscan`, `--format agent`, `--fail-on`, …): **[MCP tools & CLI reference →](https://github.com/goklab/guardvibe/blob/main/docs/tools.md#cli-commands)**

## Documentation

| Guide | What's inside |
|-------|---------------|
| [Platform setup](https://github.com/goklab/guardvibe/blob/main/docs/platforms.md) | Claude Code, Cursor, Gemini CLI, Codex, VS Code (Copilot), Windsurf, all platforms at once, pre-commit hook, CI/CD (GitHub Actions) |
| [MCP tools & CLI](https://github.com/goklab/guardvibe/blob/main/docs/tools.md) | All 39 MCP tools, slopsquat / hallucinated-package detection, CLI commands & options, prompt-level security (shift left) with `secure_prompt` |
| [Rules & coverage](https://github.com/goklab/guardvibe/blob/main/docs/rules.md) | What GuardVibe scans, 782 rules across 25 modules, how it works, performance, GuardVibe scans itself |
| [Plugin system](https://github.com/goklab/guardvibe/blob/main/docs/plugins.md) | Writing a plugin, plugin rule schema, loading plugins |
| [Dashboard sync](https://github.com/goklab/guardvibe/blob/main/docs/dashboard-sync.md) | Optional sync of scan metadata from the CLI, MCP server and GitHub Actions |
| [Configuration](https://github.com/goklab/guardvibe/blob/main/docs/configuration.md) | `.guardviberc` reference, inline suppression, troubleshooting, security model |
| [Changelog](https://github.com/goklab/guardvibe/blob/main/CHANGELOG.md) | Release history |
| [Security policy](https://github.com/goklab/guardvibe/blob/main/SECURITY.md) | How to report vulnerabilities |
| [Contributing](https://github.com/goklab/guardvibe/blob/main/CONTRIBUTING.md) | Development setup and project guidelines |
| [Code of Conduct](https://github.com/goklab/guardvibe/blob/main/CODE_OF_CONDUCT.md) | Community standards |
| [Discussions](https://github.com/goklab/guardvibe/discussions) | Questions and ideas |
| [Vibe coding security guide](https://www.guardvibe.dev/vibe-coding-security) | Risks mapped to OWASP, a stage-by-stage checklist and how tools compare, plus a [printable checklist](https://www.guardvibe.dev/vibe-coding-security-checklist) |

External code contributions are not accepted. Please report bugs and vulnerabilities as issues or security reports.

## Security

GuardVibe takes supply chain security seriously:

- **npm provenance** — every published version is cryptographically signed via Sigstore, linking the package to this exact GitHub repo and commit. Verify with `npm audit signatures`
- **2FA enabled** — npm account protected with two-factor authentication
- **Tag protection** — version tags (`v*`) cannot be deleted or force-pushed
- **Minimal CI permissions** — GitHub Actions workflows use `permissions: contents: read` only
- **Minimal, fully-audited runtime dependencies** — only three direct dependencies: the MCP SDK, Zod, and the TypeScript compiler (used for AST-based dataflow analysis). Zod and TypeScript are zero-sub-dependency, pure-JS packages. The MCP SDK pulls a small set of widely-used, audited transitive packages (e.g. `express`, `cors`, `ajv`) for its optional HTTP transport — GuardVibe itself runs over stdio. No native bindings anywhere in the tree, and standard code analysis runs locally and offline; see [network use](https://github.com/goklab/guardvibe/blob/main/docs/configuration.md#security-model)

To report a vulnerability privately, use [GitHub Private Vulnerability Reporting](https://github.com/goklab/guardvibe/security/advisories/new) or email info@goklab.com. Please do not open public issues for security vulnerabilities.

## Disclaimer

GuardVibe is free, volunteer-maintained, open-source software provided under the Apache-2.0 license on an **"AS IS"** basis, without warranties of any kind, and its maintainers accept no liability.

- **No guarantee of completeness:** GuardVibe helps detect common issues, but it is not guaranteed to find every vulnerability or misconfiguration.
- **User responsibility:** You are responsible for reviewing, testing, and securing your own code.
- **Not a substitute for a security audit:** GuardVibe assists with, but does not replace, professional security review.
- **No SLA or bug bounty:** Maintenance and vulnerability reports are handled best-effort with no SLA or bounty program.

See [DISCLAIMER.md](DISCLAIMER.md) and [SECURITY.md](SECURITY.md) for details.

## License

Apache-2.0, open source. See [LICENSE](LICENSE) for the full text. Built by [GokLab](https://github.com/goklab).
