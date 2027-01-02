[← Back to README](../README.md)

# GuardVibe — MCP Tools & CLI Reference

## Tools (39 MCP tools)

| Tool | What it does |
|------|-------------|
| `check_code` | Analyze a code snippet for security issues |
| `check_project` | Scan multiple files with security scoring (A-F) |
| `scan_directory` | Scan a project directory from disk, including taint analysis and `.env` secrets |
| `scan_staged` | Pre-commit scan of git-staged files — **diff-aware** (blocks only newly-staged lines; `diff_aware:false` for whole files) |
| `scan_dependencies` | Check all dependencies for known CVEs (OSV) — annotates each vulnerable package with **reachability** (is it actually imported in your source?) |
| `scan_secrets` | Detect leaked secrets, API keys, tokens |
| `check_dependencies` | Check individual packages against OSV |
| `check_package_health` | Typosquat detection, maintenance status, adoption metrics |
| `compliance_report` | Map security findings to compliance controls (SOC2, PCI-DSS, HIPAA, GDPR, ISO27001, EU AI Act) — mapping only, not a certification |
| `export_sarif` | SARIF v2.1.0 export for CI/CD integration |
| `get_security_docs` | Security best practices and guides |
| `fix_code` | **Auto-fix suggestions** with concrete patches for AI agents |
| `secure_this` | **Close the loop** — scan, apply only the fixes that verifiably land (each re-scanned, rolled back on regression), return the verified code + a definition-of-done gate |
| `audit_config` | Audit project configuration files for cross-file security misconfigurations |
| `generate_policy` | Detect project stack and generate tailored security policies (CSP, CORS, RLS) |
| `review_pr` | Review PR diff for security issues with severity gating |
| `scan_secrets_history` | Scan git history for leaked secrets (active and removed) |
| `policy_check` | Check project against compliance policies defined in .guardviberc |
| `analyze_dataflow` | Track tainted data flows from user input to dangerous sinks |
| `analyze_cross_file_dataflow` | **Cross-file taint analysis** — track tainted data across module boundaries |
| `check_command` | Analyze shell commands for security risks before execution |
| `scan_config_change` | Compare config file versions to detect security downgrades |
| `repo_security_posture` | Assess overall repository security posture and map sensitive areas |
| `explain_remediation` | Get detailed remediation guidance with exploit scenarios and fix strategies |
| `scan_file` | Real-time single-file scan — designed for post-edit hooks. Canonical file scanner; `check_code` is for inline snippets |
| `scan_changed_files` | Scan only git-changed files — for PRs and incremental CI; **diff-aware** (only newly-added lines; `diff_aware:false` for whole files) |
| `security_stats` | Cumulative security dashboard — scans, fixes, grade trend over time |
| `guardvibe_doctor` | **Host security audit** — CVE-2025-59536, CVE-2026-21852, MCP config, env scanner |
| `audit_mcp_config` | Audit MCP server configurations for hook injection, file:// abuse, sensitive paths |
| `scan_host_config` | Scan shell profiles, .env files for base URL hijack and credential sniffing |
| `verify_fix` | Verify a security fix was applied correctly — returns fixed/still_vulnerable/new_issues |
| `security_workflow` | Get recommended tool workflow for your current task (writing, pre-commit, PR review, etc.) |
| `auth_coverage` | **Auth coverage map** — enumerate routes, parse middleware matchers, detect auth guards, report coverage % |
| `deep_scan` | **LLM-powered deep analysis** — IDOR, business logic, race conditions, auth bypass. Defaults to Claude Haiku 4.5 (~cents/scan). Pass `model: 'sonnet'` for deeper analysis. CLI: `npx guardvibe deep-scan <file> --focus idor` |
| `full_audit` | **Single source of truth** — runs ALL checks in one call, returns PASS/FAIL/WARN verdict + score + coverage % + deterministic result hash |
| `remediation_plan` | **Remediation plan** — generates section-by-section fix checklist after audit |
| `verify_remediation` | **Remediation verification** — compares before/after audit, flags skipped sections |
| `secure_prompt` | **Prompt-level security (shift left)** — analyze a coding prompt BEFORE code is written; deterministic triage (NO_MOD/LIGHT_MOD/HEAVY_MOD), stack + attack-surface detection, severity-ranked GuardVibe requirements embedded via a rewrite directive |
| `scan_hallucinated_packages` | **Slopsquat / AI-hallucination detector** — flags phantom imports (imported but in no manifest) and typosquats fully offline + deterministic; online tier (on by default, disable with `online: false` / `--offline`) adds npm-registry truth (404 = nonexistent, brand-new low-download = slopsquat pattern). CLI: `npx guardvibe slopscan [path] --offline` |

All scanning tools support `format: "json"` for machine-readable output.

Canonical tools when several overlap: `scan_directory` (project), `scan_file` (one file), `scan_dependencies` (CVEs), `scan_hallucinated_packages` (unlisted/typosquat packages), `guardvibe_doctor` (host + `.env`), `scan_staged` (pre-commit), `secure_this` (verified auto-fix), `full_audit` (whole-repo verdict). Overlapping aliases (`check_project`, `check_dependencies`, `scan_changed_files`, `fix_code`) remain available for existing clients.

### Slopsquat / hallucinated-package detection

AI assistants invent package names — ~20% of AI-generated code references packages that don't exist, and attackers register those hallucinated names ("slopsquatting"). Commodity SCA scans *known, published* packages against vuln databases; it can't see a name that doesn't exist yet, was never installed, or was published yesterday. `scan_hallucinated_packages` / `slopscan` targets exactly that seam, at code-gen/PR time:

- **Offline (deterministic, air-gapped):** `phantom_import` (a package imported in source but absent from every `package.json` — a classic LLM tell) and typosquats of popular packages. Statement-anchored + comment/template-aware, so example imports in docs/strings are never miscounted.
- **Online (opt-in, graceful degrade):** npm-registry truth — `nonexistent` (404), brand-new + low-download (slopsquat-registration pattern), deprecated/unmaintained.

The offline tier is also a `full_audit` section (online never runs inside the audit, keeping the result hash deterministic). Allowlist intentional unpublished/workspace names via `.guardviberc`:

```json
{ "slopscan": { "online": true, "allow": ["@myorg/internal-pkg"] } }
```

## CLI Commands

```bash
# Scanning
npx guardvibe scan [path]            # Scan a directory for security issues
npx guardvibe scan --staged          # Scan git-staged files (pre-commit gate)
npx guardvibe scan . --format json   # JSON output for automation
npx guardvibe check <file>           # Scan a single file
npx guardvibe diff [base]            # Scan changed files — reports only newly-introduced issues
npx guardvibe diff [base] --all-lines # Include pre-existing findings in changed files too

# Close the loop — scan, apply verified fixes, re-verify
npx guardvibe secure-this <file>          # Dry run: show the fixes that would land + remaining manual work
npx guardvibe secure-this <file> --write  # Apply only the fixes that re-verify clean (rolled back on regression)
npx guardvibe secure-this <file> --format json

# Full security audit
npx guardvibe audit [path]           # Full audit with PASS/FAIL verdict + hash
npx guardvibe audit . --format json  # JSON output for CI pipelines
npx guardvibe audit --skip-deps      # Skip dependency CVE check
npx guardvibe audit --full           # Disable MCP-output truncation (full finding set)

# Host security audit
npx guardvibe doctor                 # Host hardening audit (project scope)
npx guardvibe doctor --scope host    # + shell profiles, global MCP configs
npx guardvibe doctor --scope full    # + home dir configs
npx guardvibe doctor --format json   # JSON output

# LLM-powered deep scan (IDOR, business logic, race conditions, auth bypass)
npx guardvibe deep-scan <file>                  # Default: Haiku 4.5, all focus areas
npx guardvibe deep-scan <file> --focus idor     # Narrow to IDOR
npx guardvibe deep-scan <file> --model sonnet   # Deeper analysis (more expensive)
npx guardvibe deep-scan <file> --max-bytes 5000 # Truncate input for cost control
# Requires ANTHROPIC_API_KEY or OPENAI_API_KEY env var

# Setup
npx guardvibe init <platform>       # Setup MCP server (claude, cursor, gemini, all)
npx guardvibe hook install           # Install pre-commit hook
npx guardvibe hook uninstall         # Remove pre-commit hook
npx guardvibe ci github              # Generate GitHub Actions workflow

# Pre-commit / CI
npx guardvibe-scan                   # Scan staged files (for pre-commit)
npx guardvibe-scan --format sarif --output results.sarif  # CI mode
npx guardvibe diff origin/main --format sarif --fail-on high --output pr.sarif   # added lines vs a base ref
npx guardvibe scan --staged --format sarif --output staged.sarif               # staged index content

# Options (scan commands)
#   --format <type>     scan / diff: markdown|json|sarif
#                       check:       markdown|json|sarif|buddy|agent
#       agent = guardvibe.agent.v1 — per finding: { id, severity, confidence, exactEdit, manualFix, verify }
#       so an AI agent can apply the exact edit and run the verify step to prove the fix
#       (an unsupported format errors rather than silently falling back to markdown)
#   --output <file>     Write results to file
#   --fail-on <level>   critical|high|medium|low|none — exit 1 when a finding at/above this level exists
#       check, audit, and the pre-commit gate (guardvibe-scan / scan --staged) gate on
#       critical by DEFAULT; scan and diff are reports (exit 0) unless --fail-on is passed
#   --full              Bypass response-size caps (50 JSON / 30 markdown / 200-file taint)
```

### SARIF output for changed code

`guardvibe diff <base> --format sarif` compares the working tree with a base ref
that is available locally and reports findings on the lines that were added.
`guardvibe scan --staged --format sarif` looks at the Git index instead, so a file
that was staged and then edited again is judged by its staged content. Pass
`--all-lines` to either command to include findings that were already present in
the selected files. If nothing is selected, the output is still a valid SARIF 2.1.0
document with no results.

When `--fail-on` causes exit code 1, the SARIF file or stdout report is still
written in full. In a GitHub Actions workflow, give the SARIF upload step
`if: always()` so the report is uploaded after a failed gate. SARIF uses the
level `error` for both high and critical findings, so every result also records
the original GuardVibe severity under `properties.severity`, and the gate uses
that value. Pass `--fail-on none` to produce the report without failing.
## Prompt-Level Security (Shift Left)

Most vulnerabilities in AI-generated code are born in the prompt: "add login to my app" says nothing about password hashing, session handling, or rate limiting — so the model picks defaults, and the defaults are where the CVEs live. `secure_prompt` moves the security gate to **before code generation**: it analyzes the raw prompt, detects the stack and attack surfaces it implies, matches them against GuardVibe's rule set, and returns a directive the host LLM uses to rewrite the prompt with security requirements embedded.

This is not a prompt beautifier. It is deterministic (no LLM, no network), it never restructures intent, and its first job is **do no harm**: a prompt that is already specific and security-aware gets verdict `NO_MOD` and passes through untouched.

- **`NO_MOD`** — prompt is already specific and security-aware → proceed with the original prompt unchanged
- **`LIGHT_MOD`** — intent is clear but security constraints are missing → inject requirements only
- **`HEAVY_MOD`** — prompt is vague *and* security-relevant → inject requirements + surface clarifying questions (never invent the answers)

**Before** (what the user typed):

```text
add login to my app
```

**After** (what the host LLM executes, having applied the `secure_prompt` directive):

```text
Add login to my app, with these security requirements:
- [VG001] Use environment variables or a secrets manager — never hardcode credentials.
- [VG1008] Always verify the caller has admin privileges before allowing role elevation.
- [VG105] Always specify allowed algorithms explicitly in jwt.verify().

Before implementing, confirm: which framework/stack is this for, and which auth
provider should be used (e.g. Clerk, Auth.js/NextAuth, Supabase Auth, custom JWT)?
```

Same user intent — but the model now generates auth code with the guardrails stated up front, instead of GuardVibe catching the missing pieces after the fact.
