[← Back to README](../README.md)

# GuardVibe — Configuration

## Configuration (.guardviberc)

### Minimal example

Create a `.guardviberc` file in your project root:

```json
{
  "rules": {
    "disable": ["VG030"],
    "severity": {
      "VG002": "medium"
    }
  },
  "scan": {
    "exclude": ["fixtures/", "coverage/"],
    "maxFileSize": 1048576
  },
  "plugins": ["guardvibe-rules-awesome"]
}
```


Create a `.guardviberc` JSON file in your project root to customize GuardVibe behavior.

### Full example

```json
{
  "rules": {
    "disable": ["VG030", "VG045"],
    "severity": {
      "VG002": "medium",
      "VG010": "low"
    }
  },
  "scan": {
    "exclude": ["fixtures/", "coverage/", "dist/", "vendor/"],
    "maxFileSize": 1048576
  },
  "plugins": [
    "guardvibe-rules-awesome",
    "./my-local-rules"
  ],
  "compliance": {
    "frameworks": ["SOC2", "HIPAA"],
    "failOn": "high",
    "exceptions": [
      {
        "ruleId": "VG030",
        "reason": "Accepted risk per security review 2026-03",
        "approvedBy": "security-team",
        "expiresAt": "2026-12-31",
        "files": ["src/legacy/**"]
      }
    ],
    "requiredControls": ["SOC2:CC6.1"]
  },
  "scoring": {
    "densityModel": "exponential"
  }
}
```

### Configuration fields

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `rules.disable` | `string[]` | `[]` | Rule IDs to skip during scanning |
| `rules.severity` | `Record<string, string>` | `{}` | Override severity for specific rules |
| `scan.exclude` | `string[]` | `[]` | Glob patterns for directories/files to skip |
| `scan.maxFileSize` | `number` | `512000` | Maximum file size in bytes (files larger than this are skipped) |
| `plugins` | `string[]` | `[]` | npm package names or local paths to load as plugins |
| `compliance.frameworks` | `string[]` | -- | Compliance frameworks to map against (`SOC2`, `PCI-DSS`, `HIPAA`, `GDPR`, `ISO27001`) |
| `compliance.failOn` | `string` | `"high"` | Minimum severity that causes compliance failure |
| `compliance.exceptions` | `PolicyException[]` | `[]` | Approved exceptions with expiration dates |
| `compliance.requiredControls` | `string[]` | -- | Controls that must pass regardless of exceptions |
| `scoring.densityModel` | `"linear" \| "exponential"` | `"linear"` | Score decay curve. `linear` matches pre-v3.0.50 (cliff at density 5). `exponential` keeps resolution past density 5 — smoother decay for large repos. Severity caps (1+ critical → max C/60, 1+ high → max B/75) apply under both. |

## Inline Suppression

```javascript
const key = process.env.API_KEY; // guardvibe-ignore VG001

// guardvibe-ignore-next-line VG002
app.get("/api/health", (req, res) => res.json({ ok: true }));
```

Supports `//`, `#`, and `<!-- -->` comment styles.

## Troubleshooting

### MCP connection issues

If your AI agent cannot connect to GuardVibe:

1. **Restart your IDE/agent.** MCP servers are started by the host application. After running `npx guardvibe init`, restart Claude Code, Cursor, or Gemini CLI for the config to take effect.
2. **Check the config path.** Run `npx guardvibe init claude` again and verify the output shows the correct config file location (`.mcp.json` in your project root for Claude Code, `.cursor/mcp.json` for Cursor).
3. **Re-run `init` to upgrade.** When upgrading GuardVibe, re-run `npx guardvibe init claude` — `.mcp.json` is pinned to a specific version (e.g. `guardvibe@3.1.36`) at init time for fast deterministic startup. As of v3.1.2 the re-run also rewrites stale pins automatically (`Upgraded GuardVibe pin (3.1.27 → 3.1.28)`); since v3.1.27 the PostToolUse hook command is pinned to the same version (was `@latest`) and re-run upgrades a stale hook too. The same applies to `npx guardvibe hook install` and `npx guardvibe ci github` (since v3.1.3) — both are version-pinned at install/generate time and re-run to upgrade.
4. **Pre-3.1.1 users won't see the auto-update banner.** GuardVibe started writing a once-per-day "newer version available" notice to stderr in v3.1.1. If your install predates that, you'll never see it — run `npx -y guardvibe@latest init <host>` once to bake in the latest pin and start receiving banners on subsequent sessions.
5. **Verify Node.js version.** GuardVibe requires Node.js >= 18.0.0. Check with `node --version`.
6. **Check npx cache.** If you upgraded GuardVibe and the old version is cached, run `npx -y guardvibe@latest` to force the latest version.

### Node.js version requirements

GuardVibe requires **Node.js >= 18.0.0**. Earlier versions will fail with syntax errors or missing APIs. Node.js 22 LTS is recommended.

### False positives

If a rule triggers on safe code:

- **Inline suppression:** Add `// guardvibe-ignore VG001` on the same line, or `// guardvibe-ignore-next-line VG001` on the line above. Supports `//`, `#`, and `<!-- -->` comment styles.
- **Config exclusion:** Add the rule ID to `rules.disable` in `.guardviberc`:
  ```json
  { "rules": { "disable": ["VG030"] } }
  ```
- **Path exclusion:** Pass `--exclude <path>` to `scan` (repeat the flag or separate values with commas), or add directories to `scan.exclude` in `.guardviberc`:
  ```json
  { "scan": { "exclude": ["fixtures/", "test-data/"] } }
  ```

### Pre-commit hook issues

- **Hook not running:** Verify the hook file exists at `.git/hooks/pre-commit` and is executable (`chmod +x .git/hooks/pre-commit`).
- **Hook blocking valid commits:** Use `git commit --no-verify` to skip the hook temporarily, then investigate the findings.
- **Removing the hook:** Run `npx guardvibe hook uninstall`.

## Security Model

GuardVibe is designed for use on sensitive and proprietary codebases:

- **Local execution.** Scanning happens on your machine, and your code is not uploaded. The network calls GuardVibe makes are listed below.
- **No telemetry.** Standard scans need no account and no API key. Without an explicitly configured dashboard key, scan results stay local. Optional deep scans use a separate LLM provider key.
- **Network calls.**
  - `scan_dependencies` and `check_dependencies`, and `full_audit` (which includes a dependency scan), query the [OSV API](https://osv.dev/) for known CVEs. They send dependency package names, versions, and ecosystem, not your source code.
  - `check_package_health` queries the npm registry and the npm downloads API for a package name.
  - `scan_hallucinated_packages` / `slopscan` query the npm registry for package names found in your imports by default; pass `online: false` or `--offline` to skip this.
  - A version update check requests `https://registry.npmjs.org/guardvibe/latest` at most once a day and sends no project data. Disable it with `GUARDVIBE_NO_UPDATE_CHECK=1`.
  - The optional [dashboard sync](https://github.com/goklab/guardvibe/blob/main/docs/dashboard-sync.md) sends scan metadata (rule IDs, severities, relative file paths, line numbers, scores, project and Git information) only after you save a key with `login` or set `GUARDVIBE_API_KEY` / `GUARDVIBE_TOKEN`. It does not send source code.
  - The optional `deep_scan` sends the code you pass to it to Anthropic or OpenAI, and only if you set `ANTHROPIC_API_KEY` or `OPENAI_API_KEY`. Without a key it makes no request.
- **Air-gapped environments.** All code analysis rules run offline. Dependency vulnerability checks and the npm-registry lookup in slopsquat detection need network access; without it they degrade gracefully or are skipped.
