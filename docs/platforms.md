[← Back to README](../README.md)

# GuardVibe — Platform Setup

Install GuardVibe in your AI coding agent, as a pre-commit hook, or in CI/CD.

## Quick Start

### Claude Code

```bash
npx guardvibe init claude
```

Creates `.mcp.json` MCP config (pinned to current version), `.claude/settings.json` auto-scan hooks, and `CLAUDE.md` security rules. Restart Claude Code after setup.

### Cursor

```bash
npx guardvibe init cursor
```

Creates `.cursor/mcp.json` and `.cursorrules` with security rules. Restart Cursor after setup.

### Gemini CLI

```bash
npx guardvibe init gemini
```

Creates project-local `.gemini/settings.json` MCP config and `GEMINI.md` security rules. Pass `--global` to write `~/.gemini/settings.json`.

### Codex (OpenAI)

```bash
codex mcp add guardvibe -- npx -y guardvibe
```

### VS Code (GitHub Copilot)

Create `.vscode/mcp.json` in your project:

```json
{
  "servers": {
    "guardvibe": {
      "command": "npx",
      "args": ["-y", "guardvibe"]
    }
  }
}
```

> **Note:** VS Code uses `"servers"`, not `"mcpServers"`.

### Windsurf

Add to `~/.codeium/windsurf/mcp_config.json`:

```json
{
  "mcpServers": {
    "guardvibe": {
      "command": "npx",
      "args": ["-y", "guardvibe"]
    }
  }
}
```

### All platforms at once

```bash
npx guardvibe init all       # Claude + Cursor + Gemini
```

### Pre-commit hook

```bash
npx guardvibe hook install   # Blocks commits with critical/high findings
npx guardvibe hook uninstall # Remove hook
```

### CI/CD (GitHub Actions)

```bash
npx guardvibe ci github          # Generates .github/workflows/guardvibe.yml (SARIF scan)
npx guardvibe ci github --pr     # + a diff-aware PR review workflow that posts inline comments
```
