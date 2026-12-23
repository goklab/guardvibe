[← Back to README](../README.md)

# GuardVibe — Plugin System

## Plugin System

Extend GuardVibe with custom or community rule packs.

```bash
npm install guardvibe-rules-awesome
```

Plugin loading is opt-in. Set `GUARDVIBE_ALLOW_PLUGINS=1` before starting GuardVibe; packages matching `guardvibe-rules-*`, `@guardvibe/rules-*`, or `@guardvibe-pro/rules-*` are not imported automatically.

### Writing a Plugin

A plugin is an npm package that exports a `GuardVibePlugin` object:

```typescript
// index.ts
import type { GuardVibePlugin } from "guardvibe/plugins";

const plugin: GuardVibePlugin = {
  name: "my-rules",
  version: "1.0.0",
  description: "My custom security rules",
  rules: [
    {
      id: "CUSTOM001",
      name: "My Custom Rule",
      severity: "high",       // "critical" | "high" | "medium" | "low" | "info"
      owasp: "A01:2025 Broken Access Control",
      description: "What this rule detects and why it's dangerous",
      pattern: /vulnerable_pattern_here/g,   // RegExp with global flag
      languages: ["javascript", "typescript"], // which file types to scan
      fix: "How to fix the vulnerability",
      fixCode: "// Copy-paste secure code example",
      compliance: ["SOC2:CC6.1"],  // optional compliance mapping
    },
  ],
};

export default plugin;
```

### Plugin Rule Schema

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `id` | string | Yes | Unique rule ID (e.g., "CUSTOM001") |
| `name` | string | Yes | Human-readable rule name |
| `severity` | string | Yes | `critical`, `high`, `medium`, `low`, or `info` |
| `owasp` | string | Yes | OWASP category mapping |
| `description` | string | Yes | What the rule detects |
| `pattern` | RegExp | Yes | Regex pattern to match vulnerable code (use `/g` flag) |
| `languages` | string[] | Yes | File types to scan |
| `fix` | string | Yes | How to fix the issue |
| `fixCode` | string | No | Copy-paste secure code example |
| `compliance` | string[] | No | SOC2/PCI-DSS/HIPAA control IDs |

### Loading Plugins

Plugins load only when `GUARDVIBE_ALLOW_PLUGINS=1` is set. After that opt-in, GuardVibe can load:

1. **Convention packages:** Installed npm packages matching `guardvibe-rules-*` or `@guardvibe/rules-*`
2. **Config-specified:** Packages listed in `.guardviberc` `plugins` array
3. **Local paths:** Relative paths in `.guardviberc` `plugins` array that resolve inside the project

```json
// .guardviberc
{
  "plugins": [
    "guardvibe-rules-awesome",
    "./my-local-rules"
  ]
}
```
