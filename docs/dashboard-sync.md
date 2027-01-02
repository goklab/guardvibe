# Optional dashboard sync

Dashboard sync is off by default. Enable it once to send metadata from CLI and MCP scans to [GuardVibe](https://www.guardvibe.dev).

## Save a key once

```bash
npx guardvibe@3.110.2 login
npx guardvibe@3.110.2 whoami
npx guardvibe@3.110.2 scan .
```

The login command prompts for your key and hides the input. You can also pass the key through standard input:

```bash
npx guardvibe@3.110.2 login -
```

The login command checks the key with the server before saving it locally. The full key is never printed.

| System | Configuration file |
|---|---|
| Linux | `~/.config/guardvibe/sync.json` (or `$XDG_CONFIG_HOME/guardvibe/sync.json`) |
| macOS | `~/Library/Application Support/guardvibe/sync.json` (or `$XDG_CONFIG_HOME/guardvibe/sync.json`) |
| Windows | `%APPDATA%\guardvibe\sync.json` |

On Linux and macOS the file is readable and writable only by its owner (mode 0600).

Check the current setting with `guardvibe whoami` or `guardvibe login --status`. When a key is set, these commands check the account online and show local settings if offline.
Remove the saved key with `guardvibe logout`. If an environment variable is also set, unset it to stop syncing completely.

## Environment variables and CI

- `GUARDVIBE_API_KEY`: main environment variable and recommended CI secret.
- `GUARDVIBE_TOKEN`: alternative environment variable, used when `GUARDVIBE_API_KEY` is not set.

Environment variables take precedence over the saved configuration file. Use `--no-upload` to skip syncing for one run, or set `GUARDVIBE_NO_UPLOAD=1`.

## Project, branch and commit

The project name comes from the `origin` Git remote, or the folder name if there is no remote. Override it with `--project <name>`, `GUARDVIBE_PROJECT`, or save a default with `guardvibe login <your-key> --project <name>`.

The branch and short commit hash are read locally from Git. In CI, the usual GitHub Actions, GitLab CI and other CI environment variables are used.

## What is sent

Only scan metadata: rule ID and name, severity, file path relative to the project root, line number, score, counts, GuardVibe version, project name, branch and commit. Source code, file contents and code snippets are not sent.

The output is written before syncing. If syncing fails or takes longer than three seconds, the scan keeps its original result and exit code, and a single note is written to stderr.

## MCP

The MCP server reads the same saved configuration, so no additional setup is needed after `login`:

```bash
npx guardvibe@3.110.2 init claude
npx guardvibe@3.110.2 init cursor
```

To configure it manually with an environment variable:

```json
{
  "mcpServers": {
    "guardvibe": {
      "command": "npx",
      "args": ["-y", "guardvibe@3.110.2"],
      "env": {
        "GUARDVIBE_API_KEY": "<your-key>"
      }
    }
  }
}
```

Prefer the saved user configuration over writing a key into a project file that may be committed.

## GitHub Actions

Create a repository secret named `GUARDVIBE_API_KEY` under **Settings > Secrets and variables > Actions**, then add `.github/workflows/guardvibe-sync.yml`:

```yaml
name: GuardVibe dashboard sync

on:
  push:
    branches: [main]
  pull_request:
  workflow_dispatch:

permissions:
  contents: read

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          persist-credentials: false

      - uses: actions/setup-node@v4
        with:
          node-version: "22"

      - name: Scan and sync metadata
        env:
          GUARDVIBE_API_KEY: ${{ secrets.GUARDVIBE_API_KEY }}
          GUARDVIBE_PROJECT: ${{ github.event.repository.name }}
        run: npx -y guardvibe@3.110.2 scan . --format json --fail-on critical
```

The scan syncs before it exits, including when findings cause a non-zero exit code. Pull requests from forks do not receive repository secrets, so those scans run locally without syncing.
