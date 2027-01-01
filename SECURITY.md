# Security Policy

## About This Project

GuardVibe is a free, open-source project maintained by volunteers on a non-commercial basis. It is provided free of charge and generates no revenue.

GuardVibe does **not** offer a bug bounty, rewards, compensation, or any paid program for vulnerability reports or other contributions.

## Supported Versions

Only the latest published release of GuardVibe is supported. Please upgrade to the latest version before reporting an issue, as it may already be fixed.

| Version | Supported |
|---------|-----------|
| Latest published release | Yes |
| Any older release | No |

## Reporting a Vulnerability

Please report suspected vulnerabilities privately through one of these channels:

- **GitHub Private Vulnerability Reporting:** [Report a vulnerability](https://github.com/goklab/guardvibe/security/advisories/new)
- **Email:** [info@goklab.com](mailto:info@goklab.com)

**Please do not report security vulnerabilities in public GitHub issues, pull requests, or discussions.**

When reporting, it helps to include a description of the issue, steps to reproduce, the GuardVibe version, and the potential impact.

## How Reports Are Handled

- Reports are handled on a **best-effort** basis, when the maintainers are available.
- When reviewing a report, we try to acknowledge receipt privately, reproduce the issue, and keep the reporter informed about our findings and any fix. Please wait for a reasonable opportunity to release a fix before disclosing details publicly.
- There is **no guaranteed response time, fix time, or service level (SLA)**.
- We appreciate every report, but we cannot commit to acknowledging, fixing, or disclosing any particular report within a specific timeframe.

## Threat Model and Advisories

GuardVibe is a security scanner that runs locally as a CLI and MCP server. It analyzes code on the user's own machine and is not a hosted or network-facing service. It makes outbound requests for an npm update check and for OSV and package-registry lookups; the optional deep scan sends code to an LLM provider only when the user configures an API key. See the [security model](docs/configuration.md#security-model).

- Low- and medium-risk local issues that fall within this local threat model, such as crafted input that slows down a local scan process, may be fixed and documented in the regular release notes without publishing a GitHub Security Advisory or requesting a CVE.
- The decision to publish a Security Advisory or to request a CVE ID rests entirely with the maintainers' discretion.

## Scope

In scope:

- GuardVibe CLI and MCP server code
- Security rule patterns (false negatives that miss real vulnerabilities)
- npm package supply chain (compromised builds, malicious dependencies)

Out of scope:

- False positives (please use the [false positive issue template](https://github.com/goklab/guardvibe/issues/new?template=false_positive.yml) instead)
- Feature requests
- Vulnerabilities in third-party projects that GuardVibe scans (please report those to the respective project maintainers)

## Disclaimer

GuardVibe is provided under the Apache License, Version 2.0, on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND. See the [LICENSE](LICENSE) for details.
