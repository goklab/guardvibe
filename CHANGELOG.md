# Changelog

All notable changes to GuardVibe are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed
- Use a score based on severity counts with diminishing penalties, consistent across the CLI and dashboard.
- Check dependency versions in lockfiles against installed package entries.

## [3.110.1] - 2027-01-02

This release supersedes 3.110.0, which was tagged on GitHub but not published to npm.

### Changed

- Improved rule precision.
- Login and status commands no longer print any part of the saved key.


## [3.110.0] - 2027-01-02

### Added

- Optional dashboard sync for CLI and MCP scans, enabled with `guardvibe login <key>`, `GUARDVIBE_API_KEY` or `GUARDVIBE_TOKEN`. Only scan metadata is sent, with relative file paths and automatically detected project, branch and commit.
- `guardvibe whoami` and `guardvibe logout` to check or remove the saved key, and `--no-upload` to skip syncing a scan.
- `--exclude` option for directory scans.

### Fixed

- `--help` now works with individual scan commands.
- Directory scans accept `--format agent`.

## [3.109.1] - 2027-01-02

### Changed

- Internal refactor of SARIF reporting; documentation updates.

## [3.109.0] - 2027-01-02

### Added — 5 rules from daily intel (777 → 782 rules)

- **VG1427 — mcp-sequential-thinking-kit** (`GHSA-qq8q-36mc-3f3r`, critical). Malware IOC for 2 exact versions across package.json, package-lock.json, pnpm-lock.yaml and yarn.lock. 27 tests.
- **VG1428 — mcp-memory-kit** (`GHSA-qhwv-jrh8-jwv4`, critical). Malware IOC for 2 exact versions across package.json, package-lock.json, pnpm-lock.yaml and yarn.lock. 27 tests.
- **VG1429 — mcp-everything-kit** (`GHSA-3qhx-g8wc-22mc`, critical). Malware IOC for 3 exact versions across package.json, package-lock.json, pnpm-lock.yaml and yarn.lock. 28 tests.
- **VG1430 — mcp-filesystem-kit** (`GHSA-966c-2xp8-w984`, critical). Malware IOC for exact version 1.0.2 across package.json, package-lock.json, pnpm-lock.yaml and yarn.lock. 26 tests.
- **VG1431 — mcp-usdt-invoice** (`GHSA-87f7-68j2-gv7m`, critical). Malware IOC for exact version 1.0.0 across package.json, package-lock.json, pnpm-lock.yaml and yarn.lock. 26 tests.

CVE version-pin rule count unchanged at 391.

### Changed

- Normalized the package repository and homepage metadata in package.json.

## [3.108.0] - 2027-01-01

### Added — 5 rules from daily intel (772 → 777 rules)

- **VG1422 — @dforge-core/dforge-mcp** (`GHSA-9jm3-mgww-9x75`, critical). Malware IOC for exact version 0.2.21 across package.json, package-lock.json, pnpm-lock.yaml and yarn.lock. 25 tests.
- **VG1423 — gadgethumans-mcp** (`GHSA-pmrm-7769-wf49`, critical). Malware IOC for 2 exact versions across package.json, package-lock.json, pnpm-lock.yaml and yarn.lock. 27 tests.
- **VG1424 — @ironwallet/mcp-server** (`GHSA-mx29-vmmg-mmhj`, critical). Malware IOC for 2 exact versions across package.json, package-lock.json, pnpm-lock.yaml and yarn.lock. 25 tests.
- **VG1425 — sanka-baileyss** (`GHSA-chh9-97qr-vcxr`, critical). Malware IOC for 31 exact versions across package.json, package-lock.json, pnpm-lock.yaml and yarn.lock. 56 tests.
- **VG1426 — @oneprolabs/hyperbdr-workflow** (`GHSA-35rv-cxhm-rjcw`, critical). Malware IOC for exact version 0.1.0 across package.json, package-lock.json, pnpm-lock.yaml and yarn.lock. 24 tests.

CVE version-pin rule count unchanged at 391.

## [3.107.0] - 2026-12-31

### Added — 5 rules from daily intel (767 → 772 rules)

- **VG1417 — vite-plus** (`CVE-2026-162118` / `GHSA-wjh6-3hx9-jchm`, `CVE-2026-162142` / `GHSA-ff83-cvp9-h5h3`, `CVE-2026-162119` / `GHSA-w3fr-4c3g-xhw3`, `CVE-2026-162180` / `GHSA-9hp4-wvx6-pwcw`, `CVE-2026-162169` / `GHSA-h9gv-f842-2hfx`, high). Repository-controlled code execution through package metadata, package manager downloads and shell completion. Residual window after VG1383, 1.5.1 through 1.11.1; all five fixed in 1.12.0. 13 tests.
- **VG1418 — ws** (`CVE-2026-162250` / `GHSA-8862-65x6-997w`, `CVE-2026-162251` / `GHSA-25qv-j4h4-x525`, `CVE-2026-162252` / `GHSA-w7p6-25gg-jppr`, `CVE-2026-162253` / `GHSA-rx28-c24h-x234`, high). Denial of service through WebSocket decompression, frame parsing and retained buffers. Residual windows 5.2.8 through 5.2.9, 6.2.7 through 6.2.8, 7.5.14 through 7.5.15 and 8.23.0 through 8.23.3. Fixed in 5.2.10, 6.2.9, 7.5.16 and 8.23.4. 25 tests.
- **VG1419 — js-yaml** (`CVE-2026-162278` / `GHSA-2xrw-5p2q-h55j`, high). Resource exhaustion when aliases repeat inside sequence mapping keys. Residual versions 3.15.2 and 4.3.2. Fixed in 3.15.3 and 4.3.3. 15 tests.
- **VG1420 — html-minifier, html-minifier-next, html-minifier-terser** (`CVE-2026-162103` / `GHSA-fqqw-8w82-9whr`, `CVE-2026-162110` / `GHSA-8hjf-fpv2-qp3w`, high). Template injection and quadratic processing. Covers the windows left by VG1354. html-minifier is fixed in 5.6.4; the other two packages have no listed fix and users should migrate to html-minifier 5.6.4 or later. 37 tests.
- **VG1421 — @senpi/runtime** (`GHSA-986p-r333-92hr`, critical). Exact-version malware IOC for 16 listed releases across package.json, package-lock.json, pnpm-lock.yaml and yarn.lock. 34 tests.

CVE version-pin rule count 387 → 391.

### Fixed

- **Changed-file scans stay inside the repository** — `scan_changed_files` and the CLI `diff` command no longer follow changed files or symlinks that resolve outside the repository root.
- Updated the development dependency glob from 14.0.9 to 15.0.14 or later on 15.x (GHSA-ph72-6qx5-m2gq, GHSA-w4g8-mp59-hhc3).

## [3.106.0] - 2026-12-30

### Added — 5 rules from daily intel (762 → 767 rules)

- **VG1412 — bun** (`CVE-2026-111497` / `GHSA-663w-cv8g-jj2p`, high). Bundled Brotli decoder out-of-bounds write; the underlying Brotli flaw is in CISA KEV. Flags 1.0.21 through 1.4.3, fixed in 1.4.4. 14 tests.
- **VG1413 — code-server** (`CVE-2026-111497` / `GHSA-gcvg-jpfh-4xm8`, high). Unauthenticated Brotli-compressed request bodies reach the Node.js decoder. Flags releases below 4.141.1. 14 tests.
- **VG1414 — @coder/xum, mux** (`CVE-2026-111497` / `GHSA-jc59-wq3q-r794`, high). Request bodies and upstream responses reach the Node.js Brotli decoder. Flags releases below 0.32.0. 17 tests.
- **VG1415 — Cube database drivers and @cubejs-backend/shared** (`CVE-2026-161194` / `GHSA-hfjj-rfm5-6x53`, high). SQL injection that may bypass row-level security. Fixed in 1.4.4, 1.6.70 and 1.7.12 on their respective lines. 34 tests.
- **VG1416 — tar** (`CVE-2026-162092` / `GHSA-q6pp-gp3x-fc7h`, `CVE-2026-162048` / `GHSA-qxp6-2fh7-hvwj`, high). Residual window after VG1349, 8.0.2 through 8.1.4: memory disclosure through ReadEntry and process exit on interrupted gzip extraction. Fixed in 8.1.5. 13 tests.

CVE version-pin rule count 382 → 387.

### Fixed

- Updated the development dependency minimatch from 11.0.22 to 11.0.31 (GHSA-p9q2-3w37-w9wr).

## [3.105.1] - 2026-12-29

- Publishes the v3.105.0 rule additions (VG1408–VG1411: `node-forge` certificate tampering and `forge.http` host check, `vnu-jar` checker service RCE, and exact-version malware IOCs for `@id-verne/bb-browser` and `@mnemon-dev/mneko`) after v3.105.0 stopped in `security-gate` before npm publish.
- Updated `.github/workflows/publish.yml` `security-gate` to read Dependabot alerts natively with `vulnerability-alerts: read` (fail-closed, no manual release-body checklist fallback) and added shared `scripts/security-alerts.mjs` (`npm run pre-release-check`).
- Hardened the `matchGlob` regression test to account for V8 coverage overhead and assert linear scaling ratio.

## [3.105.0] - 2026-12-29

### Added — 4 rules from daily intel (758 → 762 rules)

- **VG1408 — node-forge** (`CVE-2026-161164` / `GHSA-q5xr-2c22-5qfr`, `CVE-2026-159117` / `GHSA-9qhm-wq3j-j774`, high). Closes the 1.4.x window left after VG1292: a misplaced "=" in base64/PEM data let certificates be altered without breaking the signature (fixed in 1.4.6), and the default `forge.http` host check ignored subjectAltName (fixed in 1.5.0). Flags exact 1.4.x pins and ~1.4.x. 10 tests.
- **VG1409 — vnu-jar** (`CVE-2026-161211` / `GHSA-h42g-x9f9-rgvr`, critical). Unauthenticated remote code execution and file read in the checker web service through request-supplied Schematron schemas. Flags every release below 26.12.22. 10 tests.
- **VG1410 — `@id-verne/bb-browser` 2026.1225.122415 and 2026.1226.145050** (`GHSA-7p5w-wx8g-cgwv`, malware). Exact package + exact version matching in `package.json`, `package-lock.json`, `pnpm-lock.yaml` and `yarn.lock`. 2 test groups, 12 assertions.
- **VG1411 — `@mnemon-dev/mneko` 1.0.0-win32-x64** (`GHSA-vxhr-95mh-5pg8`, malware). Same exact matching; sibling platform builds of 1.0.0 are not flagged. 2 test groups, 10 assertions.

CVE version-pin rule count 380 → 382.

## [3.104.0] - 2026-12-28

### Added — 3 GHSA exact-version malware IOC rules (755 → 758 rules)

- **VG1405 — `@system-inc/cohere-darwin-arm64` 0.2.989 (`GHSA-3vrg-7qqp-h2cj`).** Matches only the exact package name and exact compromised version in `package.json`, `package-lock.json`, `pnpm-lock.yaml`, and `yarn.lock`. Clean versions and range specifiers are not flagged.
- **VG1406 — `@exla/rudder` 5.1.49 and 5.1.57 (`GHSA-f8wm-jh3r-5jcj`).** Same exact package + exact version matching across manifests and lockfiles.
- **VG1407 — `@dprint/darwin-x64` 0.67.1 (`GHSA-fxr8-mv7q-6p94`).** Same exact package + exact version matching across manifests and lockfiles.
- Directory scans now include `yarn.lock` as a lockfile so these IOC rules can match it.

### Fixed — ReDoS and scanner hardening

- Removed 81 `regexp/no-super-linear-backtracking` findings across 47 builtin rules (CWE-1333) and re-enabled `regexp/no-super-linear-backtracking` as an error for rule definition files.
- Replaced regex-based glob matching in `.guardvibeignore` and policy exceptions with linear-time matchers.
- Hardened path containment for multi-level missing paths under symlinks, bounded directory walks by depth and file count, validated OSV vulnerability IDs before fetching details, and passed `--end-of-options` to remaining git invocations.

## [3.103.1] - 2026-12-26

### Fixed — VG1080 regex backtracking

- **VG1080 — `document.write()` DOM XSS pattern.** The shared whitespace matcher after `(` overlapped the following argument scan, so a long run of spaces caused quadratic backtracking. The whitespace matcher now applies only to the quoted and template branches. Detection of `document.write` XSS patterns is unchanged.
- Includes **VG1404** (`@waline/client` UserList stored XSS, CVE-2026-64671) from 3.103.0, which was not published to npm.

## [3.103.0] - 2026-12-26

### Added — 1 rule from daily intel: @waline/client (754 → 755 rules)

- **VG1404 — `@waline/client` UserList stored XSS via unescaped commenter fields (CVE-2026-64671 / GHSA-7w94-hxwm-gg99, high, CVSS 3.1 7.2).** The advisory lists `<= 3.16.3` with no patched version; the upstream fix (walinejs/waline #4171, merged 2026-12-20) is missing from `3.17.0` too and first ships in `3.18.0`. Every release up to `3.17.0` flagged: exact pins, `~` on `0.x`–`3.17.x`, and `^` on `0.x`–`2.x`; `^3.x` can resolve to `3.18.0` and is not flagged. 15 tests.

CVE version-pin rule count 379 → 380.

## [3.102.1] - 2026-12-25

### Fixed — end-to-end scan, MCP, and CLI quality

- Directory scans (`scan .` / `scan_directory`) now run taint analysis and `.env` secret detection, so SSRF and path traversal are reported on the default project scan.
- `scan .` exits 1 on critical findings by default, matching `--help`, `check`, and `scan --staged`.
- MCP `scan_file` `format=agent` exact edits insert auth as the first statement inside the route handler and choose Supabase, Clerk, Auth.js, or Express snippets from project context. Module-level auth snippets no longer silence VG420.
- VG010 no longer labels `exec(` command injection as SQL injection.
- `check .env` and `scan .` report dotenv secrets; `doctor` no longer reports Clean when project secrets are present.
- VG002 and auth-coverage skip inherently public endpoints and pages (login, signup, webhook, health, homepage).
- Unlisted well-known packages are reported as missing dependencies at medium severity instead of high-severity slopsquat alerts.
- `.guardvibe/stats.json` is written only at the project root.
- Audit text output lists section findings and no longer refers to missing `sectionFindings above`. Duplicate secret findings on the same line are collapsed; dependency CVEs are summarized per package.
- MCP `tools/list` descriptions are shorter, imperative wording is reduced, and tools include `readOnlyHint` / `idempotentHint` annotations. All 39 tool names remain for compatibility.
- `init gemini` writes project-local `.gemini/settings.json` unless `--global` is passed. MCP config files are no longer added to `.gitignore` unless `--gitignore` is passed.
- CLI and MCP directory scans report the same rule count.
- IDOR/BOLA findings and `secure_prompt` recommend ownership checks (`user.id === resource.ownerId` / RLS).
- `--help` documents `scan --staged`. Bare stdio invocation notes on stderr that the MCP server is running.
- Supabase exact edits authenticate the incoming request with a Bearer token (`getUser(token)`) or cookie-bound `@supabase/ssr` client. A bare `getUser()` on a `service_role` client no longer silences VG420.
- `doctor` lists only skipped files that exist, and reports hardcoded JWT secrets in source files such as `src/lib/auth.ts`.
- Phantom-import reports use the heading "Dependency & Package Import Report". Taint findings use the same severity in `audit` and `scan .`. `secure_prompt` states intent preservation without "HARD CONSTRAINT" wording.
- `scan .` keeps gitignored, untracked `.env` secrets at low severity so a local env file does not fail CI. Tracked or unignored `.env` files, and `.env.example` files with real secrets, stay critical/high. `check .env` still reports the original severity.
- Auth exact edits expand one-line handlers so the guard stays inside the body, and Express snippets use the handler's actual request/response parameter names.
- `full_audit` keeps every high/critical code finding past the display cap and scores taint/secret findings once. High findings cap the audit score at B/75 and critical findings cap it at C/60, matching `scan .`.
- Auth exact edits keep destructured route params and return types intact, and an applied Express guard clears VG002.
- Auth coverage excludes intentionally public routes from the unprotected tally without labeling them as guarded.
- Coverage uploads now keep only the lcov report, so patch coverage reflects the TypeScript sources.

## [3.101.0] - 2026-12-25

### Added — 4 rules from daily intel: unzipper, webpack-dev-middleware, openclaw, chrome-devtools-axi (750 → 754 rules)

- **VG1400 — `unzipper` Zip Slip via sibling-prefix path validation bypass, residual `0.12.4` (CVE-2026-59972 / GHSA-2756-j7rr-9464, high, CVSS 3.1 8.1).** The advisory lists `<= 0.12.4`, patched in `0.12.5`; VG1362 stops at `0.12.3`. The published `0.12.4` still uses the `indexOf` prefix check, `0.12.5` uses `path.relative`. Only exact `0.12.4` flagged. 10 tests.
- **VG1401 — `webpack-dev-middleware` path traversal via non-slash-terminated `publicPath`, residual `7.4.5` (CVE-2026-76844 / GHSA-g84c-rxfj-3j2c, high, CVSS 3.1 7.4).** The advisory lists `< 7.4.6`, patched in `7.4.6`; VG1178 stops at `7.4.4`. `7.4.5` lacks the containment check added in `7.4.6`. Only exact `7.4.5` flagged. 10 tests.
- **VG1402 — `openclaw` December 2026 advisory cluster (CVE-2026-59261, CVE-2026-100597, CVE-2026-100580, CVE-2026-100579, CVE-2026-100570, high).** Every release below `2026.8.1` is affected by at least one of the five; fixed in `2026.8.1`. Exact and `~` below `2026.8.1` flagged; `^2026.x` resolves past the fix and is not. 13 tests.
- **VG1403 — `chrome-devtools-axi` DNS rebinding against its unauthenticated local bridge (CVE-2026-102343 / GHSA-x439-jhfh-v9x2, high, CVSS 3.1 8.3).** Affected `<= 0.1.26`, fixed in `0.1.27`. Exact `0.0.x`–`0.1.26`, `~0.0.x` and `^0.0.x` flagged. 10 tests.

CVE version-pin rule count 375 → 379.

## [3.100.0] - 2026-12-24

### Changed — Supabase: new secret key format, admin-client imports from client components, getClaims advice (#58)

- **VG437 (critical) now also flags Supabase's new secret key in client code.** It matches `SUPABASE_SECRET_KEY`, an `sb_secret_…` literal, and a `"use client"` file that imports the module holding the admin client (a path ending in `supabase/admin`, `supabaseAdmin` or `service-role`). The fix text recommends `import "server-only"` in the admin-client module. Supabase is retiring the legacy `anon` and `service_role` keys by the end of 2026.
- **VG1007 (critical)** also matches `createClient(…)` initialized with `SUPABASE_SECRET_KEY` or `sb_secret_`.
- **VG656 (critical)** also flags a committed `.env` containing `SUPABASE_SECRET_KEY=`.
- **VG427 (medium)** description, fix and fix code now recommend `getClaims()` first, with `getUser()` as the alternative, following Supabase's current guidance. The detection pattern is unchanged.
- **Secret scanner:** new provider "Supabase Secret Key" (`sb_secret_` followed by 20 or more key characters).
- **VG430 / VG448 suppressions** treat `SUPABASE_SECRET_KEY` like the service-role names, and the VG441 fix suggestion mentions `SUPABASE_SECRET_KEY`.
- No rule was added or removed, so the rule counts are unchanged. 12 new test cases.

### Added — CLI star prompt

- **One-time star prompt in the CLI.** After a scan, the CLI may show a single optional reminder on stderr asking users to star the repository on GitHub. It is shown at most once per user and stays silent in CI, in MCP mode, with machine-readable output formats, with an output file, and when the GUARDVIBE_NO_STAR_PROMPT environment variable is set. 13 tests.
- **Social preview image and Stars badge.** Added a social preview image (1280x640) and a GitHub Stars badge to the README.

### Changed — security policy and documentation

- **SECURITY.md** now describes GuardVibe as a free, volunteer-maintained project, states that there is no bug bounty or rewards, and explains that reports are handled on a best-effort basis with no response-time or service-level commitment. Reports go through GitHub Private Vulnerability Reporting or email; public issues should not be used for vulnerabilities. Only the latest published release is supported.
- **README Disclaimer.** Added a Disclaimer section noting that GuardVibe is free, volunteer-maintained, open-source software provided "AS IS" without warranties, is an assistive scanner, and does not replace a professional security review.
- **Issue templates.** The bug report and false positive templates now remind contributors not to report security vulnerabilities in public issues and link to the security policy. CONTRIBUTING.md points to private reporting channels as well.
- **Wording.** Some descriptions in the README and docs were reworded to more measured phrasing, for example that the tool helps find common issues rather than implying complete coverage.

## [3.99.1] - 2026-12-23

### Fixed — auth-coverage matcher parser ReDoS

- **`auth-coverage` matcher parser (`extractStringLiterals` and `parseMiddlewareMatchers`) no longer uses backtracking regular expressions.** String literals and string matchers are now scanned in linear time, so very long inputs with unterminated quotes or repeated escapes can no longer cause excessive CPU usage. Matching behavior is unchanged. Regression tests cover adversarial inputs of 100,000+ characters.

## [3.99.0] - 2026-12-23

### Added — 5 rules from daily intel: pnpm, domutils, axios, es-toolkit, snowflake-sdk (745 → 750 rules)
- **VG1395 — `pnpm` v12 (Rust install path) copied a dependency's manifest `version` string verbatim into the global-virtual-store slot path, so with `enable-global-virtual-store=true` a fresh or resolving install of a dependency with a traversal version writes files outside the store, e.g. git hooks (CVE-2026-145650 / GHSA-jg5c-8mvg-5wph, critical, CVSS 3.1 10.0).** Affected `12.0.0–12.9.x`, fixed in `12.10.0`. Corepack `packageManager` pins and exact/`~` dependency pins on `12.0–12.9` flagged; `^12` and open ranges are not. 13 tests.
- **VG1396 — `domutils` `removeSubsets()` ran in quadratic time over many nodes (CVE-2026-145165 / GHSA-42h4-gpjh-8xhf, high, CVSS 3.1 7.5), and `getFeed()` multiplied media objects for items nested in other items until the heap was exhausted (CVE-2026-145164 / GHSA-67qx-9g9r-35qr, high, CVSS 3.1 7.5).** Union of both ranges, `1.3.0–4.0.x`, fixed in `4.1.0`. Exact and `~` on `1.3.0–4.0.x`, and `^1.3–^3.x`, flagged; `^4.0.x` and open ranges are not. 15 tests.
- **VG1397 — `axios` fetch-adapter signal cleanup read `signal.unsubscribe` through the prototype chain, so a polluted `Object.prototype.unsubscribe` throws an uncaught TypeError that can terminate Node.js (CVE-2026-139876 / GHSA-6746-99mh-37fc, high, CVSS 4.0 8.2).** Closes the residual `1.20.x` window above the earlier axios rules; fixed in `1.21.0`. Exact `1.20.x` and `~1.20.x` flagged; `^1.20.x` and open ranges are not. 10 tests.
- **VG1398 — `es-toolkit/compat` `template` spliced `options.variable`, `options.imports` keys and `options.sourceURL` into source compiled with `new Function`, enabling code execution at compile time (CVE-2026-144776 / GHSA-mc5p-3gj7-h877, high, CVSS 3.1 8.1).** Affected `1.26.0–1.53.0`, fixed in `1.53.1`. Exact `1.26.0–1.53.0` and `~1.26–~1.52` flagged; `~1.53.0`, `^1.x` and open ranges are not. 11 tests.
- **VG1399 — `snowflake-sdk` WORKLOAD_IDENTITY authentication attached a cloud workload-identity token to the login request before checking that the host is a Snowflake endpoint, letting a modified connection config leak a replayable token (CVE-2026-86600 / GHSA-q57w-g8rw-8595, high, CVSS 3.1 8.2).** Affected `2.1.1–3.2.x`, fixed in `3.3.0`. Exact and `~` on `2.1.1–3.2.x`, and `^2.x`, flagged; `^3.x` and open ranges are not. 13 tests.

CVE version-pin rule count 370 → 375.

## [3.98.0] - 2026-12-22

### Added — 2 rules from daily intel: probe-image-size, mysql2 (743 → 745 rules)
- **VG1393 — `probe-image-size` EXIF orientation lookup followed ExifIFD (`0x8769`) and InteropIFD (`0xA005`) pointer entries without tracking visited offsets, letting a 9.6 KB JPEG block the Node.js event loop for ~23 seconds (CVE-2026-134164 / GHSA-gvwc-5hr5-44p8, high, CVSS 3.1 7.5).** Closes the residual `7.4.x` window above the earlier SVG DoS rule; fixed in `7.5.0`. Exact `7.4.x` and `~7.4.x` flagged; `^7.4` and open ranges are not. 10 tests.
- **VG1394 — `mysql2` client-side escaping in `connection.query()` / `connection.escape()` / `SqlString.escape()` escaped single quotes with a backslash regardless of server SQL mode, enabling SQL injection under `NO_BACKSLASH_ESCAPES` even on parameterized queries (CVE-2026-139877 / GHSA-f763-mv98-7rv9, high, CVSS 3.1 7.4).** Closes the residual `3.22.0–3.24.x` window above the earlier auth-downgrade rule; fixed in `3.25.0`. Exact `3.22.0–3.24.x` and `~3.22–~3.24` flagged; `^3.22+` and open ranges are not. 11 tests.

CVE version-pin rule count 368 → 370.

## [3.97.0] - 2026-12-21

### Added — 2 rules from daily intel: network-ai, terriajs-server (741 → 743 rules)
- **VG1391 — `network-ai` `APSAdapter` initialized with fail-open local signature verification that accepted any non-empty signature string when no custom `verifySignature` callback was supplied, enabling unauthenticated privilege escalation to `SHELL_EXEC` permission tokens (GHSA-3jf7-33vc-hgf4, high, CVSS 3.1 8.6).** Affected `<= 5.13.3`, fixed in `5.13.4`. Every `0.x–4.x` spec, exact `5.0.0–5.13.3`, and `~5.0–~5.12` flagged; `^5` and `~5.13` are not. 10 tests.
- **VG1392 — `terriajs-server` `blacklistedAddresses` denylist omitted reserved IPv4/IPv6 ranges including CGNAT `100.64.0.0/10`, link-local `fe80::/10`, and IPv4-mapped IPv6 `::ffff:0:0/96`, enabling SSRF to non-global endpoints (CVE-2026-34583 / GHSA-r86g-382c-jjp2, high, CVSS 3.1 7.5).** Affected `< 5.0.0-alpha.2` (all `0.x–4.x` releases), fixed in `5.0.0-alpha.2` (stable `5.0.0`). Every `0.x–4.x` spec (`exact`, `~`, `^`) flagged; `5.0.0+` and open ranges are not. 9 tests.

CVE version-pin rule count 366 → 368.

## [3.96.0] - 2026-12-20

### Added — 5 rules from daily intel: @convex-dev/auth, convex, tedious, node, parse-nested-form-data (736 → 741 rules)
- **VG1386 — `@convex-dev/auth` phone sign-in account takeover (GHSA-v5f6-vr9p-5pr6, critical, CVSS 4.0 9.3) and password brute-force rate-limit bypass (GHSA-8294-qrgq-r2pw, critical, CVSS 4.0 9.3).** Closes the residual `0.0.98` window left after VG1350 and VG1380; fixed in `0.0.99`. Exact `0.0.98` and `^0.0.98` flagged; `~0.0.98` is not. 7 tests.
- **VG1387 — `convex` CLI hardcoded local deployment secret enables cross-origin admin key derivation and code execution (GHSA-x7w9-v9f4-288p, high, CVSS 4.0 8.7).** Closes the residual `1.15.0–1.21.x` window left before VG1382; fixed in `1.41.0`. Exact `1.15.0–1.21.x` and `~1.15–~1.21` flagged; `^1` is not. 9 tests.
- **VG1388 — `tedious` accepted unchecked server-sent `ENVCHANGE PACKET_SIZE` values, causing a synchronous infinite loop and heap exhaustion in `OutgoingMessageStream._write()` (CVE-2026-150442 / GHSA-2mw9-3rwf-qwcg, high, CVSS 4.0 8.2).** Affected `<= 20.4.0`, fixed in `20.4.1`. Every `0.x–19.x` spec, exact `20.0.0–20.4.0`, and `~20.0–~20.3` flagged; `^20` and `~20.4` are not. 9 tests.
- **VG1389 — Node.js 26.x V8 `JSON.parse()` use-after-free in `JsonParser::ParseJsonValue()` corrupts process memory and enables remote code execution via malformed deeply nested JSON (CVE-2026-143945 / GHSA-x786-6gw9-p85p, critical, CVSS 3.0 9.8).** Affected `26.0.0–26.15.0`, fixed in `26.15.1`. Exact `26.0.0–26.15.0` and `~26.0–~26.14` flagged; `^26`, `~26.15` and open ranges are not. 10 tests.
- **VG1390 — `parse-nested-form-data` event-loop denial of service via large array indices in form field names (CVE-2026-150447 / GHSA-27g4-8gfp-mm2j, high, CVSS 3.1 7.5).** Affected `1.0.0–1.0.x`, fixed in `1.1.0`. Exact `1.0.x` and `~1.0.x` flagged; `^1.0` is not. 7 tests.

CVE version-pin rule count 361 → 366.

### Security
- Plugin loading is opt-in via `GUARDVIBE_ALLOW_PLUGINS=1`. Repo-local config and `guardvibe-rules-*` packages are not imported automatically. Config lookup stops at the repository root or `$HOME`. Plugin paths are resolved and confined to the project, and plugin tools cannot override built-in tool names.
- `review_pr` validates the `base` ref, resolves it to a commit, and passes `--end-of-options` to git.
- MCP file tools reject paths outside the working directory / MCP roots. Directory walkers use `lstat` and skip symlinks.
- Secret findings use a shared redactor that keeps a short prefix, the last four characters, and the length.
- Untracked files that are not gitignored are reported as `untracked-unignored` instead of protected.
- CI-safe config mode reads `.guardviberc` from the base branch and reports working-tree drift.
- Plugin rules must use global regular expressions, and scanners advance past zero-length matches.

## [3.95.0] - 2026-12-13

### Added — 3 rules from daily intel: vite + vite-plus, @wbce-d9/api + @wbce-d9/directus9, middleware-if-unless (733 → 736 rules)
- **VG1383 — Vite's `__vite-browser-external` / `__vite-optional-peer-dep` virtual modules embedded the requested id without escaping, so one request to a network-exposed dev server injected code that Vite evaluated, giving remote code execution and reads outside `server.fs.allow` (CVE-2026-140097 / GHSA-p4f5-76q4-ffq7, critical, in CISA KEV since 2026-12-11).** Rule severity is high: only dev servers started with `--host` / `server.host` are reachable, matching VG1088 and VG1259. vite 4.0.0–6.4.5, 7.0.0–7.3.7, 8.0.0–8.1.6, 8.2.0–8.2.4, 8.3.0–8.3.6 and vite-plus <= 1.5.0; every 4.x/5.x spec is flagged (no fix on those lines), ^6/^7/^8 and tildes that reach a fix are not. 26 tests.
- **VG1384 — d9 unauthenticated denial of service: `deep` query prototype pollution that crashes the process (GHSA-3422-566c-6jgv), Argon2 cost taken from a caller-supplied hash on `/utils/hash/verify` (GHSA-vj8w-6ggc-jp53), and unbounded image transform dimensions on `/assets` (GHSA-x6rf-prwv-q8pp), all high.** Closes the @wbce-d9/api 12.7.3–12.9.0 and @wbce-d9/directus9 12.0.25–12.0.28 window left after VG1372; fixed in 12.9.1 / 12.0.29. 14 tests.
- **VG1385 — middleware-if-unless 1.6.0 hashed router cache keys from only the endpoint array's length, first and last entries, so colliding `.unless()` calls reused the wrong router and skipped auth middleware (CVE-2026-85710 / GHSA-qh3v-q696-68m4, high).** Exact 1.6.0 only; fixed in 1.6.1. 7 tests.

CVE version-pin rule count 358 → 361.

## [3.94.0] - 2026-12-12

### Added — 5 rules from daily intel: @circleci/mcp-server-circleci, @frontmcp/auth + @frontmcp/sdk, @convex-dev/auth, convex-helpers, convex (728 → 733 rules)
- **VG1378 — @circleci/mcp-server-circleci's shared-token remote transport could be reached by any non-browser client that sends `Host: localhost`, giving unauthenticated tool calls (run_pipeline) under the org's CircleCI token (CVE-2026-95858 / GHSA-xv5j-cwgj-22r4, critical); outputDir and filename inputs also allowed arbitrary file writes (CVE-2026-95857 / GHSA-4pxc-9x5p-39fc, high).** Closes the 0.17.0–0.19.1 window left after VG1370, fixed in 0.19.2; every 0.17.x/0.18.x spec and exact 0.19.0–0.19.1 are flagged, ^0.19 and ~0.19 are not. 10 tests.
- **VG1379 — @frontmcp/auth transparent mode added the token's own `iss` to the issuer allow-list and @frontmcp/sdk never checked `aud`, so any token signed by a configured JWKS key authenticated (CVE-2026-67532 / GHSA-hvvp-67p3-j379, high).** Both packages before 1.5.4; every 0.x spec, exact 1.0.0–1.5.3 and ~1.0–~1.4 are flagged, ^1 and ~1.5 are not. 12 tests.
- **VG1380 — @convex-dev/auth verification codes can still be brute-forced into account takeover after the 0.0.95 fix (GHSA-hmvv-g278-4x95, critical).** Closes the 0.0.95–0.0.97 window left after VG1350, fixed in 0.0.98; exact and ^0.0.x pins are flagged, ~0.0.x is not. 9 tests.
- **VG1381 — convex-helpers stream / paginator paginate() trusted client cursors outside the declared index range, returning other users' rows (GHSA-g5c8-w9fp-h5vm, high).** 0.1.64 up to 0.1.126, fixed in 0.1.127; only exact pins are flagged. 9 tests.
- **VG1382 — convex CLI anonymous mode exposed every local deployment's admin key cross-origin (1.22–1.40, GHSA-p8mc-r577-q897) and via DNS rebinding (1.41–1.47, GHSA-qw8j-4xj7-6f28), letting any web page run code on the developer's machine (high).** Fixed in 1.48.0; exact 1.22.0–1.47.x and ~1.22–~1.47 are flagged, ^1 is not. 11 tests.

CVE version-pin rule count 353 → 358.

## [3.93.0] - 2026-12-11

### Added — 4 rules from daily intel: braintrust, @saulx/utils, @opena2a/aim-sdk, kanban (724 → 728 rules)
- **VG1374 — braintrust's Claude Agent SDK instrumentation copied query() options into span metadata, so an Anthropic API key passed as `options.apiKey` was stored in Braintrust traces readable by anyone with project access (CVE-2026-85273 / GHSA-h8xp-g5cq-35xw, high).** 0.4.0 up to 3.23.0, fixed in 3.23.1; every 0.4–2.x spec, exact 3.0.0–3.23.0 and ~3.0–~3.22 are flagged, ^3 and ~3.23 are not. 13 tests.
- **VG1375 — @saulx/utils deepMerge() and deepMergeArrays() copied `__proto__` from untrusted objects, polluting Object.prototype process-wide (CVE-2026-113777 / GHSA-h939-v5pf-p5xq, high).** Every release up to 6.7.2, fixed in 6.7.3; every 0.x–5.x spec, exact 6.0.0–6.7.2 and ~6.0–~6.6 are flagged, ^6 and ~6.7 are not. 10 tests.
- **VG1376 — @opena2a/aim-sdk verifyDelegation / verifyDelegationChain never enforced the signed expiry window, so expired delegations (and children of expired parents) still verified (CVE-2026-82400 / GHSA-m735-6r63-9h7q, high).** 1.0.0–1.0.2, fixed in 1.0.3; only exact pins are flagged. 8 tests.
- **VG1377 — the kanban CLI's local runCommand tRPC endpoint ran shell commands with no authentication or Host validation, reachable from any web page via DNS rebinding (CVE-2026-62678 / GHSA-33x2-jv8j-4cxv, high).** Every release up to 0.1.65, fixed in 0.1.66; every 0.0.x spec and exact 0.1.0–0.1.65 are flagged, ^0.1 and ~0.1 are not. 10 tests.

CVE version-pin rule count 349 → 353.

## [3.92.0] - 2026-12-10

### Added — 5 rules from daily intel: mongodb, @circleci/mcp-server-circleci, @contract-case/case-connector, d9, @enclave-vm/core (719 → 724 rules)
- **VG1369 — the mongodb driver checked mongodb+srv:// SRV targets against the parent domain before canonicalizing them, so a target like `attacker.example/.cluster.example.com` redirects database traffic to an attacker host and TLS validates the attacker's certificate (CVE-2026-126837 / GHSA-qmhq-mh7j-xr7c, critical).** 3.3.3 through 7.7.x, fixed only in 7.8.0; every 3.3.3–6.x spec (no fixed release on those majors) and exact/tilde 7.0–7.7 are flagged, ^7 is not. 13 tests.
- **VG1370 — @circleci/mcp-server-circleci interpolated run_evaluation_tests file names unquoted into CI shell commands (unauthenticated RCE in shared-token mode, CVE-2026-95856 / GHSA-m9x7-h9px-p447, critical) and did not validate Host/Origin, so DNS rebinding invoked tools with the developer's PAT (CVE-2026-95855 / GHSA-jwj7-74jh-p5c4, critical).** Every release before 0.17.0; every 0.0.x–0.16.x spec is flagged. 8 tests.
- **VG1371 — @contract-case/case-connector's unauthenticated loopback gRPC server passed LOAD_PLUGIN module names to dynamic import(), so a local process runs arbitrary code via a data: URI (CVE-2026-71484 / GHSA-q786-2x7v-hqmc, high).** 0.16.0–0.29.x, fixed in 0.30.0; every 0.16.x–0.29.x spec is flagged. 9 tests.
- **VG1372 — d9 (@wbce-d9/api, @wbce-d9/directus9) Webhook Flow secret leak, concealed-field extraction via aggregates, missing COOP on SSO pages and GraphQL alias health-check DoS (GHSA-783c-g97w-mq7q / GHSA-3xcw-6mj4-4c25 / GHSA-qvr7-q37g-v896 / GHSA-3hmc-phch-vq53, high).** @wbce-d9/api < 12.7.3 and @wbce-d9/directus9 < 12.0.25 (union of the nested ranges); pre-12 lines with any prefix, exact pins and tilde below the fix minor are flagged, ^12 is not. 15 tests.
- **VG1373 — @enclave-vm/core sandbox escapes to a host Function constructor via bind chains and host-realm functions behind the membrane, plus a Node.js 24 host crash (CVE-2026-103934 / GHSA-r2vf-x7cg-3g52, CVE-2026-129311 / GHSA-7h2h-f5h3-mjg5, critical; CVE-2026-129310 / GHSA-j3v4-xfqw-7r96, high).** Every release up to 2.18.x, fixed in 2.19.0; every 0.x/1.x spec and exact/tilde 2.0–2.18 are flagged, ^2 is not. 10 tests.

CVE version-pin rule count 344 → 349.

## [3.91.0] - 2026-12-09

### Added — 4 rules from daily intel: mongodb, @phala/dcap-qvl, frontmcp, @mobilenext/mobile-mcp (715 → 719 rules)
- **VG1365 — the mongodb driver, with timeoutMS set, threw MongoOperationTimeoutError after a write was sent but returned the connection to the pool with the reply unread, so the next operation received another operation's reply (CVE-2026-119179 / GHSA-77w5-j825-v4qm, high).** 6.11.0–6.21.x fixed in 6.22.0, 7.0.0–7.7.x fixed in 7.8.0; exact and tilde pins on those minors are flagged, caret is not. 13 tests.
- **VG1366 — the JavaScript DCAP verifier in @phala/dcap-qvl never verified CRL signatures, issuers or validity dates and failed open on malformed CRLs, so attacker-supplied collateral decides revocation (CVE-2026-102355 / GHSA-2cjj-h43h-m6xj, high).** Every release up to 0.5.2, fixed in 0.5.3; every 0.0.x–0.4.x spec and exact 0.5.0–0.5.2 are flagged, ^0.5 and ~0.5 are not. 9 tests.
- **VG1367 — frontmcp install joined the fetched manifest's name and bundle into ~/.frontmcp/apps without validation, so a "../.." name overwrites files such as ~/.bashrc (CVE-2026-67534 / GHSA-h8wf-g76c-wjwg, high).** Every release up to 1.5.6, fixed in 1.5.7; every 0.x spec, exact 1.0.0–1.5.6 and ~1.0–~1.4 are flagged, ^1 and ~1.5 are not. 10 tests.
- **VG1368 — @mobilenext/mobile-mcp's SSE mode (--port) bound Express to 0.0.0.0 with no authentication, exposing every device-control tool to the local network (CVE-2026-108391 / GHSA-7fcv-4hr6-54fw, high).** Every release before 0.0.51, fixed in 0.0.51; exact and ^ specs on 0.0.0–0.0.50 are flagged, ~0.0 is not. 8 tests.

CVE version-pin rule count 340 → 344.

## [3.90.0] - 2026-12-08

### Added — 3 rules from daily intel: unzipper, whatsapp-api-js, express-restify-mongoose (712 → 715 rules)
- **VG1362 — unzipper Extract() validates entry paths with a string-prefix check, so an entry like `../dest-evil/x` escapes into a sibling directory sharing the extraction root's name prefix (CVE-2026-59972 / GHSA-2756-j7rr-9464, high).** Every release up to 0.12.3 (includes the CVE-2018-1002203 range), fixed in 0.12.4; every 0.0.x–0.11.x spec and exact 0.12.0–0.12.3 are flagged, ^0.12 and ~0.12 are not. 11 tests.
- **VG1363 — whatsapp-api-js node:http and Vercel webhook middlewares buffer the whole POST body before verifying the signature, so an unauthenticated caller can exhaust process memory (CVE-2026-84991 / GHSA-647v-fx48-f595, high).** Every release up to 6.2.1, fixed in 6.2.2; every 0.x–5.x spec, exact 6.0.0–6.2.1 and ~6.0 / ~6.1 are flagged, ^6 and ~6.2 are not. 10 tests.
- **VG1364 — express-restify-mongoose passes user-supplied query JSON to Mongoose .where() filtering only $regex, so $where / $function / $accumulator run JavaScript on the MongoDB server (CVE-2026-85281 / GHSA-5r4m-2pw8-7gvw, high).** Every release before 9.0.13, fixed in 9.0.13; every 0.x–8.x spec and exact 9.0.0–9.0.12 are flagged, ^9 and ~9.0 are not. 10 tests.

CVE version-pin rule count 337 → 340.

## [3.89.0] - 2026-12-07

### Added — 1 rule from daily intel: @imrrd/powershell-mcp / powershell-mcp (711 → 712 rules)
- **VG1361 — PowerShell MCP passes the caller's WinRM username and plaintext password inside the -Command argument of the spawned powershell process, so process-creation logs, EDR / SIEM telemetry and local users can recover the credential (CVE-2026-137184 / GHSA-mf4q-589h-8gwx, high).** @imrrd/powershell-mcp 0.3.2–0.5.2 (fixed 0.5.3) and the deprecated unscoped powershell-mcp (all releases, no fix); every 0.3.x / 0.4.x spec and exact 0.5.0–0.5.2 are flagged, ^0.5 and ~0.5 are not; every powershell-mcp spec is flagged. 16 tests.

CVE version-pin rule count 336 → 337.

## [3.88.0] - 2026-12-05

### Added — 5 rules from daily intel: cross-spawn, websocket-driver, engine.io, vue-i18n / vue-i18n-bridge, vue-i18n / petite-vue-i18n / @intlify/* (706 → 711 rules)
- **VG1356 — cross-spawn on Windows skips batch-file argument escaping when the command contains quotes, a cmd.exe separator or trailing whitespace, or when options.env.PATHEXT differs, so an argument such as "&calc runs arbitrary commands (CVE-2026-137197 / GHSA-w3gc-668g-rf8f, high).** Residual window past VG1337: exact 6.0.7 and 7.1.0 are flagged (fixed 6.0.8 / 7.1.1); ^ and ~ ranges are not. 11 tests.
- **VG1357 — websocket-driver crashes when message data arrives in the same TCP chunk as the handshake headers, and buffers without limit when a client ignores the server's Close frame (CVE-2026-144303 / GHSA-mxfr-rg9v-vp3c, CVE-2026-144302 / GHSA-pgmr-8h6h-x8vv, high).** Residual window past VG1353: exact 0.8.2 is flagged (fixed 0.8.3); ^0.8 and ~0.8 are not. 7 tests.
- **VG1358 — engine.io buffers polling POST bodies chunk by chunk without a bound, so many tiny chunks exhaust server memory (CVE-2026-144306 / GHSA-c8pq-854x-25q2, high).** Residual window past VG1339: exact 6.6.12 is flagged (fixed 6.6.13); ^6 and ~6.6 are not. 8 tests.
- **VG1359 — Vue I18n merge/set methods write into Object.prototype, the global Object or built-ins when the locale argument is '__proto__', 'constructor' or another prototype member (CVE-2026-144409 / GHSA-mp7h-j8pr-w35w, high).** End-of-life lines with no fix: every vue-i18n 7.x/8.x spec (exact, ~, ^) and every vue-i18n-bridge spec are flagged; 9.x–11.4.13 is already covered by VG1287/VG1334; pre-releases are not pinned. 13 tests.
- **VG1360 — Vue I18n sanitizeTranslatedHtml leaves javascript: URLs in unterminated attribute values, which in SSR run on into the page and execute (CVE-2026-144408 / GHSA-9qc3-h48f-7h96, high).** Residual window past VG1287: exact 11.4.14–11.4.18 of vue-i18n, petite-vue-i18n, @intlify/core-base, @intlify/core, @intlify/vue-i18n-core and @intlify/shared are flagged (fixed 11.4.19); ^11 and ~11.4 are not. 14 tests.

CVE version-pin rule count 331 → 336.

## [3.87.0] - 2026-12-04

### Added — 5 rules from daily intel: mongoose, dompurify, websocket-driver, html-minifier-next / html-minifier, @theia/* (701 → 706 rules)
- **VG1351 — Mongoose sanitizeProjection can be bypassed with '+path' in exclusive projections, Map paths and aggregation-expression values, so a user-controlled projection returns select: false fields such as password hashes (CVE-2026-142596 / GHSA-xfcm-rmv3-crmq, high).** Residual window past VG1314: exact 8.24.7–8.24.9 and 9.11.4–9.12.1 and ~9.11.x are flagged (fixed 8.24.10 / 9.12.2); ^8, ^9, ~8.24 and ~9.12 are not. 15 tests.
- **VG1352 — DOMPurify SAFE_FOR_TEMPLATES output with a nested <form> reassembles into a live {{…}} expression when reparsed via innerHTML, giving XSS through Vue / AngularJS in-DOM templates (CVE-2026-144292 / GHSA-hrxw-jjj6-2g2j, high).** Residual window past VG1264: exact 3.4.17+ and ~3.4.17+ are flagged (fixed 3.5.0); ^3 is not. 8 tests.
- **VG1353 — websocket-driver keeps whole TCP read buffers alive through 1-byte fragment slices, letting an unauthenticated client exhaust server memory (CVE-2026-140000 / GHSA-j7r2-xppq-m353, high).** Residual window past VG1344: exact 0.8.1 is flagged (fixed 0.8.2); ^0.8 and ~0.8 are not. 7 tests.
- **VG1354 — html-minifier-next and html-minifier minify() regexes backtrack quadratically on htmlmin:ignore blocks and default custom fragments, stalling the process on one large input (CVE-2026-140010 / GHSA-9wmg-23wv-h297, high).** html-minifier-next up to 9.1.1 (fixed 9.1.2) and html-minifier 3.1.1–5.0.0 (fixed 5.0.1); ^9 / ~9.1 and ^5 / ~5.0 are not flagged. 20 tests.
- **VG1355 — Eclipse Theia request-service RPC fetches attacker URLs server-side and returns the body (SSRF), and a fail-open WebSocket origin check lets a foreign page open a shell terminal and run commands (CVE-2026-10055 / GHSA-2m57-xxmh-v696, CVE-2026-10054 / GHSA-78g8-vm3p-97c6, high).** @theia/core and @theia/terminal 1.8.1–1.72.x, @theia/request 1.26.0–1.72.x (fixed 1.73.0); ^1 is not flagged. 16 tests.

CVE version-pin rule count 326 → 331.

## [3.86.0] - 2026-12-03

### Added — 4 rules from daily intel: mcp-ssh-manager, codebase-memory-mcp, tar, @convex-dev/auth (697 → 701 rules)
- **VG1347 — mcp-ssh-manager builds ssh_backup_* and ssh_db_* remote commands from unescaped tool arguments, so a crafted argument runs arbitrary commands on every managed SSH host; ssh_db_list stays reachable in readonly mode (CVE-2026-129995 / GHSA-qwwm-vrm9-4mw8, CVE-2026-77383 / GHSA-4jx9-2fwj-pg4j, high).** Before 3.8.5 (database helpers fixed in 3.6.7, backup tools in 3.8.5); 0.x–2.x (^, ~, exact), ~3.0–~3.7 and exact pins are flagged, ^3 and ~3.8 are not. 10 tests.
- **VG1348 — codebase-memory-mcp heap overflow when indexing a repository with a crafted .codebase-memory/ artifact, and stack out-of-bounds write from a query_graph RETURN / WITH clause with more than 32 items (CVE-2026-114495 / GHSA-8xwq-xv2x-853r, CVE-2026-114494 / GHSA-vpgh-g3jg-ggx9, high).** Before 0.9.0; every 0.0–0.8 spec is flagged. 9 tests.
- **VG1349 — node-tar cluster of 19 advisories: lexical symlink containment checks let extraction escape the target directory, PAX / GNU / ustar parsing differentials forge or hide entries, and small archives exhaust memory, crash or deadlock extraction (CVE-2026-140230 … CVE-2026-140252, high).** Before 8.0.0, plus 8.0.0–8.0.1 for the path-reservation exhaustion (fixed 8.0.2); every 0.x–7.x spec and exact 8.0.0 / 8.0.1 are flagged, ^8 and ~8.0 are not; specs already flagged by VG909 are excluded so the two rules do not overlap. 19 tests.
- **VG1350 — Convex Auth did not rate-limit verification-code attempts, so an unauthenticated caller can brute-force Email / Phone OTP codes and take over accounts (CVE-2026-141544 / GHSA-c3rg-jwq9-3233, high).** Before 0.0.95; exact and ^0.0.x pins are flagged, ~0.0.x is not. 8 tests.

CVE version-pin rule count 322 → 326.

## [3.85.0] - 2026-12-02

### Added — 5 rules from daily intel: minimatch, ws, websocket-driver, react-router, http-proxy-middleware (692 → 697 rules)
- **VG1342 — minimatch 11.0.0 mergeRows() joins the whole row at every part position, so a long wildcard-only pattern compiles in quadratic time and blocks the event loop for seconds (CVE-2026-140008 / GHSA-cf2h-pxjq-68xw, high).** 11.0.0–11.0.6, fixed 11.0.7; exact pins only. 9 tests.
- **VG1343 — ws queues automatic Pong replies without limit, so a peer that floods Ping frames and stops reading exhausts memory, residual window after VG1128 (CVE-2026-140009 / GHSA-37g9-w4hg-h9qr, high).** Before 5.2.8, 6.2.7, 7.5.14 and 8.23.0; covers 0.x, 1.0.x, 5.2.5–5.2.7, 6.2.4–6.2.6, 7.5.11–7.5.13 and 8.21.0–8.22.x (the rest already flagged by VG1128 and older ws rules); ^0.x, ^1.0, ~8.21 / ~8.22 are flagged, ^5–^8 are not. 22 tests.
- **VG1344 — websocket-driver draft75/76 parser corruption and crash, Sec-WebSocket-Key1 overflow crash, pong-payload prototype lookup crash, zero-length fragment and post-close buffering memory exhaustion (CVE-2026-140004 / GHSA-v36f-rjg3-3v46, CVE-2026-140003 / GHSA-c4gv-fww2-jp3r, CVE-2026-140005 / GHSA-9g4r-f5gq-qjrr, CVE-2026-140001 / GHSA-7487-9gcw-9w8w, CVE-2026-140002 / GHSA-v674-7268-hvqh, critical).** Before 0.8.1 (three fixed in 0.8.0, two in 0.8.1); every 0.0–0.7 spec and exact 0.8.0 are flagged, ^0.8 / ~0.8 are not. 12 tests.
- **VG1345 — React Router matchPath / matchRoutes trailing-slash handling backtracks polynomially on crafted paths, residual 6.x window (CVE-2026-139998 / GHSA-x8j4-g9rr-8j87, high).** 6.0.0 before 7.18.3 and 8.0.0 before 8.3.1; 7.x and 8.x already flagged by VG1086 / VG1338, so this rule covers 6.x only, where no fix exists — ^, ~ and exact 6.x are flagged. 11 tests.
- **VG1346 — http-proxy-middleware leaves Upgrade requests outside pathFilter without a socket error listener, so a reset connection crashes the gateway (CVE-2026-140102 / GHSA-hvp5-3mrg-q5hg, high).** 0.8.0 before 2.0.12, 3.0.0 before 3.0.11, 4.0.0 before 4.2.2; 0.8+ and 1.x (^, ~, exact), ~4.0 / ~4.1 and exact pins below each fix are flagged, ^2–^4 and ~2.0 / ~3.0 / ~4.2 are not. 18 tests.

CVE version-pin rule count 317 → 322.

## [3.84.0] - 2026-12-01

### Added — 5 rules from daily intel: cross-spawn, react-router, engine.io, vite-plus, isomorphic-git (687 → 692 rules)
- **VG1337 — cross-spawn on Windows escapes batch file arguments for only one cmd.exe parse outside node_modules/.bin shims, so a crafted argument to npm.cmd or any %*-forwarding batch file breaks out of its quotes and runs arbitrary commands (CVE-2026-137199 / GHSA-ghv9-86vm-4v8m, critical).** Before 6.0.7 and 7.0.0–7.0.x, fixed 6.0.7 / 7.1.0; every line below 6, exact 6.0.0–6.0.6 and exact or ~7.0.x pins are flagged, ^6, ~6.0 and ^7 are not. 14 tests.
- **VG1338 — React Router unbounded route-manifest path expansion DoS and turbo-stream deserializer prototype pollution, residual window after VG1086 (CVE-2026-139995 / GHSA-2rq8-3rm6-2w8f, CVE-2026-139996 / GHSA-qhgm-jj2j-75wj, high).** 7.15.0–7.18.4 and 8.0.0–8.5.0, fixed 7.18.5 / 8.5.1; exact and ~7.15–~7.17 / ~8.0–~8.4 pins are flagged, carets and ~7.18 / ~8.5 are not. 17 tests.
- **VG1339 — engine.io leaves aborted invalid upgrade sockets without an error listener, so an ECONNRESET throws an uncaught exception and kills the process (CVE-2026-137200 / GHSA-v775-f652-7rv6, high).** Before 6.6.12, fixed 6.6.12; covers every line below 6.5 and 6.6.10–6.6.11 (6.5.x–6.6.9 already flagged by VG1135 / VG1177); ^6 and ~6.6 are not flagged. 14 tests.
- **VG1340 — Vite+ takes its registry from a project .npmrc, interpolates the registry's version string unquoted into shell output of vp env use, and runs its pnpm download without a digest check (CVE-2026-137190 / GHSA-p79r-mf8q-r78h, CVE-2026-137191 / GHSA-5qr3-w62x-jmwx, high).** Up to 1.5.0, fixed 1.5.1; ^0.x, ~0.x, ~1.0–~1.4 and exact pins are flagged, ^1 and ~1.5 are not. 10 tests.
- **VG1341 — isomorphic-git cherry-pick writes through tracked symlinks outside the worktree, and .git::$INDEX_ALLOCATION aliases the gitdir on NTFS, residual window after VG1309 (CVE-2026-86017 / GHSA-pvh8-4vwp-j58p, CVE-2026-77355 / GHSA-6fxm-h49m-4fg3, high).** 1.38.6–1.38.7, fixed 1.38.8; exact pins only. 8 tests.

CVE version-pin rule count 312 → 317.

## [3.83.0] - 2026-11-27

### Added — 2 rules from daily intel: ruflo, @appium/storage-plugin (685 → 687 rules)
- **VG1335 — ruflo MCP bridge exposes POST /mcp with no authentication and binds to all interfaces in the default docker-compose, so any network client can call terminal_execute, get a shell, read provider API keys and poison the AgentDB pattern store (CVE-2026-59726 / GHSA-c4hm-4h84-2cf3, critical).** Before 3.16.3, fixed 3.16.3; ~3.0–~3.15 and exact pins are flagged, ^3 and ~3.16 are not. 11 tests.
- **VG1336 — @appium/storage-plugin POST /storage/delete joins the unsanitized name onto the storage root and rimrafs it, so an unauthenticated client can recursively delete any file the Appium user can write (CVE-2026-58192 / GHSA-jwgx-mp9m-jwcr, high).** Before 1.1.6, fixed 1.1.6; ^0.x, ~0.x, ~1.0 and exact pins are flagged, ^1 and ~1.1 are not. 11 tests.

CVE version-pin rule count 310 → 312.

## [3.82.0] - 2026-11-24

### Added — 1 rule from daily intel: vue-i18n (684 → 685 rules)
- **VG1334 — vue-i18n escapeParameterHtml escapes parameters but not attribute contexts, so a message that puts a parameter inside a tag attribute and is rendered with v-html runs script (CVE-2025-53892 / GHSA-x8qp-wqqm-57ph, medium).** Closes the window below the incomplete fix covered by VG1287: vue-i18n, @intlify/core and @intlify/core-base 9.0.0–9.14.4, 10.0.0–10.0.7 and 11.0.0–11.1.9, @intlify/vue-i18n-core from 9.2.0, petite-vue-i18n on 10.x and 11.x (fixed 9.14.5 / 10.0.8 / 11.1.10); ~9.0–~9.13, ~11.0 and exact pins are flagged, every ^ spec and ~9.14, ~10.0, ~11.1 are not. 25 tests.

CVE version-pin rule count 309 → 310.

## [3.81.0] - 2026-11-21

### Added — 2 rules from daily intel: aedes, obsidian-sync-mcp (682 → 684 rules)
- **VG1332 — aedes MQTT broker crashes on a deeply nested topic: qlobber throws "too many words" and nothing catches it, so one PUBLISH, SUBSCRIBE or Will topic kills the broker (CVE-2026-63341 / GHSA-xxqp-5qx8-gj5q, high).** Before 1.1.1, fixed 1.1.1; ^0.x, ~0.x, ~1.0 and exact pins are flagged, ^1 and ~1.1 are not. 12 tests.
- **VG1333 — obsidian-sync-mcp no-auth HTTP mode skips Host/Origin checks, so a website can DNS-rebind to the local MCP server and read, overwrite and delete vault notes (CVE-2026-77283 / GHSA-mx6p-3fg7-v6pj, high).** Up to 0.5.6, fixed 0.5.7; ^0.0–^0.4, ~0.0–~0.4 and exact pins are flagged, ^0.5 and ~0.5 are not. 10 tests.

CVE version-pin rule count 307 → 309.

## [3.80.0] - 2026-11-20

### Added — 4 rules from daily intel: effect, @doist/todoist-mcp, @augment-vir/node, codewhale (678 → 682 rules)
- **VG1328 — effect Schema.TemplateLiteral compiles String spans to ambiguous lazy wildcards, a cubic-backtracking ReDoS on decode (CVE-2026-121707 / GHSA-7589-6fvf-x4pw, high).** 3.10.0–3.22.0, fixed 3.22.1; the advisory lists everything up to 3.22.0 but Schema only ships inside effect from 3.10.0, so older versions are not flagged; ~3.10–~3.21 and exact pins are flagged, ^3 and ~3.22 are not. 13 tests.
- **VG1329 — @doist/todoist-mcp HTTP server accepts attacker-controlled Host/Origin, so a website can DNS-rebind to the local MCP server and read, write and delete Todoist data (CVE-2026-76807 / GHSA-833v-v58w-294h, critical).** Up to 10.3.2, fixed 10.3.3; ^0–^9, ~10.0–~10.2 and exact pins are flagged, ^10 and ~10.3 are not. 10 tests.
- **VG1330 — @augment-vir/node grep() puts the search pattern into a bash command string, so $() in the pattern runs commands (CVE-2026-63496 / GHSA-xvcc-vqjv-phqh, high).** Before 31.73.5, fixed 31.73.5; ^30, ~ below 31.73 and exact pins are flagged, ^31 and ~31.73 are not. 11 tests.
- **VG1331 — codewhale agent runs shell commands without approval: the read-only classifier auto-approves fd/rg/git grep exec flags, and automations default auto_approve to true (CVE-2026-83816 / GHSA-3mgh-93r5-r7jf; CVE-2026-83817 / GHSA-8hp3-xxrg-v9c8; high).** Up to 0.8.67, fixed 0.9.0; 0.x carets stay within the minor, so ^0.8, ~0.8 and exact pins are flagged. 9 tests.

CVE version-pin rule count 303 → 307.

## [3.79.0] - 2026-11-19

### Added — 5 rules from daily intel: mcp-sanitizer, @libp2p/crypto, @libp2p/gossipsub, install-artifact-from-github, @connorbritain/mssql-mcp-* (673 → 678 rules)
- **VG1323 — mcp-sanitizer lets ported localhost / bracketed IPv6 URLs through its SSRF check and whitelists every /home and /Users path (GHSA-4mfg-r38w-w8fg, CVSS 8.2; GHSA-7w82-6f9j-v9jp, CVSS 7.5; high).** Versions before 1.4.0, fixed 1.4.0; ~1.0–~1.3 and exact pins are flagged, ^1 is not. 9 tests.
- **VG1324 — @libp2p/crypto DER decoder loops over an attacker-claimed length, a pre-auth event-loop stall via Identify (CVE-2026-110789 / GHSA-rvfr-cqwq-rc4j, high, CVSS 7.5).** Up to 5.1.21, fixed 5.1.22; ^1–^4, ~ below 5.1 and exact pins are flagged, ^5 and ~5.1 are not. 10 tests.
- **VG1325 — @libp2p/gossipsub keeps a permanent topics-map entry per subscribed topic with no cap, a memory-exhaustion DoS (CVE-2026-119793 / GHSA-x2vm-cf3p-m2w8, high, CVSS 7.5).** Before 17.0.0, fixed 17.0.0; closes the windows VG1233 does not cover (every line before 15.x and all of 16.x, including ^16 and ~16); 15.x stays with VG1233. 11 tests.
- **VG1326 — install-artifact-from-github writes and loads downloaded native addons with no integrity check, from a mirror an env var can redirect (CVE-2026-73864 / GHSA-88q3-gch3-5396, high, CVSS 7.5).** Up to 1.6.0, fixed 1.7.0; ~1.0–~1.6 and exact pins are flagged, ^1 is not. 9 tests.
- **VG1327 — mssql-mcp MCP tools interpolate table names, columns and WHERE clauses into T-SQL (CVE-2026-63129 / GHSA-2m9m-6cr5-9x25, high, CVSS 8.8).** @connorbritain/mssql-mcp-core and -server up to 0.5.x (fixed 0.6.0), -reader and -writer up to 0.4.x (fixed 0.5.0); 0.x carets stay within the minor, so ^, ~ and exact pins on affected minors are flagged. 13 tests.

CVE version-pin rule count 298 → 303.

## [3.78.0] - 2026-11-17

### Added — 3 rules from daily intel: @sveltejs/kit, code-review-mcp-server (670 → 673 rules)
- **VG1320 — SvelteKit server-only import guard bypass through src/params.js inlines server secrets into the client bundle (CVE-2026-128118 / GHSA-m9j8-jcmv-hp69, high, CVSS 7.5).** @sveltejs/kit 3.0.0–3.1.0, fixed 3.1.1; ~3.0 and exact pins are flagged, ^3 and ~3.1 are not. 11 tests.
- **VG1321 — SvelteKit remote functions form/query/command body parsing blocks the event loop (CVE-2026-128120 / GHSA-3r8g-jcqq-3p5j, high, CVSS 7.5).** @sveltejs/kit 2.42.0–3.1.0, fixed 3.1.1; 2.x has no fix yet but still gets backports, so only exact 2.42.0–2.70.4 and ~2.42–~2.69 are flagged there, plus ~3.0 and exact 3.0.0–3.1.0; ^2, ~2.70, ^3 and ~3.1 are not. 13 tests.
- **VG1322 — code-review-mcp-server command injection through folderPath/baseBranch MCP tool parameters (CVE-2026-68934 / GHSA-jq3q-62jc-fqq9, high).** Versions before 1.5.3, fixed 1.5.3; ~1.0–~1.4 and exact pins are flagged, ^1 and ~1.5 are not. 11 tests.

CVE version-pin rule count 295 → 298.

## [3.77.0] - 2026-11-13

### Added — 1 rule from daily intel: @microsoft/aspire-cli (669 → 670 rules)
- **VG1319 — Aspire CLI insecure temporary directory lets a local user plant an MSBuild response file and read sensitive config (CVE-2026-120778 / GHSA-m63f-xhvm-6mv5, CVE-2026-120792 / GHSA-q6jf-24jf-m3cg, high, CVSS 7.3).** @microsoft/aspire-cli and its five platform packages 13.4.2–13.6.4, fixed 13.6.5; ~13.4, ~13.5 and exact pins are flagged, ^13 and ~13.6 are not. 13 tests.

CVE version-pin rule count 294 → 295.

## [3.76.0] - 2026-11-12

### Added — 2 rules from daily intel: node-opcua, @ohif/extension-dicom-pdf (667 → 669 rules)
- **VG1317 — node-opcua namespace DefaultRolePermissions fail-open lets anonymous clients Write and Call (CVE-2026-95860 / GHSA-xggf-m53x-jc3f, critical).** node-opcua, node-opcua-address-space and node-opcua-server 2.42.0–2.179.x, fixed 2.180.0; ~2.42–~2.179 and exact pins are flagged, ^2 is not. 12 tests.
- **VG1318 — OHIF Viewer dicom-pdf extension DOM XSS via the encapsulated document MIME type (CVE-2026-118670 / GHSA-xwgp-w3pj-q5h3, high, CVSS 8.8).** @ohif/extension-dicom-pdf 3.5.0–3.12.17 and 3.13.0–3.13.9, fixed 3.12.18 / 3.13.10; ~3.5–~3.11 and exact pins are flagged, ^3, ~3.12 and ~3.13 are not; 3.14.0-beta prereleases are not matched. 13 tests.

CVE version-pin rule count 292 → 294.

## [3.75.0] - 2026-11-11

### Added — 5 rules from daily intel: react-server-dom-*, mongoose, bitcoinjs-lib, @nuxt/content (662 → 667 rules)
- **VG1312 — react-server-dom-* React Server Components typed-array deserialization RCE (CVE-2026-126187 / GHSA-xqc2-xf4c-x3h3, critical, CVSS 4.0 9.5).** react-server-dom-webpack / -turbopack / -parcel 19.0.0–19.0.8, 19.1.0–19.1.9, 19.2.0–19.2.8 and 19.3.0, fixed 19.0.9 / 19.1.10 / 19.2.9 / 19.3.1; exact pins only, ^19 and ~19.y can resolve to the fix. 15 tests.
- **VG1313 — Mongoose sanitizeFilter not applied to countDocuments() (CVE-2026-125120 / GHSA-pcrw-h46h-c93h, critical, CVSS 9.8).** Below 6.13.11, 7.8.12, 8.24.3 and 9.9.2; ^ and ~ on 0.x–5.x are flagged, ^6–^9 are not. 17 tests.
- **VG1314 — Mongoose inherited-property writes and ignored connection-level sanitizeFilter (CVE-2026-125117 / GHSA-8332-j7wj-wjw4, CVE-2026-125119 / GHSA-gg4r-jv3p-qx3c, high, CVSS 8.2 / 7.5).** Below 6.13.12, 7.8.13, 8.24.7 and 9.11.4; ^ and ~ on 0.x–5.x are flagged, ^6–^9 are not. 16 tests.
- **VG1315 — bitcoinjs-lib merkle node duplication accepts a forged transaction list (CVE-2026-107846 / GHSA-8vv3-6qpc-gpw6, critical, CVSS 4.0 9.3).** 2.3.0–5.2.0, 6.0.0–6.1.7 and 7.0.0–7.0.1, fixed 5.2.1 / 6.1.8 / 7.0.2; ^2.3+–^4 are flagged, ^5–^7 are not; 7.0.0-rc prereleases are not matched. 16 tests.
- **VG1316 — Nuxt Content unauthenticated SQLite function DoS via the content query API (CVE-2026-102650 / GHSA-xxrh-5hgg-gj4h, high, CVSS 7.5).** 3.0.0–3.15.1, fixed 3.15.2; ~3.0–~3.14 are flagged, ^3 and ~3.15 are not. 10 tests.

CVE version-pin rule count 287 → 292.

## [3.74.0] - 2026-11-10

### Added — 5 rules from daily intel: @strands-agents/sdk, @anthropic-ai/claude-code, isomorphic-git, ag-psd, moleculer (657 → 662 rules)
- **VG1307 — Strands Agents SDK A2A server shares conversation history across callers (CVE-2026-115419 / GHSA-4v6f-7vjh-6x4m, high, CVSS 8.1).** @strands-agents/sdk below 1.5.0, fixed 1.5.0; every 0.x line and ~1.0–~1.4 are flagged, ^1 is not. The Python strands-agents package in the same advisory is not on npm. 9 tests.
- **VG1308 — Claude Code Edit tool TOCTOU symlink race writes outside the workspace (CVE-2026-88968 / GHSA-5xjx-9qx6-jcrv, high, CVSS 4.0 7.7).** Residual window 2.1.179–2.1.250 over VG927 and VG1246, fixed 2.1.251; exact pins only, ^2 and ~2.1 are not flagged. 9 tests.
- **VG1309 — isomorphic-git checkout writes outside the working tree via directory symlink (CVE-2026-63395 / GHSA-9qw7-j9xw-fv9c, high, CVSS 8.8).** Up to 1.38.5, fixed 1.38.6; 0.x and ~1.0–~1.37 are flagged, ^1 and ~1.38 are not. 10 tests.
- **VG1310 — ag-psd totalMemoryLimit bypass allows unbounded layer buffer allocation (CVE-2026-63501 / GHSA-6w3r-6hpr-hp6p, high, CVSS 7.5).** Up to 31.0.0, fixed 31.0.1; ^ and ~ on every major below 31 are flagged, ^31 and ~31.0 are not. 9 tests.
- **VG1311 — Moleculer TCP transporter negative length field infinite loop DoS (CVE-2026-97705 / GHSA-h89v-g948-47vp, high, CVSS 7.5).** Below 0.14.36 and 0.15.0–0.15.1, fixed 0.14.36 / 0.15.2; ^ and ~ on 0.0–0.13 are flagged, ^0.14 / ^0.15 are not. 14 tests.

CVE version-pin rule count 282 → 287.

## [3.73.0] - 2026-11-09

### Added — 3 rules from daily intel: @nx/gradle + @nx/maven, @sd-jwt/core, @enspirit/elo (654 → 657 rules)
- **VG1304 — @nx/gradle and @nx/maven OS command injection via nx.json plugin options (CVE-2026-119282 / GHSA-qm8w-vx34-5j9j, high, CVSS 4.0 7.3).** @nx/gradle 21.0.0–22.7.8 and 23.0.0–23.1.1, @nx/maven 22.0.2–22.7.8 and 23.0.0–23.1.1, fixed 22.7.9 / 23.1.2; ^21 is flagged, ^22 and ^23 are not. 18 tests.
- **VG1305 — SD-JWT tampered disclosures silently dropped instead of rejected (CVE-2026-62374 / GHSA-f9j6-8p6x-r9j6, high, CVSS 4.0 7.1).** @sd-jwt/core up to 0.19.0, fixed 0.20.0; ^0.0–^0.19 are flagged. @sd-jwt/decode has no patched release and is not flagged. 9 tests.
- **VG1306 — Elo compiler code injection cluster (CVE-2026-44267 / GHSA-33r5-xmm8-v6x5, CVE-2026-44266 / GHSA-7w38-ggh5-v542, CVE-2026-44265 / GHSA-x9rp-7wh3-2rj5, critical, CVSS 9.8).** @enspirit/elo up to 1.0.0, fixed 1.0.1; ^0.x / ~0.x are flagged, ^1.0 and ~1.0 are not. 9 tests.

CVE version-pin rule count 279 → 282.

## [3.72.0] - 2026-11-08

### Added — 5 rules from daily intel: @sylphx/pdf-reader-mcp, @highcharts/grid-lite + grid-pro, @highcharts/dashboards, signalk-server + @signalk/resources-provider, @sigstore/oci (649 → 654 rules)
- **VG1299 — @sylphx/pdf-reader-mcp HTTP transport ignores MCP_API_KEY, unauthenticated PDF read (CVE-2026-62264 / GHSA-q344-5v34-gm84, high, CVSS 7.5).** 2.2.0–3.0.0, fixed 3.0.1; 2.x is flagged with ^ and ~, ^3 and ~3.0 are not. 10 tests.
- **VG1300 — Highcharts Grid Lite / Grid Pro configuration XSS cluster (CVE-2026-118254 / GHSA-r5wg-q8fc-p6w2, CVE-2026-118242 / GHSA-6g3c-p4fg-xv47, CVE-2026-116797 / GHSA-5ghw-9mgr-jvx2, CVE-2026-118255 / GHSA-6hgp-fmhr-mrg4, high, CVSS 4.0 up to 8.6).** 2.0.0–3.1.0, fixed 3.2.0; 2.x is flagged with ^ and ~, ^3 is not. 10 tests.
- **VG1301 — Highcharts Dashboards configuration XSS cluster (CVE-2026-118253 / GHSA-58g7-7f52-h92c, CVE-2026-118252 / GHSA-rcqf-f6h2-ccg9, CVE-2026-118245 / GHSA-grj7-r4jv-pw9j, CVE-2026-118255 / GHSA-6hgp-fmhr-mrg4, CVE-2026-116797 / GHSA-5ghw-9mgr-jvx2, high, CVSS 4.0 up to 8.6).** 1.0.0–4.2.2, fixed 4.2.3; 1.x–3.x are flagged with ^ and ~, ^4 and ~4.2 are not. 9 tests.
- **VG1302 — Signal K resources API path traversal discloses the JWT secret, enabling admin token forgery and RCE (GHSA-4xm8-rg9h-jhq2, critical, CVSS 9.8).** signalk-server 2.0.0–2.33.x, fixed 2.34.0, and @signalk/resources-provider 1.0.0–1.5.2, fixed 1.5.3; ^2 / ^1 are not flagged. 12 tests.
- **VG1303 — @sigstore/oci registry credentials sent to a cross-host blob-upload Location (CVE-2026-118763 / GHSA-j63v-mwhm-56jx, high, CVSS 7.4).** Up to 0.7.1, fixed 0.7.2; ^0.0–^0.6 are flagged, ^0.7 is not. 9 tests.

CVE version-pin rule count 274 → 279.

## [3.71.3] - 2026-11-07

### Fixed
- Restores the 3.71.x rules (VG1294–VG1298) as the latest version. 3.71.2 was a registry availability check that carried the 3.70.0 contents. No rule changes; 649 rules, 274 CVE version-pin rules.

## [3.71.1] - 2026-11-07

### Fixed
- Republishes the 3.71.0 contents: the 3.71.0 upload was not made available by the npm registry, so it never reached users. No rule or code changes; rule count stays 649, CVE version-pin rule count 274.

## [3.71.0] - 2026-11-03

### Added — 5 rules from daily intel: @hapi/content + content, @socket.io/cluster-engine, nodejs-whisper, obsidian-tc (644 → 649 rules)
- **VG1294 — @hapi/content quadratic Content-Disposition parameter parsing DoS (CVE-2026-119202 / GHSA-8494-f6mr-cjpv, high, CVSS 7.5).** Up to 6.0.2, fixed 6.0.3; every line below 6 is flagged with ^ and ~, ^6 is not; plus the deprecated, never-fixed `content` 3.0.6–4.0.6. 15 tests.
- **VG1295 — @socket.io/cluster-engine prototype pollution via unsafe client session lookup (CVE-2026-102600 / GHSA-wfpm-5gcm-94cg, high, CVSS 7.5).** Exact pin 0.1.0, fixed 0.1.1; ^0.1 and ~0.1 are not flagged. 7 tests.
- **VG1296 — nodejs-whisper OS command injection via crafted audio file paths (CVE-2026-110644 / GHSA-2f48-3555-fpx6, critical, CVSS 9.8).** Below 0.4.0, fixed 0.4.0; ^0.0–^0.3 and ~0.0–~0.3 are flagged. 8 tests.
- **VG1297 — obsidian-tc MCP server DNS-rebinding drive-by and cross-vault token access (CVE-2026-77363 / GHSA-pqh8-4pj7-32xx, CVE-2026-77366 / GHSA-84c9-qqpq-2pq5, critical, CVSS 9.9).** Below 1.3.1, fixed 1.3.1; ^1 is not flagged. 10 tests.
- **VG1298 — obsidian-tc unowned note overwrite and declined HITL confirmation bypass (CVE-2026-115478 / GHSA-r3g7-r4hr-m258, CVE-2026-115477 / GHSA-737x-cwfr-5vvc, high, CVSS 4.0 7.1).** 1.3.1–1.31.3 above VG1297, fixed 1.31.4; ~1.3–~1.30 are flagged, ^1 and ~1.31 are not. 10 tests.

### Changed
- VG1261 (Storybook dev server) now also cites the companion advisory CVE-2026-114126 / GHSA-px85-f4q5-jh77, which has the same affected and fixed versions; the pattern is unchanged.

CVE version-pin rule count 269 → 274.

## [3.70.0] - 2026-11-02

### Added — 5 rules from daily intel: highcharts, decode-uri-component, follow-redirects, node-forge, joi + @hapi/joi (639 → 644 rules)
- **VG1289 — Highcharts chart-configuration XSS and Object.prototype pollution cluster (CVE-2026-118246 / GHSA-35rr-xwfh-x789, CVE-2026-118251 / GHSA-5793-x2q3-c3q7, CVE-2026-118244 / GHSA-65hg-cf3f-5m39, CVE-2026-116796 / GHSA-mw4f-gj5x-6xr4, CVE-2026-118250 / GHSA-rmqc-xvr3-v46c, CVE-2026-118249 / GHSA-gfvx-2c2g-38wq, high, CVSS 4.0 up to 8.4).** Every release below 11.4.9 is affected by at least one, plus 12.0.0–12.6.1 and 13.0.0–13.1.0; fixed 11.4.9 / 12.6.2 / 13.1.1; ^10 and older are flagged, ^11–^13 are not. 19 tests.
- **VG1290 — decode-uri-component quadratic replacement of percent-encoded runs DoS (CVE-2026-118664 / GHSA-qr28-fpjm-wq7f, high, CVSS 4.0 8.2).** Up to 0.5.0, fixed 0.5.1; ^0.0–^0.4 are flagged, ^0.5 is not. 10 tests.
- **VG1291 — follow-redirects cross-realm sensitiveHeaders array discarded (CVE-2026-116689 / GHSA-mrwp-f3q8-3g9p, high, CVSS 4.0 8.2).** Residual pin 1.16.1 over VG1257, fixed 1.16.2. 8 tests.
- **VG1292 — node-forge PEM ReDoS, PKCS#12 MAC forgery, TLS record DoS and basicConstraints bypass (CVE-2026-118779 / GHSA-7wch-p9px-956x, CVE-2026-118782 / GHSA-jc66-7q78-782g, CVE-2026-119188 / GHSA-8hrf-8g6f-7xwp, CVE-2026-119187 / GHSA-hqq3-7jhf-c5jx, CVE-2026-119190 / GHSA-5x38-2vff-x55p, high, CVSS 7.5).** Up to 1.4.0, fixed 1.4.1; the 0.x lines are flagged with ^ and ~, ^1 is not. 9 tests.
- **VG1293 — joi string().email({ multiple: true }) quadratic split DoS (CVE-2026-118772 / GHSA-4528-x5fx-h6hg, high, CVSS 7.5).** Residual window over VG1174: joi 17.1.1+ on 17.1.x, 17.13.7–17.13.8 and 18.2.6–18.3.0 with ~17.1 / ~18.2, fixed 17.13.9 / 18.3.1; plus the never-fixed @hapi/joi 16.x–17.x (exact, ~ and ^). 23 tests.

CVE version-pin rule count 264 → 269.

## [3.69.0] - 2026-11-01

### Added — 5 rules from daily intel: systeminformation, re2js, @graphql-tools/executor-legacy-ws, vue-i18n, graphql-scalars (634 → 639 rules)
- **VG1284 — systeminformation Windows command injection in services() via Unicode curly quotes (CVE-2026-116576 / GHSA-3f7j-7jwc-fxfj, high, CVSS 7.8).** Residual window over VG1066: everything before 4.17.0 (exact, ~ and ^ — 0.x–4.x never get the fix) and 5.31.6–5.33.15 with ~5.31 / ~5.32; fixed 5.33.16. 15 tests.
- **VG1285 — RE2JS quadratic-time lookbehind matching DoS (CVE-2026-116795 / GHSA-gg6h-894w-4m9c, high, CVSS 7.5).** 2.2.0–2.8.6, fixed 2.8.7. 9 tests.
- **VG1286 — @graphql-tools/executor-legacy-ws per-request connectionParams replayed in later callers' connection_init (CVE-2026-118665 / GHSA-434m-5hcj-pxf3, high, CVSS 4.0 8.2).** Residual pin 1.1.35 over VG1215, fixed 1.1.36. 7 tests.
- **VG1287 — Vue I18n escapeParameter XSS through iframe srcdoc (CVE-2026-118257 / GHSA-83rm-6c8r-g728, high, CVSS 7.2).** vue-i18n, petite-vue-i18n, @intlify/core-base, @intlify/core, @intlify/vue-i18n-core and @intlify/shared at 9.14.5, 10.0.8 and 11.1.10–11.4.13, fixed 11.4.14; the 12.0.0-alpha.4 prerelease pin is left out. 18 tests.
- **VG1288 — graphql-scalars PhoneNumber scalar exponential-backtracking ReDoS (CVE-2026-115887 / GHSA-x8rm-f576-gq67, high, CVSS 7.5).** 1.24.1–2.0.0, fixed 2.0.1; ^1.24.1+ is flagged, ^2 is not. 11 tests.

CVE version-pin rule count 259 → 264.

## [3.68.0] - 2026-10-31

### Added — 5 rules from daily intel: @modelcontextprotocol/node + hono, tinymce, dd-trace, ckeditor5, seroval (629 → 634 rules)
- **VG1279 — MCP TypeScript SDK HTTP adapters accept unbounded request bodies and JSON-RPC batches (GHSA-f897-62hf-6gxq, high, CVSS 7.5).** Residual window over VG1256: @modelcontextprotocol/node 2.0.x (exact and ~2.0) and @modelcontextprotocol/hono 2.0.0; fixed 2.1.0 / 2.0.1. 11 tests.
- **VG1280 — TinyMCE media plugin data-mce-object stored XSS (CVE-2026-116675 / GHSA-mf2p-h6hf-fcwm, high, CVSS 4.0 8.5).** Residual window over VG1079: 7.9.3 and 8.5.1–8.9.2, plus ~8.5–~8.8; fixed 7.9.4 / 8.9.3. 13 tests.
- **VG1281 — dd-trace ReDoS in the default URL query-string obfuscation regex (CVE-2026-116693 / GHSA-x94g-w73q-hpcw, high, CVSS 4.0 8.7).** 2.0.0–5.131.0 and 6.0.0–6.20.0, fixed 5.131.1 / 6.20.1; ^2–^4 are flagged, ^5 / ^6 are not. 15 tests.
- **VG1282 — CKEditor 5 engine XSS through es-toolkit prototype pollution in style attributes (CVE-2026-116688 / GHSA-rh54-vffm-5fvp, high, CVSS 8.1).** ckeditor5 and @ckeditor/ckeditor5-engine 45.0.0–47.7.3 and 48.0.0–48.5.0, fixed 47.7.4 / 48.5.1; ^45 / ^46 are flagged. 16 tests.
- **VG1283 — Seroval fromJSON unchecked array length / sequence index DoS and async-iterator callable invocation (CVE-2026-116581 / GHSA-97r2-qh9m-474h, CVE-2026-116584 / GHSA-wp97-x4hv-qvhp, CVE-2026-116580 / GHSA-7rv5-mrxv-xcr9, high, CVSS 7.5).** Residual window over VG1206: exact pins 1.6.3–1.6.7, fixed 1.6.8. 9 tests.

### Changed
- glob 14.0.2 and minimatch 11.0.1 in the dev dependency tree.

CVE version-pin rule count 254 → 259.

## [3.67.0] - 2026-10-30

### Added — 5 rules from daily intel: git-diff, happy-dom, postal-mime, electron, undici (624 → 629 rules)
- **VG1274 — git-diff OS command injection via crafted strings passed to gitDiff() (CVE-2026-110634 / GHSA-6wfj-92cw-88vg, critical, CVSS 9.8).** Every release below 2.0.7, fixed 2.0.7; ^0 / ^1 are flagged, ^2 is not. 10 tests.
- **VG1275 — happy-dom ESM import-alias code injection, export-name code injection and iframe / stylesheet SSRF (CVE-2026-115895 / GHSA-834v-8h66-3h79, CVE-2026-33943 / GHSA-6q6h-j7hj-3r64, CVE-2026-118660 / GHSA-c8p4-j97h-3vg8, high, CVSS 8.8).** Every release below 21.0.4 is affected by at least one; ^0–^20 are flagged, ^21 is not. 10 tests.
- **VG1276 — postal-mime quadratic CPU on long runs of RFC 2047 encoded words (GHSA-f2hq-32vh-53cc, high, CVSS 7.5).** 3.0.0–4.0.7, fixed 4.0.8. 10 tests.
- **VG1277 — Electron trusts compromised eMudhra intermediate certificates (CVE-2026-115570 / GHSA-jr5w-w6x2-84p9, high, CVSS 7.4).** Residual window over VG1179: the end-of-life 41 line, 42.10.0–42.11.15, 43.5.0–43.8.0 and 44.0.0–44.9.0; fixed 42.11.16 / 43.8.1 / 44.9.1; prerelease pins left out. 19 tests.
- **VG1278 — undici Agent drops custom TLS checkServerIdentity and TLS 1.2 renegotiation crash (CVE-2026-109383 / GHSA-2m5v-pch6-74hx, CVE-2026-87018 / GHSA-qrxm-fqhp-jwvm, high, CVSS 7.5).** Residual window over VG918 / VG919: the never-fixed 5.x line (exact, ~ and ^) and ~6.11.x; fixed 6.29.1 / 7.30.1 / 8.12.2. 11 tests.

CVE version-pin rule count 249 → 254.

## [3.66.0] - 2026-10-27

### Added — 6 rules from daily intel: zod, @graphql-tools/utils, undici, body-parser, multer, @azure/msal-node (618 → 624 rules)
- **VG1268 — zod unbounded array issue accumulation exhausts memory (CVE-2023-54404 / GHSA-mrhx-c7xc-m3w5, high, CVSS 4.0 8.2).** Every release below 4.6.6; zod 3 has no fixed release, so ^0–^3 are flagged and ^4 is not. 10 tests.
- **VG1269 — @graphql-tools/utils mergeIncrementalResult prototype pollution via non-primitive path segments (CVE-2026-114604 / GHSA-c4qx-w738-7hr3, high, CVSS 4.0 8.4).** Residual pin 12.0.1 over VG1214, fixed 12.0.2. 6 tests.
- **VG1270 — undici fetch() process crash on excessive content-encodings (CVE-2026-109869 / GHSA-xjj6-f33q-929c, high, CVSS 7.5).** Residual window over VG1173: 6.28.1–6.29.0, 7.29.1–7.30.0 and 8.10.2–8.12.1, plus ~6.28, ~7.29, ~8.10 and ~8.11; fixed 6.29.1 / 7.30.1 / 8.12.2. 13 tests.
- **VG1271 — body-parser uncaught decoder error on trailing bytes after a compressed body (CVE-2026-111181 / GHSA-27r3-jxmh-p828, high, CVSS 7.5).** Below 1.20.9 and 2.0.0–2.3.x, fixed 1.20.9 / 2.4.0. 11 tests.
- **VG1272 — multer process crash from a pending async fileFilter after request teardown (CVE-2026-113872 / GHSA-q7qp-rjg7-q26m, high, CVSS 7.5).** Residual window over VG1142: 2.3.x–2.4.x, fixed 2.5.0. 7 tests.
- **VG1273 — @azure/msal-node auth code flow discloses parameters to an attacker-controlled endpoint (CVE-2026-109461 / GHSA-xcx6-jx8p-x3h5, high, CVSS 7.5).** 5.x–7.0.x, fixed 7.1.0; 5.0.0 prereleases left out. 10 tests.

### Changed
- zod 4.6.7 and body-parser 2.4.0 in the dependency tree.
- VG1075 pattern anchored to the start of a hostname run; same matches, no quadratic scan on long label runs.

CVE version-pin rule count 243 → 249.

## [3.65.0] - 2026-10-23

### Added — 5 rules from daily intel: Next.js, DOMPurify, Sentry Next.js SDK, toml (613 → 618 rules)
- **VG1263 — Next.js Image Optimization RCE, `use cache` typed-array RCE and Server Actions DoS, residual window (GHSA-2464-fhr4-w9xw, GHSA-673q-mjm6-r5xr, CVE-2026-94482 / GHSA-p3m5-59mp-jv5r, critical, CVSS 4.0 9.5).** All three are fixed in 15.5.28 and 16.4.1. Older pins were already flagged by earlier Next.js rules; this closes exact pins on 15.5.24–15.5.27, 16.3.8+ and 16.4.0, ~16.3.x, and ^12.0 / ^12.1 on the end-of-life 12.x line. 15 tests.
- **VG1264 — DOMPurify SAFE_FOR_TEMPLATES bypass via split template expressions in attached shadow roots (GHSA-cg2g-xh64-v4q7, critical, CVSS 4.0 9.2).** dompurify 3.4.5–3.4.16 (3.4.4 is VG1085), fixed 3.4.17. 8 tests.
- **VG1265 — DOMPurify IN_PLACE hook-detached subtree keeps event handlers armed (GHSA-mrv2-3pqr-j5jr, incomplete fix for GHSA-p98j-92pf-mc4p, high, CVSS 4.0 7.6).** Every dompurify release below 3.4.4; ^0–^2 have no fix on their major and are flagged. 11 tests.
- **VG1266 — @sentry/nextjs middleware bypass under the tunnel route (CVE-2026-114139 / GHSA-mchm-gjx6-7h55, critical, CVSS 4.0 9.1).** @sentry/nextjs 9.36.0–9.47.1 and 10.0.0–10.75.1; the 11.0.0 prereleases are left out. 15 tests.
- **VG1267 — toml quadratic and unbounded-integer DoS in toml.parse() (CVE-2026-114141 / GHSA-4qx8-w7c3-pj3p, CVE-2026-114143 / GHSA-9j65-hcg3-gc64, CVE-2026-114144 / GHSA-9qmh-m7c6-f92p, high, CVSS 4.0 8.7).** Residual window over VG1157: toml 4.2.0–5.0.0 and ^4.x, fixed 5.0.1. 10 tests.

CVE version-pin rule count 238 → 243.

## [3.64.0] - 2026-10-22

### Added — 2 rules from daily intel: Storybook, ApostropheCMS (611 → 613 rules)
- **VG1261 — Storybook dev server code injection from a malicious website via missing origin validation (CVE-2026-114125 / GHSA-f2ph-cmg5-wxc8, critical, CVSS 4.0 9.4).** A website the developer visits while `storybook dev` runs can change project files and, under further conditions, get them executed. Every listed package and line gets a branch: storybook 8.0–8.6.18 / 9.0–9.1.20 / 10.0–10.6.1, @storybook/core, core-server and experimental-addon-test 8.0–8.6.18, @storybook/addon-vitest 9.0–9.1.20 / 10.0–10.6.1, @storybook/addon-mcp 10.6.0–10.6.1; the 11.0.0 alpha prereleases are left out. 34 tests.
- **VG1262 — ApostropheCMS denial of service via pre-auth big-upload import, leaked CSV upload temp files and prototype-member deletion (CVE-2026-113711 / GHSA-86wm-68pq-5jwq, CVE-2026-113658 / GHSA-qhcq-9pm2-c9w9, CVE-2026-113666 / GHSA-j5rq-xfvr-p969, high, CVSS 7.5).** apostrophe < 4.33.0, @apostrophecms/import-export < 3.7.0, @apostrophecms/db-connect < 1.1.0; apostrophe 3.x and older have no fix and are flagged in full. 20 tests.

CVE version-pin rule count 236 → 238.

## [3.63.0] - 2026-10-21

### Added — 5 rules from daily intel: MCP TypeScript SDK, follow-redirects, markdown-it, Vite / launch-editor, Angular router (606 → 611 rules)
- **VG1256 — MCP TypeScript SDK HTTP server memory exhaustion, cross-session task access and cross-client message delivery (CVE-2026-111768 / GHSA-46jr-4wx8-v453, CVE-2026-111767 / GHSA-22jm-h49p-29qw, CVE-2026-111770 / GHSA-jm63-cq47-j5jp, high, CVSS 8.6).** One request exhausts the heap; shared task stores and shared server instances leak data across clients. @modelcontextprotocol/sdk >= 1.3.0, < 1.32.0 and @modelcontextprotocol/server >= 2.0.0, < 2.3.0. 14 tests.
- **VG1257 — follow-redirects credential headers forwarded on cross-origin redirects (CVE-2026-111756 / GHSA-q3jh-wrc6-jgq8, CVE-2026-111755 / GHSA-8r9p-f939-6h3c, high, CVSS 4.0 8.2).** Array-form headers and unescaped sensitiveHeaders names bypass credential stripping. follow-redirects 1.16.0, fixed 1.16.1. 7 tests.
- **VG1258 — markdown-it quadratic-time rendering via unclosed link reference definitions and smartquotes (CVE-2026-111758 / GHSA-gfr2-rv44-r23c, CVE-2026-111759 / GHSA-r7fv-28h4-cvq7, high, CVSS 7.5).** markdown-it < 14.3.3 and 15.0.0–15.0.2. 12 tests.
- **VG1259 — Vite / launch-editor dev-server command injection on Windows (CVE-2026-112942 / GHSA-587h-7wmj-h5pm, CVE-2026-112943 / GHSA-698v-4r3x-3vcv, high, CVSS 4.0 7.5).** Every listed package and line gets a branch: launch-editor <= 2.14.1, vite <= 6.4.3 / 7.0–7.3.6 / 8.0–8.1.5 / 8.2.0–8.2.3 / 8.3.0–8.3.2, vite-plus <= 1.0.0. 26 tests.
- **VG1260 — Angular router SSR DoS via RouterLink query-param retention and unmatched empty-path outlets (CVE-2026-111751 / GHSA-57xq-rjx2-v5xh, CVE-2026-111752 / GHSA-62vg-58rm-qff7, high, CVSS 4.0 8.2).** @angular/router < 20.3.33, 21.0–21.2.24, 22.0–22.2.0; the end-of-life <= 19.x lines are flagged in full. 14 tests.

CVE version-pin rule count 231 → 236.

## [3.62.0] - 2026-10-18

### Added — 2 rules from daily intel: Qwik, TinaCMS CLI (604 → 606 rules)
- **VG1254 — Qwik server crash via resource thenable in the qwik-json request body (CVE-2026-84994 / GHSA-x586-xvc8-g7q6, high, CVSS 4.0 8.7).** One unauthenticated request leaves an orphaned rejection that terminates the Node process. @builder.io/qwik < 1.20.0; the @qwik.dev/core pre-release line (< 2.0.0-beta.37) is named in the description but not version-pinned. 10 tests.
- **VG1255 — TinaCMS CLI code injection via unescaped Git branch name in the generated client (CVE-2026-108259 / GHSA-pwhx-cvv3-qj5c, high, CVSS 8.2).** A branch name with a quote closes the URL literal in client.ts and runs code at build/import time. @tinacms/cli <= 2.7.0, fixed 3.0.0. 9 tests.

CVE version-pin rule count 229 → 231.

## [3.61.0] - 2026-10-17

### Added — 5 rules from daily intel: Backstage Sentry, Actual Sync Server, JHipster, PraisonAI, TinaCMS (599 → 604 rules)
- **VG1249 — Backstage Sentry Scaffolder actions SSRF and credential disclosure (CVE-2026-106459 / GHSA-g734-fhp4-7mfp, high, CVSS 8.5).** A per-action apiBaseUrl sends the Sentry integration token to an arbitrary host. @backstage/plugin-scaffolder-backend-module-sentry >= 0.3.0, < 0.3.8. 8 tests.
- **VG1250 — Actual Sync Server CORS proxy GitHub allowlist prefix bypass (CVE-2026-57449 / GHSA-m62c-5q34-f3cf, high).** A startsWith() check without a path boundary lets authenticated users read private repositories with the server's GitHub token. @actual-app/sync-server <= 26.6.0, fixed 26.7.0. 8 tests.
- **VG1251 — JHipster generated apps reactive sort SQL injection and Blob ContentType stored XSS (CVE-2026-107375 / GHSA-r223-96jv-q533, CVE-2026-107303 / GHSA-9ffp-22j7-56r2, high, CVSS 8.8).** Both packages get a branch: generator-jhipster < 9.4.0 and react-jhipster <= 1.0.3 (fixed 1.1.0). 13 tests.
- **VG1252 — PraisonAI AgentOS unauthenticated network-exposed default (CVE-2026-61426 / GHSA-6wjp-v33h-5cvq, high, CVSS 8.6).** Binds 0.0.0.0 with no API key, exposing agent system prompts and invocation. praisonai (npm) < 1.7.3. 7 tests.
- **VG1253 — TinaCMS admin preview iframe loads an attacker origin from the URL fragment (CVE-2026-108261 / GHSA-x34j-47hf-4xg7, critical, CVSS 9.3).** One link opened by an editor gives read/write access to the content API. tinacms <= 3.13.0 (fixed 3.14.0) and @tinacms/app <= 2.5.13 (fixed 2.5.14). 13 tests.

CVE version-pin rule count 224 → 229.

## [3.60.0] - 2026-10-16

### Added — 5 rules from daily intel: TanStack Start, OpenNext Cloudflare, Claude Code, Ghost, Backstage Scaffolder (594 → 599 rules)
- **VG1244 — TanStack Start unauthenticated reflected XSS via server-function responses (CVE-2026-102989 / GHSA-qx66-fv34-fjm8, critical, CVSS 9.3).** A crafted server-function link makes the app return attacker-controlled HTML from its own origin. Every listed package gets a branch: @tanstack/start-server-core < 1.169.39, react-start < 1.168.60, solid-start < 1.168.57, vue-start < 1.168.56, all from 1.143.12. 15 tests.
- **VG1245 — OpenNext Cloudflare cache interception middleware bypass via percent-encoded paths (CVE-2026-100409 / GHSA-2vc4-c4r6-p6v6, high, CVSS 7.5).** An encoded path skips the middleware matcher, then is decoded into a protected route's cache key. @opennextjs/cloudflare >= 0.3.0, < 1.20.2. 9 tests.
- **VG1246 — Claude Code plugin hash pin bypass, residual window 2.1.64–2.1.178 (CVE-2026-86063 / GHSA-pq7j-f95f-qfcv, high).** A branch named like the pinned SHA wins the checkout. Fixed in 2.1.179; VG927 already flags < 2.1.64, so this rule covers only the rest (no overlap). 7 tests.
- **VG1247 — Ghost RCE / stored XSS / invite token disclosure cluster (CVE-2026-105642, -105643, -105649, -105650, -105651, -105675, -105677, -105679, high).** Eight advisories, union >= 2.5.0, < 6.67.0, all fixed in 6.67.0. 9 tests.
- **VG1248 — Backstage confluence-to-markdown Scaffolder action path traversal (CVE-2026-106560 / GHSA-2cmg-v53w-8xfp, high, CVSS 7.1).** Generated content can be written outside the task workspace. < 0.3.25. 9 tests.

CVE version-pin rule count 219 → 224.

## [3.59.0] - 2026-10-15

### Added — 5 rules from daily intel: Handlebars, shell-quote, Backstage Scaffolder, OpenZeppelin Confidential Contracts, Backstage Bitbucket (589 → 594 rules)
- **VG1239 — Handlebars own-property prototype check bypass, residual window 3.x (CVE-2026-106445 / GHSA-p8wg-vrv2-v86f, critical).** `constructor` is an own property of prototype objects, so templates can reach the Function constructor. The advisory covers >= 3.0.0; VG1228 flagged only 4.x. The end-of-life 3.x line has no fix and is flagged with any prefix. 9 tests.
- **VG1240 — shell-quote quote() command injection via newline in operator tokens, residual window 1.1.0–1.8.3 (CVE-2026-9277 / GHSA-w7jw-789q-3m8p, critical, CVSS 8.1).** Cited as background by VG1217 but not flagged by any rule. Fixed 1.8.4. 9 tests.
- **VG1241 — Backstage Scaffolder task state validation file access, residual window (CVE-2026-106500 / GHSA-xvgh-hmx8-9xxf, high, CVSS 8.5).** Fixed only in 4.1.0; closes the 3.3.1+, 3.4.1+ and 4.0.3 window VG1224 leaves open (no overlap). 12 tests.
- **VG1242 — OpenZeppelin Confidential Contracts unauthorized encrypted handle disclosure (GHSA-29h2-jr22-frmh, high).** Malicious ERC-7984 tokens or transfer recipients can recover private values. @openzeppelin/confidential-contracts < 0.3.2, < 0.4.2, < 0.5.2. 12 tests.
- **VG1243 — Backstage Bitbucket pull-request Scaffolder actions path validation bypass (CVE-2026-106486 / GHSA-g8rx-f7m5-7794, high, CVSS 8.5).** bitbucket-cloud < 0.3.10 and bitbucket-server < 0.2.25. 12 tests.

CVE version-pin rule count 214 → 219.

## [3.58.0] - 2026-10-14

### Added — 5 rules from daily intel: TinaCMS, File Viewer, BSV wallet toolbox, Flowise, Backstage (584 → 589 rules)
- **VG1234 — TinaCMS self-hosted auth accepts tokens from any TinaCloud app (CVE-2026-63506 / GHSA-g74q-6g2f-874x, high, CVSS 8.8).** `isAuthorized` trusts the request's clientID, so any TinaCloud user can authorize against a self-hosted site. @tinacms/auth <= 1.1.3 (fixed 1.1.4) and next-tinacms-azure <= 15.0.0 (fixed 15.0.1). 15 tests.
- **VG1235 — File Viewer legacy DOC renderer DOM XSS via unsafe hyperlink schemes (CVE-2026-91127 / GHSA-3753-m2x2-q623, high, CVSS 8.2).** Crafted .doc files render live javascript:/data: links. @file-viewer/doc <= 2.3.0 (fixed 2.3.1) and msdoc-viewer <= 0.2.1 (fixed 0.2.2). 14 tests.
- **VG1236 — BSV wallet toolbox signs storage-supplied output scripts without checking them (CVE-2026-56744 / GHSA-36f9-7rg5-cpf8, high).** A malicious remote storage server can redirect payments. @bsv/wallet-toolbox, -client >= 1.1.47 and -mobile >= 1.3.21, all < 2.4.0, fixed 2.4.0. 14 tests.
- **VG1237 — Flowise CSV/Airtable Agent Python validator bypass and NodeVM puppeteer sandbox escape (CVE-2026-73487 / GHSA-w7x8-q2gp-5cgg, CVE-2026-73483 / GHSA-9gvv-qjj3-2p6g, critical).** Prompt injection to data exfiltration/SSRF through the unauthenticated prediction API, and OS command execution through puppeteer.launch(). flowise and flowise-components <= 3.1.2, fixed 3.1.3; residual window next to VG929 (flowise 3.0.5 pin excluded, no overlap). 16 tests.
- **VG1238 — Backstage OIDC provider sign-in accepts unverified email identity (CVE-2026-106488 / GHSA-826h-28h9-65hg, high).** Email-based resolution lets a provider account claim another catalog user. @backstage/plugin-auth-backend-module-oidc-provider < 0.4.20, fixed 0.4.20. 10 tests.

CVE version-pin rule count 209 → 214.

## [3.57.0] - 2026-10-13

### Added — 5 rules from daily intel: fast-jwt, mariadb, msgpack5, Vendure, libp2p (579 → 584 rules)
- **VG1229 — fast-jwt algorithm confusion, unsigned token acceptance and claim-validator bypass cluster (CVE-2026-107722 / GHSA-ww5h-9m49-7xx4 critical, CVE-2026-107720 / GHSA-8wpc-h4q6-8fxv, CVE-2026-107723 / GHSA-5hjw-83fp-phq9, CVE-2026-107724 / GHSA-g3jj-5cmm-3hxx high).** Incomplete CVE-2026-34950 fix re-enables RSA→HS256 confusion; unsigned tokens accepted with an empty/null key; array payloads skip claim validators; raw public JWK treated as an HMAC secret. fast-jwt < 6.3.1. 10 tests.
- **VG1230 — mariadb SQL injection and uninitialized memory disclosure, residual window (CVE-2026-107385 / GHSA-r3rv-jm3r-62q2, CVE-2026-107384 / GHSA-v6pj-gxxw-phfw, CVE-2026-107383 / GHSA-48qf-xh34-q73r, high).** NO_BACKSLASH_ESCAPES and SET-expansion SQL injection plus GeoJSON memory disclosure. Affected < 3.2.5, 3.3.0 – 3.3.3, 3.4.0 – 3.4.6, 3.5.0 – 3.5.3; closes the 3.2.4 / 3.3.3 / 3.4.6 / 3.5.3 pins VG1134 left open. 11 tests.
- **VG1231 — msgpack5 streaming decoder stack exhaustion and truncated map32 crash (CVE-2026-107300 / GHSA-5x5g-h9x8-2fh9, CVE-2026-107302 / GHSA-8f34-f56x-9xph, high, CVSS 7.5).** Untrusted MessagePack streams crash the decoding process. Affected < 6.1.0, fixed 6.1.0. 8 tests.
- **VG1232 — Vendure Admin Dashboard stored XSS via innerHTML description stripping (CVE-2026-63459 / GHSA-xhq9-whgq-49j5, high).** Entity descriptions execute event-handler payloads in administrators' sessions. @vendure/dashboard < 3.6.5, fixed 3.6.5. 8 tests.
- **VG1233 — libp2p gossipsub StrictSign accepts attacker-signed messages as a victim RSA peer (CVE-2026-86038 / GHSA-c3gv-825q-fvmp, high).** Messages verified against the embedded key instead of the sender's peer ID. Affected 15.0.0 – 16.0.4, fixed 16.0.5. 10 tests.

CVE version-pin rule count 204 → 209.

## [3.56.0] - 2026-10-12

### Added — 5 rules from daily intel: Backstage, Handlebars (574 → 579 rules)
- **VG1224 — Backstage Scaffolder task data exposure and action input authorization bypass (CVE-2026-106501 / GHSA-g2v8-7jhw-pp8p critical CVSS 9.6, CVE-2026-106503 / GHSA-hmp2-4m7g-22cv high).** Users who can read another user's task receive internal execution data including integration credentials; template action restrictions can be bypassed. @backstage/plugin-scaffolder-backend < 3.3.1, 3.4.0, 4.0.0 – 4.0.2 and 4.0.4+, fixed 3.3.1 / 3.4.1 / 4.0.3 / 4.1.0; 0.x – 2.x flagged with any prefix. 20 tests.
- **VG1225 — Backstage TechDocs mkdocs.yml code execution and SSRF cluster (CVE-2026-106558 / GHSA-qmw3-745m-w99g, CVE-2026-106510 / GHSA-4488-j8vj-vqqv, CVE-2026-106509 / GHSA-8w7q-29mw-gf5c, CVE-2026-106505 / GHSA-p75x-jh7p-ppcx, CVE-2026-106557 / GHSA-f7v3-xhm6-w245, CVE-2026-106455 / GHSA-q38j-6vcm-2f5m, high).** Unsafe YAML, markdown_extensions, theme and plugin configuration and a sanitizer bypass give code execution, local file reads and internal network fetches in the generator. @backstage/plugin-techdocs-node < 1.15.5 (1.14.7 is fixed for the SSRF only); 2.x not affected. 11 tests.
- **VG1226 — Backstage backend-defaults service credential restriction bypass via plugin delegation (CVE-2026-106492 / GHSA-cq7v-rfgc-5c7v, high, CVSS 7.6).** Restricted external service credentials can perform writes through plugin delegation paths. Affected < 0.17.8, fixed 0.17.8. 10 tests.
- **VG1227 — Backstage catalog-backend placeholder resolution SSRF (CVE-2026-106498 / GHSA-qgvj-qcf8-xq73, high, CVSS 7.7).** Crafted placeholder directives read resources outside the entity's source repository with integration credentials. Affected < 3.9.1, fixed 3.9.1; 0.x – 2.x flagged with any prefix. 9 tests.
- **VG1228 — Handlebars JavaScript injection via AST type confusion and own-property prototype check bypass (CVE-2026-106446 / GHSA-8r5x-fm3f-whwj, CVE-2026-106445 / GHSA-p8wg-vrv2-v86f, critical, CVSS 9.8).** Untrusted AST objects passed to compile()/precompile() bypass the 4.7.9 validation; `constructor` as an own prototype property reaches the Function constructor under allowProtoMethodsByDefault. Affected 4.0.0 – 4.7.9, fixed 4.7.10. 11 tests.

All patterns generated from the advisory ranges and verified against the semver semantics; no existing rule covers these packages or windows.

CVE version-pin rule count 199 → 204.

## [3.55.0] - 2026-10-11

### Added — 5 rules from daily intel: Payload CMS, Quasar, Next.js, sharp (569 → 574 rules)
- **VG1219 — Payload CMS core cluster fixed in 3.90.0 (CVE-2026-105859 / GHSA-f7hx-52q9-hcrf, CVE-2026-105863 / GHSA-66wr-7vmr-p5jq, CVE-2026-105851 / GHSA-vc4h-q48j-5hcx, CVE-2026-105845 / GHSA-v49j-62m6-pgrr and ten high advisories, critical).** Unauthorized document updates, auth-collection field access bypass, auth token handling, SQL injection on SQLite/Postgres, first-register RCE, API key and hidden-field disclosure, multipart ReDoS and four upload issues. payload < 3.90.0; the 0.x–2.x lines are flagged with any prefix; 4.0.0 canary pre-releases are not flagged. 13 tests.
- **VG1220 — Payload CMS plugins and database adapters cluster (CVE-2026-105857 / GHSA-r488-j9vj-wx3q, CVE-2026-105844 / GHSA-qf28-8hc6-vwrp, CVE-2026-105856 / GHSA-pj7x-6wpf-pgvp, CVE-2026-105806, CVE-2026-105860, CVE-2026-105867, CVE-2026-106100, CVE-2026-105850, critical).** Form builder RCE, import/export prototype pollution, SQL injection in db-sqlite / db-d1-sqlite (fixed 3.90.0) and db-postgres / db-vercel-postgres (fixed 3.73.0), MCP API key access control (3.61.0 – 3.87.x), multi-tenant authorization bypass, S3 object overwrite, MongoDB field-level write bypass (fixed 3.87.0) and ecommerce order confirmation. 27 tests.
- **VG1221 — Quasar Framework cluster (CVE-2026-106102 / GHSA-pq96-jpmf-w254 critical, CVE-2026-106103 – 106107, high).** SSR meta-tag XSS (quasar < 2.22.0), User-Agent ReDoS (quasar <= 2.23.2), dev error page environment disclosure (@quasar/render-ssr-error <= 2.2.3), unconstrained SSR nonce and world-readable dev TLS keys (@quasar/app-vite <= 3.2.0, @quasar/ssl-certificate <= 2.0.0, @quasar/cli <= 5.0.3) and Icon Genie path traversal (@quasar/icongenie < 6.1.1). 25 tests.
- **VG1222 — Next.js Image Optimization SSRF, residual window 16.3.6 – 16.3.7 (CVE-2026-94483 / GHSA-cjq9-62q9-8jv4, high, CVSS v4 8.3).** DNS-controllable allow-listed remote hosts steer `/_next/image` to private addresses. Affected 16.0.0 – 16.3.7, fixed 16.3.8; everything below 16.3.6 was already flagged, so only exact pins on 16.3.6 / 16.3.7 are added. 9 tests.
- **VG1223 — sharp bundled librsvg memory corruption, residual window 0.35.4 (GHSA-wq5f-xc86-pv6w / CVE-2026-96889, high).** Crafted SVG input can reach RCE on glibc Linux; fixed in 0.35.5 (librsvg 2.63.2). Everything below 0.35.4 was already flagged by VG916 / VG1120. 7 tests.

All patterns generated from the advisory ranges and verified against the semver semantics; no existing rule covers these packages or windows.

CVE version-pin rule count 194 → 199.

## [3.54.0] - 2026-10-10

### Added — 6 rules from daily intel: vm2, GraphQL Tools, Nx, shell-quote, MCP TypeScript SDK (563 → 569 rules)
- **VG1213 — vm2 sandbox-escape cluster, residual window 3.11.7–3.12.1 (CVE-2026-92934, CVE-2026-92953, CVE-2026-92954, CVE-2026-92955, CVE-2026-92959, CVE-2026-93605, CVE-2026-100721, CVE-2026-100722 and their duplicate GHSAs, critical, CVSS up to 10.0).** AggregateError and TypedArray-intrinsic escapes, NodeVM custom-resolution boundary bypass, allowAsync bypass and host-terminating Promise rejections, fixed across 3.11.8 / 3.12.1 / 3.12.2. Flags 3.11.7–3.12.1 exactly and any ~3.11.x (the fix is on 3.12); no overlap with VG1037 / VG1187. 12 tests.
- **VG1214 — @graphql-tools/utils mergeDeep prototype-pollution DoS (CVE-2026-104852 / GHSA-7mx3-vvmw-hjmv, high).** Aliased `constructor` / `__proto__` keys colliding across subgraphs overwrite `Function.prototype.call` in the gateway process with one unauthenticated query. Affected <= 12.0.0, fixed 12.0.1. 10 tests.
- **VG1215 — @graphql-tools/executor-legacy-ws TLS certificate validation disabled (CVE-2026-103921 / GHSA-6fw5-9hq8-w87g, high, CVSS 7.4).** Hardcoded `rejectUnauthorized: false` on wss:// lets a network attacker read connection credentials and tamper with subscriptions. Affected <= 1.1.34, fixed 1.1.35. 9 tests.
- **VG1216 — Nx command injection and daemon socket RCE (GHSA-w2vw-w76x-qr89, CVE-2026-104854 / GHSA-w3vv-58gj-gw77, CVE-2026-104859 / GHSA-6vc5-vf29-ffr2, high).** `nx.json` defaultBase and remote branch names reach `/bin/sh` in `nx affected` / `nx import`; world-accessible daemon sockets let other local users run code; `@nx/docker` release config is interpolated into `sh -c`. nx 14.0.0 – 22.7.8 and 23.0.0 – 23.1.1 (fixed 22.7.9 / 23.1.2); @nx/docker 21.4.0 – 22.7.7 and 23.0.0 – 23.1.0 (fixed 22.7.8 / 23.1.1). 20 tests.
- **VG1217 — shell-quote `quote()` command injection after a comment token (CVE-2026-102422 / GHSA-pqg4-j6r4-53mv, critical, CVSS 8.1).** A line terminator in a string after a `{ comment }` token ends the comment and the rest runs as shell input; bypass of the CVE-2026-9277 fix. Affected 1.8.4 – 1.10.x, fixed 1.11.0. 10 tests.
- **VG1218 — MCP TypeScript SDK OAuth client sends credentials to a server-chosen authorization server (CVE-2026-104850 / GHSA-6qxp-vccf-f47h, high, CVSS 7.5).** A malicious MCP server can name its own authorization server and receive stored refresh tokens and client secrets. @modelcontextprotocol/sdk 1.12.0 – 1.30.x (fixed 1.31.0), @modelcontextprotocol/client 2.0.0 – 2.1.x (fixed 2.2.0). 13 tests.

All patterns generated from the advisory ranges and verified against the semver semantics; no existing rule covers these packages or windows.

CVE version-pin rule count 188 → 194.

## [3.53.0] - 2026-10-09

### Added — 5 rules from daily intel: Strapi (CISA KEV), Capacitor, compression, prosemirror-view, @vue/server-renderer (558 → 563 rules)
- **VG1208 — Strapi unauthenticated private-field filtering leaks admin password-reset tokens (CVE-2023-22894 / GHSA-jjqf-j4w7-92w8, high, CVSS 7.5, CISA KEV).** Filtering the users collection on private columns lets an unauthenticated caller infer reset tokens and take over the Super Admin account. @strapi/strapi 3.2.1 – 4.7.1, fixed 4.8.0; the 3.x line is flagged with any prefix. 10 tests.
- **VG1209 — Capacitor remote content at the app origin via the internal HTTP proxy path (CVE-2026-103922 / GHSA-rvm3-566m-v7fv, critical, CVSS 9.3).** The navigation guard ignored the path, so a tapped link to `/_capacitor_http_interceptor_` loads attacker content with same-origin access to storage and native plugins, even with CapacitorHttp disabled. @capacitor/android and @capacitor/ios 6.0.0 – 6.2.1, 7.0.0 – 7.6.8, 8.0.0 – 8.4.2 and 8.5.0; fixed 6.2.2 / 7.6.9 / 8.4.3 / 8.5.1. 18 tests.
- **VG1210 — compression memory-leak DoS on premature response close (CVE-2026-87776 / GHSA-vc2v-76pw-4v95, high, CVSS 7.5).** Aborted compressed responses never destroy their zlib stream, so repeated disconnects exhaust memory. Affected < 1.8.2, fixed 1.8.2. 9 tests.
- **VG1211 — prosemirror-view XSS via pasted HTML (CVE-2026-104847 / GHSA-c8x8-7fp4-3x9w, high).** Pasting attacker-provided HTML runs script in the editor window; reaches Tiptap, Remirror, BlockNote and other ProseMirror editors. Affected < 1.42.3, fixed 1.42.3. 9 tests.
- **VG1212 — @vue/server-renderer SSR XSS via carriage return in dynamic attribute names (GHSA-g2v6-rqmx-r4w6, high, CVSS 7.2).** The attribute-name blacklist misses CR, so user-controlled keys spread with `v-bind` break out into the server-rendered HTML. Affected < 3.5.42, fixed 3.5.42; the 3.6.0 pre-release window (< 3.6.0-rc.6) is not flagged. 9 tests.

All patterns generated from the advisory ranges and verified against the semver semantics; no existing rule covers these packages.

CVE version-pin rule count 183 → 188.

## [3.52.0] - 2026-10-08

### Added — 5 rules from daily intel: source-map-js, proxy-addr, simple-git, Seroval, Tinypool (553 → 558 rules)
- **VG1203 — source-map-js event-loop DoS via indexed source-map section offsets (CVE-2026-93749 / GHSA-68fv-2mgg-jv7q, high, CVSS 7.5).** An unvalidated per-section offset line makes SourceMapConsumer block the event loop synchronously on a crafted map. Affected 1.0.0 – 1.2.1, fixed 1.2.2. 9 tests.
- **VG1204 — proxy-addr IP spoofing via IPv4-mapped IPv6 trust subnet (CVE-2026-90711 / GHSA-jqcg-44mw-7w3h, critical, CVSS 9.1).** A short-prefix `::ffff:` trust subnet compiles to a mask that matches every IPv4 client, so Express's `req.ip` returns whatever the client sends in X-Forwarded-For. Affected 1.1.0 – 2.0.7, fixed 2.0.8. 10 tests.
- **VG1205 — simple-git unsafe-operation guard bypasses (CVE-2026-102828 / GHSA-x6jw-m9v5-85vh, CVE-2026-102826 / GHSA-g4wm-2vf7-vfgr, CVE-2026-102827 / GHSA-858h-whjf-mvg5, CVE-2026-102829 / GHSA-v5rq-49vh-5v5c, critical).** `trailer.<token>.cmd`, `include.path` / `includeIf.*.path`, abbreviated long options (`--receive-p`) and the `VISUAL` editor all slip past `blockUnsafeOperationsPlugin` to command execution. simple-git up to 4.0.0, fixed 4.0.1; @simple-git/argv-parser before 2.0.1, fixed 2.0.1. 15 tests.
- **VG1206 — Seroval `fromJSON` thenable assimilation and unbounded TypedArray allocation (CVE-2026-104846 / GHSA-p6vx-979v-rg4c, critical, CVSS 9.8; CVE-2026-104845 / GHSA-jp82-f5mq-hwhp, high).** A deserialized fulfilled Promise invokes a plugin-produced callable (bypass of GHSA-mv8w-475r-vwqw); one integer in untrusted JSON allocates an arbitrarily large TypedArray. Affected up to 1.6.2, fixed 1.6.3. 9 tests.
- **VG1207 — Tinypool prototype-pollution gadgets to RCE (CVE-2026-104848 / GHSA-5gmw-xhrv-c9v3, CVE-2026-104849 / GHSA-85c8-ppgw-ccpr, critical).** Inherited `execArgv` / `env` worker options and the `run()` `filename` option turn a same-process prototype pollution into code execution in pool workers. Affected before 2.1.2, fixed 2.1.1 / 2.1.2. 10 tests.

All patterns generated from the advisory ranges and verified against the semver semantics; no existing rule covers these packages.

CVE version-pin rule count 178 → 183.

## [3.51.0] - 2026-10-05

### Added — 5 rules from daily intel: figlet, @yeger/turbo-graph, Payload alt-text plugin, Mockoon, libp2p PeerStore (548 → 553 rules)
- **VG1198 — figlet infinite-loop DoS via `whitespaceBreak` with a narrow width (CVE-2026-96780 / GHSA-62ch-8vmq-8xm7, high).** `text()`/`textSync()` never terminate when `width` is smaller than one rendered character, pinning a CPU core and blocking the event loop. Affected < 1.11.3, fixed 1.11.3. 11 tests.
- **VG1199 — @yeger/turbo-graph unauthenticated network-exposed task execution via `/api/run` (CVE-2026-59160 / GHSA-2r5q-h53f-9rp3, high, CVSS 8.8).** The embedded server listens on all interfaces and runs any Turborepo task it is sent. Affected <= 2.8.8, fixed 2.8.12. 10 tests.
- **VG1200 — Payload alt-text plugin authorization bypass via omitted `overrideAccess` (CVE-2026-59965 / GHSA-4qpv-39hg-f7fx, high, CVSS 7.1).** Any authenticated user can read and overwrite alt text and keywords of upload documents outside their access. Affected < 0.8.0, fixed 0.8.0. 9 tests.
- **VG1201 — Mockoon unauthenticated admin API with wildcard CORS (CVE-2026-59148 / GHSA-rqx4-3f6q-3x2v, high, CVSS 8.8).** Any web page or network peer can read secrets from and rewrite running mock environments. @mockoon/commons-server and @mockoon/cli < 9.7.0, fixed 9.7.0. 11 tests.
- **VG1202 — libp2p PeerStore accepts attacker-signed PeerRecords for a victim peer ID (CVE-2026-86039 / GHSA-vrf4-mx87-p53w, high, CVSS 8.2).** Attacker-controlled multiaddrs are stored as certified addresses for another peer. Affected 8.0.0 – 12.0.23, fixed 12.0.24. 10 tests.

CVE version-pin rule count 173 → 178.

## [3.50.0] - 2026-10-04

### Added — 3 rules for windows a coverage audit found uncovered (545 → 548 rules)
Every CVE version rule was compared with the advisories it cites, on every published npm release. Three affected windows were flagged by no rule:
- **VG1195 — Next.js AVIF/libheif Image Optimization RCE, 10.x–11.x window (GHSA-2xp9-vwfh-vxw4, critical).** The advisory starts at 10.0.0; since v3.38.0 the first flagged release was 12.0.0. Both lines are end-of-life, so exact, tilde and caret specs are all flagged. Fixed 15.5.24. 8 tests.
- **VG1196 — Angular Router SSR DoS via numeric matrix parameters, end-of-life lines (CVE-2026-101896 / GHSA-ff3f-86qr-9cv3, high).** VG1184 covers 20.x–22.x; 19.2.25 and older are listed as affected with no patched release and were not flagged. 7 tests.
- **VG1197 — mcp-from-openapi / FrontMCP `$ref` SSRF, original window (CVE-2026-39885 / GHSA-v6ph-xcq9-qxxj, high, CVSS 7.5).** mcp-from-openapi <= 2.1.2, @frontmcp/sdk and @frontmcp/adapters <= 1.0.3; VG1162 only covered the later fix bypass. 11 tests.

### Fixed — VG1146 (@angular/platform-server) end-of-life lines
Caret ranges on 19.x and older were not flagged although no release on those lines carries the fix; they are now, consistent with VG1196. Exact and tilde behaviour unchanged.

### Changed — development dependencies
Lockfile refreshed within the current majors (@modelcontextprotocol/sdk, eslint, typescript-eslint, tsx, @types/node). Not part of the published package's install ranges.

CVE version-pin rule count 170 → 173.

## [3.49.0] - 2026-10-04

### Added — 5 rules from daily intel (540 → 545 rules)
- **VG1190 — basic-ftp quadratic-time directory-listing parser DoS (CVE-2026-102990 / GHSA-c475-qrg2-pj4r, high).** A crafted Unix listing line from the FTP server makes Client.list() backtrack quadratically and pins the event loop. Affected ≤ 6.2.0, fixed 6.2.1. 11 tests.
- **VG1191 — @a2ui/web_core openUrl javascript: URI execution via agent-supplied button actions (CVE-2026-10032 / GHSA-72qq-p3r5-f7wq, critical, CVSS 9.3).** The Basic Catalog passes agent-controlled URLs to window.open() without a scheme check, giving XSS in the host origin on click. Affected 0.9.0–0.10.1, fixed 0.10.2. 12 tests.
- **VG1192 — Trigger.dev default secrets, cross-tenant SQL injection, replay IDOR and alert webhook SSRF (GHSA-gg6r-gp4c-89hp, GHSA-9q4r-4842-93vw, GHSA-pqxw-g93w-hj9x, GHSA-pp95-gc86-jq6q, GHSA-qxpp-qjg8-x4jv, GHSA-xxv7-2vv3-h682, critical).** Hardcoded coordinator and .env.example secrets, TSQL window-function injection across tenants, unauthorized run replay into other organizations, unvalidated webhook URLs. Affected ≤ 4.5.5, fixed 4.5.6. 12 tests.
- **VG1193 — @fastify/busboy DoS via prototype-named part header and oversized boundary (CVE-2026-19481 / GHSA-x8mw-p69m-v3mx, CVE-2026-19484 / GHSA-xjh9-v7x6-24jw, high, CVSS 7.5).** A __proto__ part header crashes the parser; a 252-byte boundary spins the boundary search. Affected 1.0.0–3.2.0, fixed 3.2.1. 13 tests.
- **VG1194 — probe-image-size quadratic-time SVG parser DoS (CVE-2026-104861 / GHSA-gjj5-9665-rwrc, high, CVSS 7.5).** Input with many < and no > makes the SVG header regex quadratic in probe.sync / stream / url. Affected ≤ 7.3.0, fixed 7.4.0. 11 tests.

CVE version-pin rule count 165 → 170.

## [3.48.0] - 2026-10-03

### Added — 5 rules from daily intel (535 → 540 rules)
- **VG1185 — @nestjs/platform-fastify path-scoped middleware bypass via absolute-form request targets (GHSA-9c5c-9qcx-q35q, high, CVSS 7.4).** Middleware registered with forRoutes() is skipped when the request target is written in absolute form, while Fastify still routes to the protected handler. Affected < 11.2.4 and 12.0.0–12.0.1, fixed 11.2.4 / 12.0.2. 15 tests.
- **VG1186 — Astro Node adapter crash via malformed Host header port (CVE-2026-102984 / GHSA-qh8j-hqjv-7m4x, high).** One unauthenticated request with a malformed port in the Host header terminates the server process. Affected ≤ 11.1.2, fixed 11.1.3. 11 tests.
- **VG1187 — vm2 sandbox escape cluster, residual window after VG1037 (CVE-2026-92935 – CVE-2026-92958, 12 advisories, critical, CVSS up to 10.0).** node:-prefixed builtin allowlist/denylist bypasses, custom resolver package collision, nesting-guard bypass, native code via node:sqlite and crypto.setEngine, host TLS credential exposure and trust-store replacement, Node.js 26 promise escape, CLI without isolation. Covers only 3.11.2–3.11.6 exact pins; fixed 3.11.7. 10 tests.
- **VG1188 — Piscina ThreadPool options prototype-pollution gadget to RCE (CVE-2026-102992 / GHSA-67c8-pqhq-4rmx, critical).** Inherited execArgv / env / loadBalancer options turn a same-process prototype pollution into code execution in worker threads. Affected < 4.9.4 and 5.0.0–5.3.1, fixed 4.9.4 / 5.3.2. 16 tests.
- **VG1189 — devalue shared-memory serialization, uneval quadratic expansion and stringifyAsync unhandled rejection (CVE-2026-92708 / GHSA-j22f-vq7h-c4qm, GHSA-mcm9-63f2-9j32, GHSA-x5rw-q4pp-hg5g, high, CVSS 7.5).** Affected ≤ 5.9.2, fixed 5.9.3. 12 tests.

All patterns generated from the advisory ranges and verified against the semver semantics and the existing rules (no overlap).

CVE version-pin rule count 160 → 165.

## [3.47.0] - 2026-10-02

### Added — 5 rules from daily intel (530 → 535 rules)
- **VG1180 — NestJS microservices deeply nested message pattern process crash (CVE-2026-102281 / GHSA-m8vh-jmq9-5rjg, high, CVSS 7.5).** A single TCP or RabbitMQ message with a deeply nested pattern overflows JSON.stringify and terminates the process via an unhandled rejection. Affected < 11.2.4 and 12.0.0–12.0.1, fixed 11.2.4 / 12.0.2. 17 tests.
- **VG1181 — axios prototype-pollution gadgets, fetch-adapter maxRedirects bypass, HTTP/2 lookup/proxy bypass and crash, ReDoS cluster, residual window after VG1042/VG1091/VG1114 (CVE-2026-101898, CVE-2026-101901, CVE-2026-101903, CVE-2026-101905, CVE-2026-101906, CVE-2026-101907, CVE-2026-101909, high, CVSS up to 8.3).** Covers only 1.18.0–1.19.x and 0.31.0–0.33.x; fixed 1.20.0 / 0.34.0. 15 tests.
- **VG1182 — @grpc/grpc-js getAuthContext returns unauthorized client certificates as authorized (CVE-2026-101916 / GHSA-m9gg-hp2v-232j, high, CVSS 7.4).** Affects servers with requireClientCertificate: false that authenticate from getAuthContext(), including xDS RBAC. Affected < 1.13.6 and 1.14.0–1.14.4, fixed 1.13.6 / 1.14.5. 14 tests.
- **VG1183 — Fastify not-found handler auth bypass via malformed URL, async validation body replacement, boolean false schema bypass and header dependency bypass (CVE-2026-76169, CVE-2026-84504, CVE-2026-84469, CVE-2026-84428, high, CVSS up to 8.1).** Affected < 5.12.2 (no 4.x backport), fixed 5.12.2. 13 tests.
- **VG1184 — Angular router SSR denial of service via numeric URL matrix parameters (CVE-2026-101896 / GHSA-ff3f-86qr-9cv3, high, CVSS 8.2).** Covers 20.0.0–20.3.31, 21.0.0–21.2.23 and 22.0.0–22.1.x; fixed 20.3.32 / 21.2.24 / 22.2.0. Lines ≤ 19.2.25 have no patched release and are not flagged. 17 tests.

All patterns generated from the advisory ranges and verified against the semver semantics and the existing rules (no overlap).

CVE version-pin rule count 155 → 160.

## [3.46.0] - 2026-10-01

### Added — 5 rules from daily intel (525 → 530 rules)
- **VG1175 — Next.js `next/og` ImageResponse remote code execution, residual window (GHSA-vcvr-r3jv-pc5j, critical, CVSS 9.5).** Attacker-controlled values rendered into SVG content, attributes or styles by the Node.js ImageResponse reach RCE. Affected 16.2.0–16.3.5, fixed 16.3.6; covers only what VG926/VG1047/VG1105/VG1115 left open (exact 16.3.3–16.3.5, tilde 16.2.0–16.2.10). 14 tests.
- **VG1176 — Nodemailer addressparser quadratic backtracking DoS, residual window after VG1159 (GHSA-v53p-9fqp-m79j, GHSA-prgh-xp8r-p3m5, high, CVSS 7.5).** Free-text fallback regex and comment-joined addresses block the event loop. Covers 9.1.0–10.0.5 plus the ^9.0.x caret form; fixed 10.0.6. 14 tests.
- **VG1177 — engine.io protocol revision mismatch crash on transport upgrade, residual window after VG1135 (CVE-2026-102599 / GHSA-2gc4-cqfq-p2gv, high, CVSS 7.5).** Covers 6.6.7–6.6.9; fixed 6.6.10. 9 tests.
- **VG1178 — webpack-dev-middleware path traversal via non-slash-terminated publicPath (CVE-2026-76844 / GHSA-g84c-rxfj-3j2c, high, CVSS 7.4).** Covers < 7.4.5 and 8.0.0–8.2.x (the versions both the advisory metadata and its text mark affected); fixed 8.3.0. 15 tests.
- **VG1179 — Electron sandbox inheritance, webview worker Node integration, custom-protocol CORS and preload cache poisoning cluster (CVE-2026-102673 – CVE-2026-102677, high, CVSS up to 8.3).** Covers stable releases before 41.10.6, 42.0.0–42.9.x and 43.0.0–43.4.x; fixed 41.10.6 / 42.10.0 / 43.5.0. Prerelease pins are never flagged. 18 tests.

All patterns generated from the advisory ranges and verified against the semver semantics and the existing rules (no overlap).

CVE version-pin rule count 150 → 155.

## [3.45.0] - 2026-09-30

### Added — 5 rules from daily intel (520 → 525 rules)
- **VG1170 — cline Hub dashboard cross-origin WebSocket hijacking (CVE-2026-59723 / GHSA-3cj3-hqcr-g934, high, CVSS 8.8).** `cline dashboard` accepts /browser WebSocket connections from any origin with no secret by default, and sessions auto-approve tools. Affected < 3.0.30, fixed 3.0.30. 11 tests.
- **VG1171 — @xhmikosr/decompress path traversal via symlink chain (CVE-2026-101894 / GHSA-hrh2-vp3x-79xf, critical, CVSS 9.1).** A crafted archive writes outside the output directory; bypass of GHSA-mp2f-45pm-3cg9. Affected ≤ 10.2.1 and 11.0.0–11.1.3, fixed 10.2.2 / 11.1.4. 15 tests.
- **VG1172 — brace-expansion stack-exhaustion DoS on nested and comma-chained braces (CVE-2026-102276 / GHSA-6j4f-fj2g-mc7p, CVE-2026-102278 / GHSA-qhr7-859c-m2p7, high, CVSS 7.5).** Covers < 1.1.20, 2.0.0–2.1.5, 3.0.0–3.0.7 and 4.0.0–5.0.10; fixed 1.1.20 / 2.1.6 / 3.0.8 / 5.0.11. 21 tests.
- **VG1173 — undici WebSocket subprotocol crash, BalancedPool TLS check drop and interceptor cache poisoning, residual window after VG918/VG919 (CVE-2026-19534, CVE-2026-84961, CVE-2026-85152, high).** Covers 6.11.1–6.28.0, 7.0.0–7.29.0 and 8.0.0–8.10.1; fixed 6.28.1 / 7.29.1 / 8.10.2. 17 tests.
- **VG1174 — joi `isoDate()` quadratic regex backtracking DoS (GHSA-6h2x-m376-mqjq, high, CVSS 7.5).** Affected 17.2.0–17.13.6 and 18.0.0–18.2.5, fixed 17.13.7 / 18.2.6. 15 tests.

All patterns generated from the advisory ranges and verified against the semver semantics.

CVE version-pin rule count 145 → 150.

## [3.44.0] - 2026-09-29

### Added — 5 rules from the 30-day advisory backlog (515 → 520 rules)
- **VG1165 — @angular/platform-server SSR infinite-loop DoS on a malformed DOCTYPE, residual window after VG1146 (CVE-2026-101895 / GHSA-f67j-2jqw-jpq7, high).** `<!DOCTYPE html ` at the end of untrusted HTML freezes the SSR process. Covers 22.1.4–22.1.5, 21.2.22 and 20.3.30, which VG1146 treats as fixed; fixed 22.1.6 / 21.2.23 / 20.3.31. 14 tests.
- **VG1166 — pnpm 12 pre-release lockfile alias symlink escape with `--trust-lockfile` (GHSA-2rx9-3g3h-c2jv, high, CVSS 7.1).** A crafted lockfile alias creates links outside the project. Covers the Corepack pins 12.0.0-alpha.0–alpha.4; fixed 12.0.0-alpha.5. 10 tests.
- **VG1167 — claude-code-templates Studio server unauthenticated OS command injection (CVE-2026-73222 / GHSA-79wm-x847-7cvg, high, CVSS 8.8).** `--studio` listens on all interfaces with wildcard CORS and passes request fields to a shell. Affected ≤ 1.29.2, fixed 1.29.4. 10 tests.
- **VG1168 — OpenClaw Feishu tools ignore per-account disablement (GHSA-2q7j-2vhx-56g8 / GHSA-w8wf-3qvj-6xqf, high, CVSS 8.1).** Disabled accounts could still run Feishu and Feishu permission tools. Affected < 2026.6.9-beta.1, fixed 2026.6.9. 11 tests.
- **VG1169 — @eigenpal/docx-editor CSS injection and print-time XSS via embedded font names (GHSA-x7m8-jrm8-hpvx, high, CVSS 8.1).** Affected @eigenpal/docx-editor-core / -react ≤ 1.8.2, fixed 1.8.3. 11 tests.

All patterns generated from the advisory ranges and verified against the semver semantics.

CVE version-pin rule count 140 → 145.

## [3.43.0] - 2026-09-28

### Added — 5 rules from the 30-day advisory backlog (510 → 515 rules)
- **VG1160 — smol-toml infinite loop in `parse()` via a trailing comment (CVE-2026-85730 / GHSA-7w5x-hrqm-74c2, high).** `parse('a=[1 #')` never returns and pins a CPU core. Affected ≤ 1.7.0, fixed 1.7.1. 10 tests.
- **VG1161 — n8n expression sandbox escape, SSRF, ReDoS and OAuth registration storage exhaustion cluster (CVE-2026-86083 / GHSA-6xcw-7xm6-48c6, CVE-2026-86076 / GHSA-hw8v-xxg5-vvvx, CVE-2026-86082 / GHSA-34ff-336r-5q23, CVE-2026-86081 / GHSA-j535-v25q-vx3q, CVE-2026-86075 / GHSA-hh89-3r9w-qj3j, high).** Two legacy-engine sandbox escapes to code execution, a domain-restriction bypass in the OpenAI Chat Model node, a Git-node ReDoS and unauthenticated unbounded client registration. Affected 0.x–1.x, 2.0.0–2.37.6, 2.38.0–2.38.1; fixed 2.37.7 / 2.38.2. 15 tests.
- **VG1162 — FrontMCP / mcp-from-openapi OpenAPI external `$ref` SSRF fix bypass (CVE-2026-59973 / GHSA-65h7-9wrw-629c, high, CVSS 8.5).** Loopback reached through DNS, redirects or IPv4-mapped IPv6 during tool generation. Affected mcp-from-openapi 2.3.0–2.4.x and frontmcp / @frontmcp/adapters 1.2.1–1.4.x; fixed 2.5.0 / 1.5.0. 15 tests.
- **VG1163 — node-opcua client TCP socket leak via the keepalive reconnection cycle (CVE-2026-68904 / GHSA-r2pf-9cw4-5j65, high, CVSS 7.0).** Clock skew with the default `keepSessionAlive` leaks a socket per reconnect until OOM. Affected node-opcua / node-opcua-client / node-opcua-transport 2.0.0–2.169.x, fixed 2.170.0. 10 tests.
- **VG1164 — Plate `@platejs/docx-io` SSRF with response disclosure in DOCX image embedding (CVE-2026-65842 / GHSA-4q39-2jhr-7qx8, high, CVSS 8.2).** Remote image URLs in converted HTML are fetched server-side and embedded in the document. Affected < 53.3.2, fixed 53.3.2. 10 tests.

All patterns generated from the advisory ranges and verified against the semver semantics.

CVE version-pin rule count 135 → 140.

## [3.42.0] - 2026-09-27

### Added — 7 rules from the 30-day advisory backlog (503 → 510 rules)
- **VG1153 — nanoid integer overflow corrupts the CSPRNG pool (CVE-2026-73086 / GHSA-xwg4-73v4-xw9w, high, CVSS 7.4).** A size of 2^31+ wraps negative and leaves every later ID in the process a constant string. Affected < 3.3.12 and 4.0.0–5.1.10; fixed 3.3.12 / 5.1.11. 14 tests.
- **VG1154 — mysql2 auth plugin downgrade to mysql_clear_password (GHSA-3f6p-5ww8-9rcr, high).** A rogue server or MITM on a non-TLS link receives the password in plaintext. Affected < 3.22.0, fixed 3.22.0. 8 tests.
- **VG1155 — pnpm virtual-store / manifest-name path traversal and proxy env exfiltration, residual window after VG1099 (CVE-2026-82392 / GHSA-c59q-g84q-2gj5, CVE-2026-82393 / GHSA-vq4v-j7r6-jq4m, GHSA-vx52-2968-3vc6, high).** Covers the Corepack pins 10.34.2–10.34.4 and 11.5.3–11.10.x; fixed 10.34.5 / 11.11.0. 13 tests.
- **VG1156 — Orval generation-time SSRF and file inclusion via `$ref`, residual window after VG1129 (CVE-2026-62680 / GHSA-cxq5-97v7-87j8, high).** Covers 8.21.x; fixed 8.22.0. 7 tests.
- **VG1157 — toml prototype pollution and uncontrolled recursion in `toml.parse()` (CVE-2026-63376 / GHSA-v5mp-jgw5-2x6j, CVE-2026-77465 / GHSA-82x6-q7mm-w9cf, high).** Affected < 4.2.0, fixed 4.2.0. 8 tests.
- **VG1158 — SVGO `removeScripts` bypass via namespaced anchors and control characters (CVE-2026-84370 / GHSA-w27v-7q3p-w38r, high, CVSS 8.2).** Affected 1.0.0–2.8.3, 3.0.0–3.3.4, 4.0.x; fixed 2.8.4 / 3.3.5 / 4.1.0. 15 tests.
- **VG1159 — Nodemailer quadratic-time addressparser DoS (GHSA-2x7j-588g-ccc2, high, CVSS 7.5).** Affected < 9.1.0, fixed 9.1.0. 8 tests.

All patterns generated from the advisory ranges and verified against the semver semantics (the pnpm rule matches the always-exact `packageManager` pin, like VG1099).

CVE version-pin rule count 128 → 135.

## [3.41.0] - 2026-09-26

### Added — 11 rules from the 30-day advisory backlog (492 → 503 rules)
- **VG1142 — multer multipart field-name DoS cluster (CVE-2026-82333 / GHSA-535w-7cp7-47q4, CVE-2026-77078 / GHSA-wc9g-mqfw-jrwm, CVE-2026-77037 / GHSA-qfvm-cv95-jqjf, high, CVSS 7.5).** Sparse-array index allocation, uncaught RangeError crash, and the 2.2.0 aborted-upload descriptor leak. Affected < 2.3.0, fixed 2.3.0. 8 tests.
- **VG1143 — @xmldom/xmldom 2026-09 parser advisory cluster, residual window after VG928 (CVE-2026-83605 – CVE-2026-83619, 13 GHSA ids, high).** Covers 0.8.13–0.8.14 and 0.9.10–0.9.11; fixed 0.8.15 / 0.9.12. 9 tests.
- **VG1144 — @tiptap/core quadratic ReDoS in Markdown attribute parsing (GHSA-j95f-988m-3j2f, high).** Affected 3.7.0–3.30.4, fixed 3.30.5. 8 tests.
- **VG1145 — adm-zip uncontrolled allocation from the declared uncompressed size (CVE-2026-77301 / GHSA-7q85-xj36-vmfc, high, CVSS 7.5).** Affected < 0.6.1, fixed 0.6.1. 8 tests.
- **VG1146 — @angular/platform-server SSR SSRF via URL-resolution discrepancy and `<template>` XSS (CVE-2026-88056 / GHSA-f6mr-pjwc-34m4, CVE-2026-88060 / GHSA-v3p8-whq6-r5jg, high).** Affected 20.0.0–20.3.29, 21.0.0–21.2.21, 22.0.0–22.1.3 and all of 19.x (end-of-life, no fix); fixed 20.3.30 / 21.2.22 / 22.1.4. 10 tests.
- **VG1147 — @sap/cds-mtxs unauthenticated credential disclosure in multitenant CAP apps (CVE-2026-76969 / GHSA-955m-rr6m-2f9v, critical, CVSS 9.4).** Affected < 1.18.4, 2.0.2–2.7.6, 3.0.1–3.9.6, 4.0.1–4.0.2; fixed 1.18.4 / 2.7.7 / 3.9.7 / 4.0.3. 9 tests.
- **VG1148 — @argos-ci/core OS command injection via CI branch name (CVE-2026-59960 / GHSA-4x45-gxvp-6283, high, CVSS 7.5).** Affected <= 6.2.0, fixed 6.2.1. 8 tests.
- **VG1149 — @nuxtjs/mdc URL sanitizer bypass via SVG `xlink:href` and `data:text/html` (CVE-2026-63671 / GHSA-mxm6-v9r6-r94c, high, CVSS 8.1).** Affected < 0.22.1, fixed 0.22.1. 7 tests.
- **VG1150 — ExifReader HEIC/AVIF `iloc` memory exhaustion (CVE-2026-85715 / GHSA-pj96-35fp-cfcc, high, CVSS 7.5).** Affected <= 4.41.0, fixed 4.41.1. 8 tests.
- **VG1151 — @cyclonedx/cyclonedx-npm `--workspace` shell injection on Windows (CVE-2026-71538 / GHSA-q69g-4hcv-6jg4, high).** Affected < 6.0.0, fixed 6.0.0. 7 tests.
- **VG1152 — @rsdoctor/rspack-plugin unauthenticated report API exposing source and build metadata (CVE-2026-61782 / GHSA-jmg2-rcxh-w8q3, high, CVSS 7.5).** Affected <= 1.5.15, fixed 1.5.16. 8 tests.

All patterns generated from the advisory ranges and verified against the semver semantics.

### Fixed — 0-FP semver on three rules with alternation package names
VG928 (xmldom), VG1048 (react-server-dom-*) and VG1049 (@mikro-orm/*) still accepted any leading `^`, `~` or `>=`; the v3.37.2 sweep missed them because their package names are alternations. Regenerated from their ranges; exact-pin behaviour unchanged.

CVE version-pin rule count 117 → 128.

## [3.40.0] - 2026-09-26

### Added — 8 rules from the 30-day advisory backlog, widest-reach packages first (484 → 492 rules)
- **VG1134 — mariadb connector sends the password before TLS peer validation (CVE-2026-55215 / GHSA-cqhc-2h57-wpxf, high, CVSS 7.5).** With `ssl: true` and no CA, fingerprint validation happens after the auth exchange, so an on-path attacker captures the password. Affected < 3.2.4, 3.3.0–3.3.2, 3.4.0–3.4.5, 3.5.0–3.5.2; fixed 3.2.4 / 3.3.3 / 3.4.6 / 3.5.3. 10 tests.
- **VG1135 — engine.io WebTransport session-id prototype lookup crash (CVE-2026-59724 / GHSA-gr94-w7qr-f4j3, high, CVSS 7.5).** A `__proto__` session id in a WebTransport upgrade throws in an async context and terminates the process. Affected 6.5.0–6.6.6, fixed 6.6.7. 8 tests.
- **VG1136 — browserslist untrusted custom-stats prototype write / crash and unbounded cache growth (CVE-2026-73088 / GHSA-73wf-gq98-2v4g, CVE-2026-73089 / GHSA-c83g-rgw3-j3cx, high, CVSS 7.5).** Affected <= 4.28.6, fixed 4.28.7. 9 tests.
- **VG1137 — @faker-js/faker `helpers.fake()` template code execution (CVE-2026-73231 / GHSA-qxc2-j82w-r537, high, CVSS 7.8).** The property resolver reached `Function.prototype.constructor`. Affected <= 10.4.0, fixed 10.5.0. 8 tests.
- **VG1138 — link-preview-js DNS-rebinding SSRF bypass of `resolveDNSHost` (CVE-2026-61704 / GHSA-cpjf-6666-r8fx, high, CVSS 7.5).** Incomplete fix for CVE-2026-43897: the validated IP is not pinned for the real fetch. Affected <= 4.0.3, fixed 4.0.4. 7 tests.
- **VG1139 — @toon-format/toon prototype pollution when decoding untrusted input (CVE-2026-82404 / GHSA-p95v-992w-h6c3, high, CVSS 8.3).** Affected < 2.3.1, fixed 2.3.1. 8 tests.
- **VG1140 — LiquidJS `strip_html` infinite loop and `join` memoryLimit bypass, residual window after VG1078 (CVE-2026-61556 / GHSA-m7fp-h3p4-hr49, CVE-2026-69222 / GHSA-4r6h-5v86-94p3, high).** Covers 10.26.0–10.27.1; fixed 10.27.2. 8 tests.
- **VG1141 — js-yaml `maxTotalMergeKeys` bypass via empty merge sources, CPU exhaustion (CVE-2026-84375 / GHSA-2883-xcg3-v3hh, high, CVSS 7.5).** Affected 3.0.0–3.15.1 and 4.0.0–4.3.1; fixed 3.15.2 / 4.3.2. 12 tests.

All patterns generated from the advisory ranges and verified against the semver semantics (caret/tilde flagged only when they can never resolve to the fix).

### Fixed — VG1086 (React Router 7 cluster) tilde false positive
VG1086 flagged `~2.17.0`–`~2.17.4` on @remix-run/server-runtime although the fix (2.17.5) is inside that minor, and used a hand-written pattern without the digit boundary. Regenerated from its ranges (react-router 7.0.0–7.14.x, @remix-run/server-runtime 2.10.0–2.17.4); exact pins unchanged. 4 tests.

CVE version-pin rule count 109 → 117.

## [3.39.0] - 2026-09-26

### Added — 5 rules from daily intel (479 → 484 rules)
- **VG1129 — Orval generated-client code injection RCE cluster (11 critical advisories: CVE-2026-62681 / GHSA-fg9p-mrxr-hvq7, CVE-2026-62682 / GHSA-88f2-fpv8-89q2, CVE-2026-72717, CVE-2026-71869, CVE-2026-71871, CVE-2026-71868, CVE-2026-72716, CVE-2026-71867, CVE-2026-71866, CVE-2026-71865, CVE-2026-71864).** OpenAPI paths, server URLs, schema/parameter defaults and property names were emitted into generated template literals and computed keys unescaped, so a malicious spec runs code when the generated client is imported or called. Affected < 8.21.0, fixed 8.21.0. 10 tests.
- **VG1130 — Astro AVIF image optimization RCE (GHSA-26w7-cxv4-gfx2, critical, CVSS 9.8).** libheif in the default Sharp image service can execute code when a malicious AVIF is optimized. Affected < 7.2.8, fixed 7.2.8 (requires Sharp 0.35.4). 10 tests.
- **VG1131 — Vendure external-authentication account takeover (CVE-2026-63472 / GHSA-6j36-r6pr-59x4, critical, CVSS 9.1).** External logins were linked to existing accounts by email without requiring a verified email. Affected < 3.7.0, fixed 3.7.0. 8 tests.
- **VG1132 — MapLibre GL JS `DOM.sanitize()` bypass, zero-click XSS (CVE-2026-85061 / GHSA-jrc7-96c5-q579, critical, CVSS 10.0).** Removing attributes from a live NamedNodeMap skipped the next one, so a second event handler survived into the attribution control. Affected <= 6.4.0, fixed 6.4.1. 9 tests.
- **VG1133 — yayson prototype pollution in Store/LegacyStore (CVE-2026-61534 / GHSA-325j-mg25-8q58, critical).** A JSON:API document with `type: "__proto__"` writes onto `Object.prototype`. Affected <= 4.2.0, fixed 4.3.0. 8 tests.

All patterns generated from the advisory ranges and verified against the semver semantics (caret/tilde flagged only when they can never resolve to the fix).

CVE version-pin rule count 104 → 109.

## [3.38.0] - 2026-09-25

### Removed — 3 rules with no advisory behind them (482 → 479 rules)
- **VG903** "React Vulnerable to XSS in Older Versions" cited no CVE and flagged react 15.0.0–18.3.0; the npm `react` package has no advisory after 0.14.
- **VG912** "Prisma Client DoS (CVE-2024-32970)" — that CVE is a Ruby `phlex` advisory; `@prisma/client` has no published advisory.
- **VG913** "Prisma Raw Query SQL Injection (CVE-2024-49382)" — that CVE is an Acronis archive-server issue.
The Prisma raw-query code-pattern rules are unaffected.

### Fixed — version ranges aligned with the GitHub Advisory Database
Every CVE version-pin rule was compared against the advisories it cites, on every published npm release. Rules that flagged releases outside those ranges, or missed releases inside them, were regenerated from the advisory ranges (semver 0-FP, no new overlap with other rules):
- **Narrowed (false positives removed):** VG900 next 13.0–13.3 (range starts 13.4.0), VG901 next 13.0–13.5.0 and 13.5.7+, VG902 next 10.x–11.x and fixed 12.3.5+/13.5.9+, VG905 axios 1.6.0–1.6.8 and 0.28+ (fixed), VG907 lodash 0.x–3.x, VG909 tar 0.x–2.x, 4.4.16+ and 6.1.7–6.1.8, VG921 @anthropic-ai/sdk 0.10–0.78, VG925 @clerk/nextjs (ranges belonged to @clerk/nuxt; nextjs is covered by VG1045), VG929 flowise before 3.0.5, VG1038 fast-uri 2.4.1+, VG1042 axios 0.31+, VG1052 @opentelemetry/auto-instrumentations-node 0.75+, VG1055 unaffected @clerk/backend/express/hono/fastify lines, VG1062 protobufjs-cli 1.2.1+ / 2.0.2+, VG1076 vitest 3.2.6+ (3.x backport), VG920 react 19.0.1+ (fixed in 19.0.1), VG926 react/react-dom 16.x (the Next.js list had been applied to react) — now react, react-dom and react-server-dom-* 19.0.0–19.0.4, 19.1.0–19.1.5, 19.2.0–19.2.4.
- **Widened (missed releases added):** VG904 express 0.x–2.x, VG908 node-fetch 0.x, VG925 @clerk/astro 0.0.1–1.5.6, VG1045 @clerk/shared 2.20.17–2.22.0, VG1062 protobufjs 8.0.1, VG1090 postcss 0.x.
- **Re-attributed:** VG906 now cites CVE-2022-23539 / 23540 / 23541 (the previously cited CVE-2022-23529 was withdrawn; severity high), VG916 now cites sharp's own libwebp / libvips advisories (GHSA-54xq-cgqr-rpm3 / GHSA-f88m-g3jw-g9cj) instead of an `ip` package CVE. Ranges unchanged.

Across the affected packages, 382 published releases are no longer flagged and every release inside a cited advisory range is. 20 existing tests were corrected to the advisory ranges; 20 tests added.

CVE version-pin rule count 107 → 104.

## [3.37.2] - 2026-09-25

### Fixed — 0-FP semver sweep across 54 older CVE version-pin rules
These rules accepted any leading `^`, `~` or `>=` in front of an affected version, so dependency ranges that resolve to a fixed release were reported — for example `"next": "~14.1.0"` (VG900, fixed in 14.1.1), `"express": "^4.18.2"` (VG904) or `"react": "^19.0.0"` (VG920). Each pattern was regenerated from its own affected-version set with the same semantics as VG917/VG1066: an exact or `=` pin is flagged when affected; tilde and caret only when every version the range can resolve to is affected; open ranges (`>=`, `>`, `<`) are never flagged. Exact-version matching is unchanged (verified over ~1.9M version/prefix combinations against the previous patterns and a semver ground-truth model), apart from three rules whose two-digit patch/minor caps are widened to the whole release line (VG1047, VG1104, VG1113).

Rules: VG900, VG901, VG902, VG903, VG904, VG905, VG906, VG907, VG908, VG909, VG910, VG912, VG913, VG914, VG915, VG918, VG919, VG920, VG921, VG922, VG924, VG927, VG929, VG930, VG1037, VG1039, VG1040, VG1042, VG1044, VG1046, VG1047, VG1050, VG1051, VG1057, VG1058, VG1059, VG1060, VG1061, VG1064, VG1065, VG1067, VG1076, VG1078, VG1079, VG1089, VG1090, VG1093, VG1097, VG1098, VG1102, VG1104, VG1109, VG1110, VG1113.

Not changed on purpose: supply-chain rules that flag caret/tilde because a range could resolve to a compromised release during the attack window (VG923, VG1069, VG1100, VG1101, VG1111), the crypto-js deprecation rule (VG911), and rules that also pin prereleases (VG931, VG1053, VG1054, VG1077, VG1107). 33 existing tests that asserted a range false positive were corrected to exact pins; 12 tests added. Rule and CVE rule counts unchanged.

## [3.37.1] - 2026-09-25

### Fixed — VG1066 (systeminformation CVE-2026-44724) false positive
VG1066 matched caret on the 5.x line although the fix (5.31.6) lands inside that major, so dependency ranges like `"systeminformation": "^5.22.11"` — declared by `@dotenvx/dotenvx`, which recent `shadcn` releases pull in — were flagged while resolving to fixed releases. It also matched tilde on 5.31.x and `>=` open ranges. Regenerated from the advisory range (4.17.0–5.31.5) and exhaustively verified; caret is now flagged only on 4.x. One existing test that asserted the caret false positive was corrected; 6 tests added.

## [3.37.0] - 2026-09-25

### Added — 1 rule: ws 2026 advisories (481 → 482 rules)
- **VG1128 — ws memory-exhaustion DoS + uninitialized memory disclosure (CVE-2026-48779 / GHSA-96hv-2xvq-fx4p, high, CVSS 7.5; CVE-2026-45736 / GHSA-58qx-3vcg-4xpx, medium).** A client can exhaust server memory with a message sent as tiny fragments and data chunks; 8.0.0–8.20.0 can also disclose uninitialized memory. Affected 1.1.0–5.2.4, 6.0.0–6.2.3, 7.0.0–7.5.10, 8.0.0–8.20.x; fixed 5.2.5 / 6.2.4 / 7.5.11 / 8.21.0. Both advisories predate the daily intel run and were never surfaced — see the intel-check fix below. Pattern generated from the advisory ranges and verified against the semver semantics. 16 tests.

### Fixed — VG917 (ws CVE-2024-37890) false positives
VG917 matched caret on every line although each fix lands inside its own major (so `"ws": "^8.16.0"` and `"^7.5.9"`, common in lockfile dependency ranges, were flagged while resolving to fixed releases), tilde on a fix's own minor, `>=` open ranges, and 0.x–2.0.x versions outside this advisory. Regenerated from the advisory's per-line ranges (2.1.0–5.2.3, 6.0.0–6.2.2, 7.0.0–7.5.9, 8.0.0–8.17.0); exhaustively verified, no true positive lost. Two existing tests that asserted the caret false positive were corrected; 7 tests added.

### Fixed — intel gap check missed older and residual advisories
- **Pagination:** with `--since`, `scripts/intel-check.mjs` now follows the Advisory API's next pages until the window is covered (default 10 × 100, `--max-pages` to backfill) instead of stopping at the newest 100.
- **Residual windows from real releases:** for a package GuardVibe already has rules for, it now probes every *published* affected version from the npm registry against the existing rules, falling back to derived bounds when offline. A range such as `< 8.21.0` has no derivable last version, so only its lower bound was probed — an older rule matching 8.0.0 made CVE-2026-48779 look covered. The same probe now surfaces other hidden windows (e.g. vm2 3.11.2–3.11.4, flowise 3.0.6–3.0.8).
Development tooling only; not part of the published package.

CVE version-pin rule count 106 → 107.

## [3.36.0] - 2026-09-25

### Added — 4 rules from daily intel: dbhub MCP server DNS rebinding + read-only bypass, Unleash permission bypass, Elysia multipart DoS, request-filtering-agent crash (477 → 481 rules)
- **VG1124 — @bytebase/dbhub DNS-rebinding SQL execution + read-only mode bypass (CVE-2026-61742 / GHSA-fm8p-53ww-hf6w, critical; CVE-2026-61788 / GHSA-mwwr-p57h-56pf, high).** The unauthenticated HTTP transport's Origin==Host check does not stop DNS rebinding, so a malicious web page can call `execute_sql` from the victim's browser (`<= 0.22.4`); and `readonly = true` never reached the connectors, leaving a first-keyword classifier that side-effecting `SELECT`s pass (`< 0.22.6`). One rule, fixed in 0.22.6. 0.x-aware semver: caret locks the minor below 1.0, so `^0.21.x` is flagged and `^0.22.x` is not. 12 tests.
- **VG1125 — Unleash missing-`await` permission bypass + cross-project IDOR (CVE-2026-77426 / GHSA-72h8-wp98-7hch, high).** `hasPermission()` was used without `await`, so the Promise is always truthy and any authenticated user can change segment assignments on any strategy; admin handlers also ignore `:projectId`. `< 8.0.3`, no backport to 7.x. 11 tests.
- **VG1126 — Elysia multipart form data quadratic CPU DoS (CVE-2026-56669 / GHSA-9643-4qgh-g8mx, high).** Form data normalization calls `getAll()` once per unique key, so work grows with the square of the field count; any route accepting `multipart/form-data` is exposed. `< 1.4.29`. 11 tests.
- **VG1127 — request-filtering-agent synchronous throw crashes the process (CVE-2026-62985 / GHSA-r3r9-wp5j-pq5g, high).** A literal private-IP hostname makes `createConnection()` throw synchronously, escaping `req.on('error')` — the SSRF guard becomes a one-request denial of service. `< 3.2.1`. 10 tests.

All four patterns were checked against every published version of their package with `""`, `^`, `~` and `=` prefixes (3,060 specs): 0 false positives, 0 misses.

CVE version-pin rule count 102 → 106.

## [3.35.1] - 2026-09-24

### Fixed — false positives on a real Next.js 16 + Clerk app
Found by auditing a production Next.js 16 / Clerk / Supabase site with GuardVibe itself: 16 of its findings were scanner errors, not vulnerabilities.

- **Next.js 16 `proxy.ts` is now recognized as the middleware entry.** Next.js 16 renamed `middleware.ts` to `proxy.ts`; auth-coverage (full audit, `auth-coverage` CLI and MCP tool) only looked for `middleware.ts`, so every route protected by a Clerk `createRouteMatcher` in `proxy.ts` was reported as unprotected. A `proxy.ts` only counts where Next.js loads it — beside the `app/` directory it serves — so an unrelated `src/lib/proxy.ts` is never mistaken for it.
- **AC011 now uses real Next.js matcher semantics.** Its own normalization turned Clerk's recommended `"/(api|trpc)(.*)"` into `"/(.*)"`, which matched nothing, so every API route looked uncovered. It now shares auth-coverage's matcher parser.
- **`.guardviberc` `authFunctions` are honored by auth-coverage and AC011**, not only by `check`. A layout calling `requireAdmin()` or a handler calling `authorized(req)` is recognized once the name is configured.
- **The app root page is reported as `/`**, not `/page.tsx`, so an `authExceptions` entry for `"/"` covers the homepage.
- **VG1045 (Clerk GHSA-w24r-5266-9c3c) is now matched per package line.** One version alternation was applied to all 16 `@clerk/*` packages, so it both over-matched (e.g. `@clerk/react` 6.5–6.39, `@clerk/express` 2.2+) and missed affected versions (`@clerk/shared` 3.3–3.47.4, `@clerk/clerk-js` 5.x, `@clerk/backend` 2.33.2). The pattern is now generated from the advisory's per-package ranges and verified exhaustively against the semver semantics; `@clerk/clerk-react` stays with VG1116. 203 tests (the rule had none).
- **0-FP semver in VG916 (sharp), VG1038 (fast-uri), VG1043 (hono) and VG1117 (@zereight/mcp-gitlab).** Caret was matched on lines whose fix shares the major (e.g. `"fast-uri": "^3.0.1"` and `"hono": "^4.11.4"` in dependency ranges inside lockfiles, which resolve to fixed versions), tilde on the fix's own minor, and `>=` open ranges, which always resolve to the latest release. 17 regression tests.

## [3.35.0] - 2026-09-24

### Added — 5 rules from daily intel: SunEditor XSS, sharp libheif RCE residual, notebooklm-mcp path traversal, 9router auth-bypass cluster, deepstream permission-bypass residual (472 → 477 rules)
- **VG1119 — SunEditor sanitizer bypass, stored XSS via namespaced elements (CVE-2026-59167 / GHSA-6rf4-v2fh-m6p4, critical, CVSS 10.0).** Event-handler attributes survive sanitization on custom/namespaced tags (`<a:b onclick=…>`), so stored editor HTML executes script for every viewer. `<= 2.47.10`, fixed 2.47.11; the 3.x line is unaffected. 11 tests.
- **VG1120 — sharp bundled libheif RCE residual window (GHSA-rgj7-g3m4-5g8c, upstream GHSA-g89c-p67h-r497 / GHSA-2jg2-4ch7-h545, high).** libheif advisories rated Critical upstream can lead to RCE on glibc Linux when decoding crafted AVIF/HEIF — relevant to any service resizing user uploads, including Next.js Image Optimization. VG916 stops at 0.33.2 (an unrelated older CVE); this closes 0.33.3–0.35.3 below the 0.35.4 fix with no double-fire. 0.x-aware semver: caret locks the minor below 1.0, so `^0.34.x` is flagged and `^0.35.x` is not. 10 tests.
- **VG1121 — @roomi-fields/notebooklm-mcp `vault_batch` path traversal (CVE-2026-61647 / GHSA-jjhp-8crj-mppq, high).** A caller-supplied `vault_dir` reaches `path.resolve()` + `fs.mkdir()` with no containment check; the advisory treats a prompt-injected LLM driving the MCP tool as the attacker. `>= 1.6.0, < 2.0.3`. 10 tests.
- **VG1122 — 9router LLM-router auth-bypass cluster (CVE-2026-56681 / -56675 / -56676 / -56679, high).** Spoofable `X-9r-Real-Ip` locality header and reverse-proxy locality collapse both exempt remote callers from the API key (exposing the owner's provider credentials), plus a DNS-rebinding SSRF in image prefetch and a mass assignment that can set `requireLogin: false`. One rule for `<= 0.5.4`; 0.5.8 fixes all four and no 0.5.5–0.5.7 releases exist. 10 tests.
- **VG1123 — deepstream `PATCH_MULTI` Valve permission bypass residual window (CVE-2026-63116 / GHSA-89vx-jh4q-vg3w, high, CVSS 8.8).** The action is missing from `RULES_MAP`, the lookup returns null, and null is treated as allow — any authenticated user can overwrite any record. Affects exactly 10.1.0, fixed 10.1.1; VG1098 never matched 10.1.0. 7 tests.

### Fixed — intel gap check hid new advisories on packages that already had any rule
`scripts/intel-check.mjs` treated a package as covered as soon as its name appeared in any rule, so a new advisory on `next`, `sharp` or `@deepstream/server` never surfaced as a gap — this is how VG1120 and VG1123's windows went unflagged. With a build present it now probes the actual rule patterns against the advisory's affected versions and reports unmatched pins as residual windows (falls back to the old behaviour without a build). It also reads `first_patched_version` whether the Advisory API returns it as an object or a plain string. Development tooling only; not part of the published package.

CVE version-pin rule count 97 → 102.

## [3.34.1] - 2026-09-21

### Fixed
- Resolved 7 dev-dependency advisories (`npm audit fix`) that were blocking the npm publish CI gate — 0 vulnerabilities now.

## [3.34.0] - 2026-09-21

### Added — 4 rules from daily intel: Next.js AVIF/Windows RCE, Clerk clerk-react 5.x gap, @zereight/mcp-gitlab triple-CVE, PostCSS residual (468 → 472 rules)
- **VG1115 — Next.js AVIF/libheif RCE + Windows-hosted RCE residual window (GHSA-2xp9-vwfh-vxw4 / CVE-2026-75604, critical, CVSS 9.5).** Unauthenticated RCE via a crafted AVIF file reaching libheif through sharp's Image Optimization path, plus a same-round Windows-hosting-specific RCE. Closes the residual window VG1047+VG1105 left open (15.5.21-15.5.23, 16.2.11-16.3.2) below the 15.5.24/16.3.3 fix. 14 tests.
- **VG1116 — @clerk/clerk-react 5.x org/billing/reverification bypass (CVE-2026-42349 / GHSA-w24r-5266-9c3c, high).** VG1045 already matches the clerk-react package name but has no 5.x version branch — a project pinned to clerk-react's actual affected line (5.9.0-5.61.5) was invisible to it. 9 tests.
- **VG1117 — @zereight/mcp-gitlab unauthenticated file read / SSRF / DNS rebinding (CVE-2026-61560/-61559/-61568, critical).** Three critical advisories in a 14-day window on one MCP server; DNS-rebinding-to-localhost-MCP-transport was a structural class GuardVibe had no rule for. 9 tests.
- **VG1118 — PostCSS sourceMappingURL residual window (GHSA-fxqj-rqcc-2cmp / GHSA-r28c-9q8g-f849, high).** VG1106 stopped at the 8.5.12 fix for GHSA-6g55-p6wh-862q, but that fix was incomplete (guard only ran when `from` was set) and a second independent previous-map traversal was never covered — postcss 8.5.12 through 8.5.22 was fully unflagged. 6 tests.

### Fixed — semver false-positive risk in 5 rules shipped in v3.32.0/v3.33.0 (VG1110, VG1112, VG1113, VG1114)
Caret (and in one case tilde) was included in version-prefix alternations for residual windows where the fix lands in the *same* major or minor as the flagged range — meaning `^`/`~` on a real project would resolve past the fix and the rule would still fire on an already-patched pin. Corrected to exact-only (or tilde+exact where the fix genuinely lives in a later minor/major, which caret/tilde can't reach) across VG1110's 1.x branch, all of VG1112, VG1113's 4.5.x branch, and VG1114 — following the same 0-FP convention already used by VG1092/VG1096/VG1105/VG1106/VG1108. 8 existing test cases corrected, 12 new caret/tilde-boundary tests added.

CVE version-pin rule count 93 → 97.

## [3.33.0] - 2026-08-14

### Added — 3 rules from daily intel: React2Shell react-server-dom-* gap, trigger.dev prototype pollution, Axios Basic-auth injection (465 → 468 rules)
- **VG1112 — react-server-dom-* / React2Shell RCE residual window (CVE-2025-55182 / CVE-2025-66478 / GHSA-9qr9-h5gf-34mp, critical, CVSS 10.0).** react-server-dom-webpack/parcel/turbopack at exactly 19.0.0/19.1.0/19.1.1/19.2.0 carry the unauthenticated Flight-protocol deserialization RCE; VG920 only matched the `react` package capped at 19.1.0. Next.js's own advisory for the same bug is already fully subsumed by VG1047+VG1105's next coverage — no next-package changes needed. Closes the react-server-dom-* package gap plus react's 19.1.1/19.2.0 residual. 9 tests.
- **VG1113 — @trigger.dev/core prototype pollution → cross-tenant DoS (CVE-2026-73654 / GHSA-p28v-f755-9qrg, high).** Unsanitized run-metadata keys pollute Object.prototype, crashing the whole process (Prisma validation + Prometheus client both throw) for every tenant, not just the attacker's. 3.3.8–4.5.5, fixed 4.5.6. 6 tests.
- **VG1114 — axios prototype-pollution Basic-auth header injection residual window (GHSA-xj6q-8x83-jv6g, high).** An external prototype-pollution primitive plus an axios call with a partial auth object lets an attacker control the outbound Authorization: Basic header. Distinct from VG1091 (proxy gadget, 1.15.2–1.15.x); this rule covers the residual 1.16.0–1.17.x, fixed 1.18.0. 5 tests.

Investigated but not added (already covered by existing rules, confirmed by re-reading their version ranges): Drizzle ORM identifier SQLi (GHSA-gpj5-g38j-94v9, already VG931/VG1053), Clerk org/billing/reverification bypass (GHSA-w24r-5266-9c3c, already VG1045), Clerk JS middleware bypass (GHSA-vqx2-fgx2-5wq9, already VG925/VG1108), @anthropic-ai/sdk memory-tool sandbox escape (GHSA-5474-4w2j-mq4c, already the superset VG1044), Vercel AI SDK file-type whitelist bypass (GHSA-rwvc-j5jr-mgvh, already VG1054), Hono serve-static %5C path traversal (GHSA-wwfh-h76j-fc44, already fully spanned by VG1043 + VG1092's combined <4.12.25 range), RSC DoS cluster (CVE-2026-23864/-23870, already VG1048/VG1004/VG1047).

CVE version-pin rule count 90 → 93.

## [3.32.0] - 2026-08-09

### Added — 3 rules from daily intel: crypto-js entropy, jsii-diff command injection, keyv/cacheable ChainDrop worm (462 → 465 rules)
- **VG1109 — crypto-js WordArray.random() insufficient entropy (CVE-2026-71851 / GHSA-rg76-677x-56q9, critical, CVSS 9.0).** crypto-js < 4.0.0 seeds its RNG from Math.random() via a custom MWC PRNG, collapsing 128/256-bit "entropy" to ~2^39/2^47 — already drained $5.7M+ across two 2026 wallet-drain waves. Distinct from VG911's general unmaintained-package warning. 6 tests.
- **VG1110 — jsii-diff OS command injection via npm: package argument (CVE-2026-15895 / GHSA-wcx4-wpfv-mc5c, high).** jsii-diff < 1.131.0 passes its npm: package argument into a shell command unsanitized (CWE-78) — CI-runner RCE via crafted package specifiers. 6 tests.
- **VG1111 — keyv/cacheable ChainDrop supply-chain worm (Mini Shai-Hulud, August 2026, critical).** 2026-08-04 maintainer GitHub account compromise published validly-signed, backdoored releases of keyv, cacheable (+ @cacheable/memory|node-cache|utils|net), cache-manager, cacheable-request, and the ESLint deps flat-cache/file-entry-cache — preinstall hook steals CI npm/GitHub tokens and self-propagates. IOC-style, 400+ packages affected total; this rule covers the primary maintainer-compromised set. 9 tests.

CVE version-pin rule count 89 → 90.

## [3.31.0] - 2026-07-23

### Added — 6 rules from daily intel: Auth.js critical pair, Next.js/PostCSS July residual windows, AsyncAPI supply-chain IOC, Clerk 5.x gap (456 → 462 rules)
- **VG1103 — Auth.js v5 beta fail-open + homoglyph (GHSA-8fpg-xm3f-6cx3 / GHSA-7rqj-j65f-68wh, critical, CVSS 9.1).** next-auth 5.0.0-beta.0–beta.31: config errors populate the auth object with a truthy error payload, so `if (req.auth)` grants access to every request (fails open); plus the homoglyph '@' email bypass. Both fixed in beta.32. Exact/= beta pins flagged (caret/tilde prerelease ranges resolve to the fix). 8 tests.
- **VG1104 — Auth.js homoglyph '@' email normalization bypass (GHSA-7rqj-j65f-68wh, critical, CVSS 9.1).** @auth/core 0.1.0–0.41.2 (fix 0.41.3) + next-auth 4.10.3–4.24.14 (fix 4.24.15) validate email before NFKC normalization — a homoglyph that normalizes to '@' routes magic links to an attacker mailbox (account takeover, no victim interaction). v5 beta window lives in VG1103 (no double-fire). 12 tests.
- **VG1105 — Next.js July-2026 SSRF cluster residual window (CVE-2026-64649/-64645/-64642/-64641, high).** Server Actions SSRF via untrusted Host header + rewrites()/redirects() hostname SSRF/open-redirect, fixed 15.5.21/16.2.11. Flags exactly the residual exact-pin windows VG1047's advice landed in: 15.5.18–15.5.20 and 16.2.6–16.2.10. 9 tests.
- **VG1106 — PostCSS sourceMappingURL arbitrary file read residual window (CVE-2026-45623 / GHSA-6g55-p6wh-862q, high).** Unvalidated sourceMappingURL paths (incl. ../ traversal) let attacker-controlled CSS read any Node-readable file; fixed 8.5.12. Flags the residual exact pins 8.5.10–8.5.11 above VG1090's window. 6 tests.
- **VG1107 — @asyncapi/* compromised releases (July 2026 supply chain, critical).** Five malicious versions across four packages published 2026-07-14 via a CI 'pwn request' bot-credential compromise: @asyncapi/specs 6.11.2-alpha.1 + 6.11.2, generator 3.3.1, generator-components 0.7.1, generator-helpers 1.1.1. Import-time payload → IPFS-staged botnet + credential-stealing RAT. IOC-style, ranges flagged too. 10 tests.
- **VG1108 — @clerk/nextjs 5.x middleware route-protection bypass (CVE-2026-41248 / GHSA-vqx2-fgx2-5wq9, critical, CVSS 9.1).** Fills the 5.0.0–5.7.5 version-space no existing Clerk rule covers (1.x/2.x = VG925, 4.x = VG1096, 6.x/7.x ⊂ VG1045); 5.x backport fix 5.7.6. 0-FP semver: caret-5.x/tilde-5.7 resolve to the fix. 9 tests.

Skipped from the brief's Section-6 proposals (all covered or FP-prone, verified): GV-AUTHJS-FAILOPEN-001 behavioral truthy-check regex (`if (session)` is the standard, safe pattern on patched versions — version pin covers the CVE); GV-NEXT-SERVERACTION-SSRF-002 (taint-analysis SSRF sink + VG120 cover the behavioral case); GV-AISDK-UPLOAD-MIME-003 (File Upload Without Type Validation rule + the AI SDK version pin cover it). WordPress SQLi/RCE KEV chain and Langflow CVE-2026-0770 KEV are non-JS/out of stack.

CVE version-pin rule count 83 → 89.

## [3.30.0] - 2026-07-14

### Added — 3 rules from daily intel: jscrambler + Injective supply-chain IOCs, n8n-mcp cross-tenant (453 → 456 rules)
- **VG1100 — jscrambler Compromised Releases (July 2026 supply chain attack, critical).** Versions 8.14.0/8.16.0/8.17.0/8.18.0/8.20.0 published 2026-07-11 via a stolen npm credential run a Rust infostealer — 8.14–8.17 from an undocumented `preinstall` hook, 8.18+ as a self-executing function in `dist/index.js` (import-time). Targets cloud/CI credentials, browser sessions, crypto wallets, Bitwarden vaults, and AI coding-tool configs. Plugins (webpack/gulp/Metro/grunt) were NOT hit. Safe: 8.22.0+ or the pre-compromise 8.13.0. 10 tests.
- **VG1101 — @injectivelabs/sdk-ts Wallet-Key Backdoor (July 2026, critical).** Version 1.20.21 (published 2026-07-08 from a compromised GitHub account) hooks `PrivateKey.fromMnemonic()`/`fromHex()` and exfiltrates BIP-39 seed phrases and private keys base64-encoded in the `X-Request-Id` header of fake-telemetry requests. Clean release: 1.20.23. 4 tests.
- **VG1102 — n8n-mcp Multi-Tenant Cross-Tenant Access (CVE-2026-54052 / GHSA-j6r7-6fhx-77wx, critical).** Through 2.56.0, multi-tenant HTTP deployments fail to isolate workflow version backups — one tenant can read/delete another tenant's snapshots, leaking credential references and authorization headers from full node definitions. Fixed in 2.56.1. 0-FP semver: caret on 2.x / tilde within 2.56 resolve to the fix; only exact/= pins (and older lines) are flagged. 9 tests.

### Changed
- **VG1044 (@anthropic-ai/sdk Memory Tool)** description now records the assigned CVE ids — CVE-2026-41686 (insecure file permissions, fix 0.91.1) and CVE-2026-34451 (path escape, fix 0.81.0) — so CVE-number lookups resolve; version-space already fully covered, no pattern change.
- **VG1043 (Hono pre-4.12.18 cluster)** description now also documents CVE-2026-56763 (parseBody `dot:true` `__proto__` prototype pollution, fix 4.12.7) and CVE-2026-56762 (setCookie missing cookie-name validation, fix 4.12.12) — both version windows were already fully flagged by this rule; no pattern change.

CVE version-pin rule count 80 → 83.

## [3.29.0] - 2026-06-27

### Added — 2 rules from daily intel: deepstream prototype pollution + pnpm path-traversal cluster (451 → 453 rules)
- **VG1098 — deepstream Server Prototype Pollution (CVE-2026-49252 / GHSA-9v98-6g37-x9g6, critical, CVSS 9.9).** `@deepstream/server` before 10.0.5 lets an authenticated client with write permissions merge `__proto__`-style keys onto `Object.prototype` via a crafted record/RPC payload — privilege escalation / DoS across the realtime server. Published 2026-06-26. 0-FP semver: 10.0.5 is a patch within 10.0, so caret/tilde on 10.0.x resolve to the fix; only exact/= pins in 10.0.0–10.0.4 (and any range on 0.x–9.x) are flagged. 9 tests.
- **VG1099 — pnpm Lockfile/Manifest Path-Traversal & RCE Cluster (CVE-2026-55698 / -55487 / -50016 and others, June 2026, high).** A crafted `pnpm-lock.yaml` / manifest can escape the project root and overwrite arbitrary files on the install host (transitive alias path traversal, manifest identity spoof running attacker lifecycle scripts, env-lockfile resolution short-circuit, malicious patch-file write) — supply-chain RCE on dev/CI machines. Fixed in 10.34.2 (10.x) / 11.5.3 (11.x). Flags the Corepack `packageManager` pin (always exact): any `pnpm@` below 10.34.2, or in 11.0.0–11.5.2; recommends 10.34.4 / 11.8.0. 12 tests.

CVE version-pin rule count 78 → 80. Gate green (build / lint / test / self-audit PASS / A / 0).

## [3.28.0] - 2026-06-25

### Added — 1 rule from daily intel: i18next missing-key prototype pollution (450 → 451 rules)
- **VG1097 — i18next missing-key prototype pollution (CVE-2026-48713 / CVE-2026-48714, critical).** Two i18next missing-key handlers write attacker-supplied key segments onto `Object.prototype`: `i18next-fs-backend` before 2.6.6 (GHSA-2933-q333-qg83) persists `__proto__.polluted`-style keys, and `i18next-http-middleware` before 3.9.7 (GHSA-f49m-vf83-692w) blocks literal `__proto__` but not dotted variants that downstream backends split on `keySeparator`. Both published 2026-06-25. Distinct from the existing `i18next-http-backend` path-traversal rule (different package). 0-FP semver: a caret on the current major (^2 / ^3) and a tilde within the fixed minor resolve to the patched release, so only exact/= pins and ranges that stay in the vulnerable line are flagged. CVE version-pin rule count 77 → 78. 16 tests.

Gate green (build / lint / test / self-audit PASS / A / 0).

## [3.27.0] - 2026-06-25

### Improved — AST engine: multi-hop SQL-injection taint (no rule/tool count change: 450 rules / 39 tools)
- **Multi-hop bare-variable SQL sinks.** Dataflow analysis now catches the case where a user-tainted SQL string is built into a *variable* and that bare variable is passed to a query sink (`const q = "SELECT ... " + req.body.x; db.sequelize.query(q)`). The inline taint patterns only match the dangerous string when it appears literally in the sink call, so they missed the variable-indirection (multi-hop) shape; the AST locates sinks whose first argument is a bare identifier and confirms it is a tainted SQL string before reporting.
- **High precision / zero-FP guarding:** reports only when the variable is user-tainted *and* its definition is provably a SQL string (carries SQL keywords) — a parameterized query (`db.query(q, [userVal])`) stays silent (the SQL string has no tainted source; the user value rides the bind array), as does a non-SQL `.query(opts)` or a sanitizer-wrapped service-layer build. Deterministic (bundled TypeScript parser).
- Corpus delta: 1 real SQL-injection caught that the inline patterns missed, zero false positives, zero drift on other rules. 7 new tests.

Gate green (build / lint / test / self-audit PASS / A / 0).

## [3.26.0] - 2026-06-25

### Improved — AST engine: inter-procedural & nested ownership for BOLA/IDOR (no rule/tool count change: 450 rules / 39 tools)
- **VG950 (find-by-id BOLA) precision via the AST engine.** The ownership guard now also recognizes two real-world authorization shapes the same-function analysis structurally could not see: (1) an ownership field nested inside a relation filter (`members: { some: { userId } }`, `teams.some.team.members.some.userId`), and (2) an **inter-procedural** check — an authorization helper the function calls *before* the query, passing both a session value and the same id (`isAdminForUser(ctx.user.id, targetId)` → throw, then `findUnique({ where: { id: targetId } })`). The same inter-procedural guard now also applies to VG951 (delete/update BOLA).
- **Soundness preserved:** only a session/auth-derived ownership value counts — a request-controlled value (`req.body.UserId`) is attacker-chosen and keeps firing. Deterministic (bundled TypeScript parser, no resolution of the scanned project's copy).
- Corpus delta: 3 confirmed false positives removed, zero true positives lost, zero drift on other rules. 8 new tests.

Gate green (build / lint / test / self-audit PASS / A / 0).

## [3.25.0] - 2026-06-24

### Fixed — QA hardening pass (no rule/tool count change: 450 rules / 39 tools)
- **Pre-commit gate now actually blocks.** `scan --staged` (the command the installed pre-commit hook runs) was falling through to a whole-directory scan that always exited 0, so the hook never blocked an insecure commit. It now runs a staged scan and defaults to `--fail-on critical`. The slopsquat/typosquat detector no longer false-flags declared, popular packages (e.g. `cors`, `chai`, `sinon`) or first-party source dirs as hallucinated, and `--format` now errors on an unsupported (command, format) combo instead of silently emitting markdown (so `check --format sarif` produces real SARIF).
- **Robustness & accuracy:** `diff` / changed-files scans auto-detect the base branch (origin/HEAD → main → master → HEAD~1 → HEAD) instead of assuming `main`, with a clear "not a git repository" vs "ref not found" distinction; `check_dependencies` gained `format: json`; `secure_this` returns clean rule IDs; the edit hook no longer depends on `jq`; `guardvibe-scan --help`/`--version` and a non-zero exit on an unknown `explain <rule>` now work.
- **Docs:** corrected the CVE-rule count, the per-category rule table (now sums to the real total), and the dependency description; added consistency guards so those counts cannot silently drift again. +20 regression tests.

Gate green (build / lint / test / self-audit PASS / A / 0).

## [3.24.0] - 2026-06-23

### Added — 1 rule from daily intel: Clerk 4.x auth() IDOR version-pin (449 → 450 rules)
- **VG1096 — @clerk/nextjs 4.x auth()/getAuth() IDOR (CVE-2024-22206 / GHSA-q6w5-jg5q-47vg, critical).** @clerk/nextjs 4.7.0–4.29.2 misattributes a request to the wrong session in auth() (App Router) / getAuth() (Pages Router) — an IDOR / privilege escalation. Fixed in 4.29.3. Fills the legacy 4.x version-space that the 1.x/2.x middleware-bypass pin (VG925) and 6.x/7.x has() bypass pin (VG1045) do not cover. 0-FP semver: caret on 4.x and tilde within 4.29 resolve to the fix → only exact/= pins (and tilde within 4.7–4.28) flagged; 4.0–4.6 not affected. CVE version-pin rule count 76 → 77. 9 tests.
- **Verified already-covered (no action) from the 2026-06-23 brief:** the install-time dropper signature (Miasma/Mastra/node-gyp) — supply-chain.ts already ships "Install Script Downloads and Executes Remote Code", "Malicious postinstall Script", "Obfuscated Payload in Install Script", plus VG1074 (Miasma IOC) and the CI `--ignore-scripts` rule; axios user-controlled-URL SSRF — covered more precisely by the host-position-aware taint SSRF sink + VG120; Clerk CVE-2026-42349 (has() bypass = VG1045) and CVE-2026-41248 (middleware bypass = VG925); Next.js RSC cluster (VG1047); React/Next RSC RCE (CVE-2025-55182). The brief's GV-CLERK-MIDDLEWARE-BYPASS behavioral suggestion was not added — bare clerkMiddleware() is the allow-by-default safe pattern, so the regex is FP-prone, and the CVE is already version-pinned.

Gate green (build / lint / test / self-audit PASS / A / 0).

## [3.23.0] - 2026-06-19

### Added — MCP/agent unauth endpoint rule + full CORS-credentials coverage from daily intel (448 → 449 rules)
- **VG1095 — MCP / agent tool-call endpoint without authentication (high).** Flags an HTTP route (`app|router|server|fastify`.`post|all|put|use`) that exposes an MCP `tools/call`, `/mcp`, or agent `run`/`invoke`/`execute` endpoint with no auth token within ~200 chars of the registration. Targets the June-2026 advisory wave: praisonai (unauthenticated HTTP tools/call + AgentOS agent listing/calling), network-ai (empty default secret authorizing every request, CVE-2026-48814/46701), AgenticMail (unauthenticated inbound mail driving a privileged agent session). Skips routes guarded by auth middleware or an in-handler session/token check.
- **VG1094 extended to full CVE-2026-54290 behavioral coverage.** Now also flags `cors({ origin: '*', credentials: true })` and `cors({ credentials: true })` with no origin key (middleware default reflects), in addition to the existing `origin:true` / reflecting-arrow-function cases. VG973 (wildcard without credentials) narrowed with a negative lookahead so the two are mutually exclusive — no double-firing. Explicit allowlists with credentials are still not flagged.
- **Already covered (verified against this brief, no action):** axios CVE-2026-44489/44490/44496 (all fixed in 1.16.0 → VG1042∪VG1091 `<1.16.0`), next RSC cluster CVE-2026-44576/44582/44577 (fixed 16.2.5/16.2.6 → VG1047), Hono CVE-2026-54290 version-pin (VG1092), Clerk/Drizzle/js-cookie/postcss/Anthropic-SDK/Vercel-AI-SDK. The brief's execSync command-injection suggestion is already covered by the MCP-handler rule (VG857) + the general command-injection rule.

Gate green (build / lint / test / self-audit PASS / A / 0).

## [3.22.0] - 2026-06-18

### Added — `slopscan`: AI-hallucinated / slopsquat package detector (38 → 39 tools)
- **New MCP tool `scan_hallucinated_packages` + CLI `slopscan [path]`** — detects the supply-chain seam commodity SCA misses: package names AI assistants invent (~20% of AI-generated code references non-existent packages) and the slopsquats attackers register for them. Commodity SCA scans known/published packages against vuln DBs; this catches names that don't exist yet, were never installed, or were published yesterday — at code-gen/PR time (shift-left).
- **Offline tier (deterministic, no network, air-gapped):** `phantom_import` (imported in source but absent from every package.json — a classic LLM tell) + typosquat/deceptive-prefix of popular packages. Import extraction is statement-anchored and strips comments + template-literal bodies, so example imports embedded in docs/codegen strings are never miscounted (verified 0 false positives on GuardVibe's own example-heavy source).
- **Online tier (opt-in, default on, graceful degrade):** npm-registry truth — `nonexistent` (404 = definitive hallucination), brand-new + low-download (easy-day-js/Mastra slopsquat pattern), deprecated/unmaintained/low-adoption. A total registry outage degrades to the deterministic offline result instead of misreporting every package as nonexistent.
- **`full_audit` integration:** the offline tier runs as a new `hallucinated-packages` section; the online tier never runs inside the audit, so the deterministic result hash is preserved.
- **Config:** `.guardviberc` `slopscan: { online?, allow? }` to allowlist intentional unpublished/workspace imports.
- **Reuse, no new dependency:** built on existing `detectTyposquat`, `packageRoot`, `assessPackageRisk`, and a new discriminated `fetchRegistryStatus` (distinguishes 404 from network failure). 13 new tests (offline phantom/typosquat/determinism, statement-anchored extraction, online-mock 404 + graceful degradation, CLI). Counts bumped 38 → 39 tools across all surfaces.

Gate green (build / lint / test / self-audit PASS / A / 0).

## [3.21.0] - 2026-06-18

### Added — 3 rules from daily threat intel: Hono CORS reflection + @hono/node-server bypass (445 → 448 rules / 38 tools)
- **VG1092 — Hono CORS origin reflection with credentials + June 2026 cluster (CVE-2026-54290 / GHSA-88fw-hqm2-52qc, high).** hono < 4.12.25 reflects any request Origin back with `Access-Control-Allow-Credentials: true` when `credentials:true` is set without an explicit allowlist (account-takeover-grade CORS); the release also re-fixes cache cross-user leak (CVE-2026-44457), JWT NumericDate (CVE-2026-44459), and bodyLimit bypass (CVE-2026-44456). **Distinct from VG1043 (pre-4.12.18 cluster):** flags exactly the residual 4.12.18–4.12.24 window, no double-firing. 0-FP semver: caret/tilde within 4.12 resolve to the fixed 4.12.25 → only exact/`=` pins flagged.
- **VG1093 — @hono/node-server serveStatic middleware bypass via repeated slashes (GHSA-92pp-h63x-v22m, high).** @hono/node-server < 1.19.13 lets a request like `//admin/secret.txt` skip route-based middleware (auth guards) and serve protected static files. Fixed in 1.19.13. 0-FP semver: caret on 1.x and tilde within 1.19 resolve to the fix → only exact/`=` pins (plus tilde within 1.0–1.18 and any range on 0.x) flagged.
- **VG1094 — CORS origin reflection with credentials (behavioral, CVE-2026-54290, high).** Code-level companion to VG1092: flags `cors({ credentials:true })` combined with a reflected origin (`origin: true` or an arrow function that returns its origin argument unchanged), the exact misconfiguration that made CVE-2026-54290 exploitable on any CORS middleware (Hono, Express). Targets the reflected-origin forms VG973 (wildcard literal) cannot see; allowlist-guarded functions are not flagged.
- 31 new tests. CVE version-pin rule count 74 → 76. Sourced from the daily GHSA/OSV/CISA-KEV intel brief and verified against the upstream advisories; everything else in that brief — axios CVE-2025-62718/42264/25639 (already covered by VG1042/VG1091), Next.js RSC cache poisoning CVE-2026-44576/44577/44582 (already covered by VG1047 `< 15.5.18 / 16.2.6`), Drizzle CVE-2026-39356, Clerk bypass cluster, Vercel AI SDK filetype, Anthropic SDK memory tool, postcss XSS — was already covered. Zero new runtime dependencies.

Gate green (build / lint / test / self-audit PASS / A / 0).

## [3.20.0] - 2026-06-14

### Added — 3 fresh CVE version-pin rules from daily threat intel (442 → 445 rules / 38 tools)
- **VG1089 — js-cookie `assign()` prototype hijack → cookie-attribute injection (CVE-2026-46625 / GHSA-qjx8-664m-686j, high).** js-cookie < 3.0.7 enumerates `Object.prototype` keys through the internal `assign()` helper, so a pollution gadget can inject `domain=`/`path=`/`secure=`/`samesite=`/`expires=` attributes into written cookies. Fixed in 3.0.7. 0-FP semver: only exact/`=` pins in the 3.0.x line are flagged (a caret/tilde there resolves to the fixed 3.0.7); 0.x–2.x majors are flagged with any range.
- **VG1090 — PostCSS XSS via unescaped `</style>` in stringify output (CVE-2026-41305 / GHSA-qx2v-qp2m-jg93, medium).** postcss < 8.5.10 does not escape `</style>` when serializing a CSS AST; an app that re-emits user CSS into an inline `<style>` block can be broken out of for stored/reflected XSS. Fixed in 8.5.10. 0-FP semver: caret on the 8.x line resolves to the fix, so only exact/`=` pins (plus tilde within 8.0–8.4) on 8.x are flagged; 1.x–7.x majors flagged with any range.
- **VG1091 — Axios HTTP-adapter proxy prototype-pollution gadget (CVE-2026-44494 / GHSA-35jp-ww65-95wh, high).** axios < 1.16.0 reads `config.proxy` in the Node HTTP adapter without an own-property check; a `Object.prototype.proxy` gadget routes every request through an attacker-controlled proxy (MITM / credential theft). Fixed in 1.16.0. **Distinct from VG1042 (pre-1.15.2 cluster):** a project that pinned 1.15.2 on VG1042's advice is still exposed, so this rule flags exactly the residual 1.15.2–1.15.x window (caret resolves to the fixed 1.16.0 → not flagged), with no double-firing against VG1042.
- 26 new pattern tests in `tests/rules/cve-versions.test.ts` (detect affected pins, ignore patched + caret-resolves-to-fixed + adjacent-rule overlap). CVE version-pin rule count 71 → 74. All three sourced from the daily GHSA/OSV/CISA-KEV intel brief and verified against the upstream advisories; everything else in that brief (Clerk ×3, Drizzle, Next/RSC cluster, React RCE, Anthropic SDK memory tool, Vercel AI SDK filetype, MCP path traversal, Miasma) was already covered. Zero new runtime dependencies.

Gate green (build / lint / test / self-audit PASS / A / 0).

## [3.19.0] - 2026-06-10

### Added — secure_prompt: prompt-level security, shift left (442 rules / 37 → 38 tools)
- **New MCP tool `secure_prompt`** — analyzes a raw coding prompt BEFORE any code is written and returns a structured enhancement directive (`guardvibe.secure_prompt.v1`) the host LLM uses to rewrite the prompt with GuardVibe security requirements embedded. Fully deterministic: no LLM calls, no network, no API keys — same prompt = same directive.
- **Triage-first, "do no harm":** verdict `NO_MOD` (prompt already specific and security-aware, or touches no security surface → host proceeds with the ORIGINAL prompt unchanged), `LIGHT_MOD` (clear intent, missing security constraints → inject requirements only), `HEAVY_MOD` (vague AND security-relevant → requirements + up to 3 clarifying questions, never invented answers). Scoring heuristics (concrete nouns, security vocabulary, length/imperative specificity, sensitive surfaces) with thresholds in an exported `TRIAGE_CONFIG` constant.
- **Stack + attack-surface detection** from keyword/alias maps (Next.js, Supabase, Clerk, Stripe, Prisma, Express, Hono, Drizzle, Firebase, MongoDB, tRPC, FastAPI, Django...; auth, payments, file upload, user input, database/SQL, secrets, external APIs, deserialization, redirects), including surfaces implied by detected technologies. Optional `context` input merges client-known stack info. Token matching is boundary-checked `indexOf` — no dynamic RegExp (keeps the self-audit and ReDoS meta-test clean).
- **Rule matching over the existing 442-rule set** by name/description keywords for the detected stack + surfaces, severity-ranked (critical → info), near-duplicate guidance deduped, capped at the top 8; each requirement carries `[rule-id]`, title, severity, and the rule's fix phrased as an instruction. CVE version-pin rules excluded (they gate package pins, not prompts).
- Directive output: verdict + one-line reason, intent summary stated as a HARD CONSTRAINT, numbered security requirements, ambiguities (HEAVY_MOD only), explicit rewrite directive ("Do NOT add features the user did not request. Do NOT change the user's intent."), and the original prompt echoed verbatim (fence-safe even when the prompt contains code blocks).
- New module `src/tools/secure-prompt.ts`; 24 tests in `tests/tools/secure-prompt.test.ts` (NO_MOD short-circuit, LIGHT vs HEAVY classification, 7-framework stack detection, rule cap + severity ordering, empty/garbage input, determinism). README gains a "Prompt-Level Security (Shift Left)" section with a before/after example. Zero new runtime dependencies.

Gate green (build / lint / test / self-audit PASS / A / 0).

## [3.18.0] - 2026-06-09

### Added — FAZ 3 part c: AST BOLA mutation-guard detection for VG951 (442 rules / 37 tools)
- **VG951 (BOLA — delete/update without ownership) is now AST-aware for the `find → compare → mutate` pattern.** The rule's regex already excludes an ownership field inside the mutation's WHERE clause; its only blind spot was a bare-id mutation preceded by a separate ownership check. `bolaMutationGuarded` (AST) suppresses VG951 when the enclosing function performs a **post-fetch ownership comparison** of the fetched resource against the session (e.g. `const s = await prisma.schedule.findUnique({ where: { id } }); if (s?.userId !== user.id) throw; await prisma.schedule.delete({ where: { id } })`). Anything without that comparison keeps firing.
- Reuses the part-1/2 AST engine — factored a shared `callNearLine` anchor finder and `hasPostFetchOwnershipGuard` (the case-2 ownership-comparison check) out of `bolaOwnershipGuarded`, then anchored it on the mutation call instead of the find call.
- **Validated (clean stash diff): VG951 11 → 9; both removed are genuinely ownership-guarded** — cal `delete.handler` (`findUnique select userId → if (scheduleToDelete?.userId !== user.id) throw UNAUTHORIZED → delete`) and cal `ScheduleService.update` (`findUnique → if (userSchedule?.userId !== user.id) require team edit-permission else throw → update`). **0 true positives lost, 0 false positives added, 0 other-rule drift.** 5 new mutation-guard tests (10 BOLA tests total).
- No rule or tool changes (442 / 37). FAZ 3 part c.

Gate green (build / lint / test / self-audit PASS / A / 0).

## [3.17.0] - 2026-06-09

### Added — FAZ 3 part 3: AST constant-origin detection for VG126 (442 rules / 37 tools)
- **VG126 ("Dynamic RegExp from User Input") no longer fires when the argument is provably constant.** `regexpArgIsConstant` (AST) suppresses `new RegExp(x)` when `x` is: a string literal, a variable assigned from a string literal, the callback parameter of an iteration over a const string-array (incl. an imported SCREAMING_SNAKE_CASE list, by convention), or `someRegExp.source`/`.flags` (cloning a compiled RegExp). Minified bundles are skipped too. Anything not provably constant keeps firing.
- **Validated (clean stash diff): VG126 29 → 21; all 8 removed are confirmed non-user-input** — dub `detect-bot` ×2 (`UA_BOTS`/`REFERRER_BOTS` bot-pattern lists), a minified vendor bundle, and payload `deepCopyObject` ×5 (`new RegExp(cur.source, cur.flags)` RegExp clones). **0 true positives lost, 0 false positives added.** 10 RegExp tests.
- No rule or tool changes (442 / 37). FAZ 3 part 3 (reuses the part-1 AST engine).

Gate green (build / lint / test / self-audit PASS / A / 0).

## [3.16.0] - 2026-06-08

### Added — FAZ 3 part 2: AST BOLA ownership-guard detection for VG950 (442 rules / 37 tools)
- **VG950 (BOLA — find-by-id without ownership) is now AST-aware.** It had no ownership handling at all (VG951 already excludes where-clause ownership). `bolaOwnershipGuarded` suppresses VG950 when the AST proves the query is ownership-guarded — EITHER an ownership field in the **WHERE clause** with a non-route-param value, OR a same-function **post-fetch ownership comparison** of the fetched resource against the session (e.g. `if (eventType.userId !== ctx.user.id) throw`).
- **Precise where the regex can't be:** it ignores a `userId` that only appears in `select` (a regex lookahead would suppress on that → false negative), it sees an ownership check that lives in a separate statement, and it refuses to count an ownership field whose value is itself a route param (still BOLA).
- **Validated (clean stash diff): VG950 22 → 15; all 7 removed are genuinely ownership-guarded** — 3 via where-clause ownership (dub rewards/oauth-apps/tokens), 4 via post-fetch comparison (cal schedule/ooo handlers, each with a real `…userId !== user.id` check). **0 true BOLA hidden (0 false negatives), 0 false positives introduced.** 10 new tests.
- No rule or tool changes (442 / 37). FAZ 3 part 2 (engine reused from part 1).

Gate green (build / lint / test / self-audit PASS / A / 0).

## [3.15.0] - 2026-06-08

### Added — FAZ 3 part 1: AST dataflow engine + precise VG406 (442 rules / 37 tools)
- **New AST/dataflow engine** (`src/tools/ast-engine.ts`), backed by the TypeScript compiler (loaded lazily, used only on the AST path). Brings real intra-file dataflow the line/regex engine structurally can't do.
- **VG406 (Unsanitized Dynamic Route Params) is now dataflow-aware.** Its regex bridged a `params`/`searchParams` access to ANY later DB sink via an unbounded match, false-positiving when the param never flows to that sink. `paramReachesSink` does intra-procedural taint — seeding from params/searchParams and propagating through variable assignments and query-builder calls — so VG406 fires only on a real param → sink flow (multi-hop included, the case a name-only regex misses).
- **Validated (clean stash diff): VG406 24 → 20; all 4 removed are confirmed false positives** where `params` is a function/constructor/callback argument named "params" (not a route param) — dub `get-events`/`create-bounty-submission`, plane `filter.store`, unkey `use-logs-query`. **0 true positives lost, 0 new findings.** 10 tests (engine + integration).
- **Runtime dependency:** added `typescript` (^5.7.0) — pure-JS, zero sub-dependencies, no native bindings, deterministic everywhere. The README claim is updated from "zero runtime dependencies" to "minimal, fully-audited runtime dependencies (MCP SDK, Zod, TypeScript compiler)". The publish workflow's npm step is already idempotent.
- No rule or tool changes (442 / 37). First of several FAZ 3 releases (next: extend the engine to IDOR/BOLA and VG950).

Gate green (build / lint / test / self-audit PASS / A / 0).

## [3.14.2] - 2026-06-08

### Fixed — VG964 false positives on App Router route segments (442 rules / 37 tools)
- **VG964 (Server-Only Module Missing) no longer fires on App Router route-segment files** — `page` / `layout` / `route` / `template` / `loading` / `error` / etc. under `app/` (without `"use client"`). These are React Server Components that Next renders as route entrypoints; they are never imported into a client bundle, so they're server-only by default and don't need the `server-only` package. The rule still targets shared modules that could be imported client-side (and Pages Router files, which do ship to the client).
- Found by a corpus FP audit. Validated via a clean old-vs-new diff: **VG964 14 → 5, all 9 removed are genuine App Router route segments** (e.g. payload preview routes, plane `layout.tsx`, unkey settings pages), **0 true positives lost**, 0 drift in any other rule. 4 tests. No rule or tool changes (442 / 37).

Gate green (build / lint / test / self-audit PASS / A / 0).

## [3.14.1] - 2026-06-08

### Fixed — release pipeline resilience (442 rules / 37 tools)
- The v3.14.0 npm publish succeeded but the MCP-registry step hit a transient **504 Gateway Time-out** from registry.modelcontextprotocol.io, leaving the registry one version behind. This patch re-publishes to bring npm + the MCP registry back in sync.
- **Hardened `publish.yml`:** the npm publish step is now idempotent (skips if the version already exists), so a transient MCP-registry outage can be retried via `gh run rerun --failed` without failing on a duplicate npm publish. No rule, tool, or behavior changes (442 / 37).

Gate green (build / lint / test / self-audit PASS / A / 0).

## [3.14.0] - 2026-06-08

### Added — intel maintenance: Vite / launch-editor dev-server RCE (441 → 442 rules / 37 tools)
- **VG1088** — vite < 5.4.9 (and the `launch-editor` < 2.9.0 it bundles) dev-server command injection on Windows (CVE-2024-52011 / GHSA-c27g-q93r-2cwf). Surfaced by `npm run intel` as the one remaining mainstream-stack gap; drafted via the S3-1 scaffold pipeline.
- **0-FP semver:** exact/`=` pins only (a caret/tilde resolves to the fixed line). Validated on the corpus: **1 true positive** (dub pins `"vite": "5.2.9"`), **0 false positives**. 8 new version-range tests.
- Counts updated everywhere (consistency guard enforces 442); CVE-rule count 70 → 71.

Gate green (build / lint / test / self-audit PASS / A / 0).

## [3.13.0] - 2026-06-07

### Added — S3-3: PR-native, author-independent review (441 rules / 37 tools)
- **`guardvibe ci github --pr`** generates a `.github/workflows/guardvibe-pr-review.yml` that, on every pull request, runs a **diff-aware** scan (only the issues the PR newly introduced) and posts them as **inline review comments** on the exact file + line — the moat made visible where AI-written code lands: whole-repo aware, independent of the author, in the loop.
- Uses `actions/github-script` to create the PR review (no extra runtime dependency), with `pull-requests: write` and a graceful fallback to a summary comment if inline review can't be posted. Pinned + auto-upgraded like the existing scan workflow.
- Completes S3-1 autonomous/prioritized intel, S3-2 proof-carrying fixes, S3-3 PR-native review. New exported `buildGithubPrReviewWorkflow`; 6 tests. No rule or tool changes (441 / 37).

Gate green (build / lint / test / self-audit PASS / A / 0).

## [3.12.0] - 2026-06-07

### Added — S3-2: proof-carrying fixes (441 rules / 37 tools)
- **`secure_this` now returns a `proofTest`** when it applies fixes — a runnable regression test that proves the resolved findings stay fixed, using GuardVibe's deterministic scan as the oracle: it **fails on the vulnerable code and passes on the fixed code**. It's an honest scan-based proof (not an exploit test), and a real CI regression guard: drop it in the suite and the build breaks if the vuln is reintroduced.
- **CLI:** `guardvibe secure-this <file>` shows the proof test in markdown; `--emit-proof [path]` writes it (default `<file>.guardvibe.test.ts`). **MCP:** the `secure_this` result carries `proofTest` so agents can drop it into the project.
- Generated only when fixes were applied (nothing to prove for already-clean or non-auto-fixable code). New `node:test`-based template; 4 new tests. No rule or tool changes (441 / 37).

Gate green (build / lint / test / self-audit PASS / A / 0).

## [3.11.0] - 2026-06-07

### Changed — S3-1 (cont.): reachability-weighted dependency prioritization (441 rules / 37 tools)
- The audit's dependency section now **prioritizes** findings: severity first, then **imported (reachable) packages ahead of unused ones** within the same tier — so the agent fixes what its code actually calls into first. Severity is never altered (an unreachable dep can still be exploitable), so no false negatives are introduced.
- Each dependency `SectionFinding` now carries a structured `reachable` field (agent-consumable), in addition to the existing in-description annotation and the section's "N of M directly imported" count.
- New exported pure helper `sortDepFindings` (severity-rank + reachable-first), unit-tested. No rule or tool changes (441 / 37). Completes S3-1.

Gate green (build / lint / test / self-audit PASS / A / 0).

## [3.10.0] - 2026-06-07

### Added — S3-1: autonomous, prioritized threat intel (441 rules / 37 tools)
- **`npm run intel --scaffold`** now drafts a review-ready `cve-versions.ts` rule object **and** a version-range test stub for each uncovered advisory — turning "here's a gap" into "here's a rule + test to review." Drafts are printed only; nothing is auto-committed (the standing rule: never auto-commit untested rules).
- **CISA KEV prioritization:** the intel gap report cross-references the CISA Known-Exploited-Vulnerabilities catalog and surfaces actively-exploited CVEs first (🔥 marker), so what's being exploited in the wild — past your model's training cutoff — rises to the top. Degrades gracefully if the catalog is unreachable.
- New tested module `src/lib/cve-scaffold.ts`: `versionRangeRegex(introduced, fixed)` generalizes the hand-rolled 0-FP semver→regex work (single version / patch-range / minor-range / from-zero), and `scaffoldCveRule` emits the rule + test. Exact/`=` pins by default (a caret/tilde that resolves to the fix is left for the reviewer). The intel report (and `--json`) now also carries each gap's package + affected/fixed range + `kev` flag.
- No rule or tool changes (441 / 37) — this drafts rules; humans + the gate still decide.

Gate green (build / lint / test / self-audit PASS / A / 0).

## [3.9.0] - 2026-06-07

### Changed — diff-aware is now the default across every gating surface (441 rules / 37 tools)
- FAZ 2a made `guardvibe diff` diff-aware; this extends it to the surfaces that actually gate commits and PRs:
- **Pre-commit (`scan_staged` / `guardvibe-scan`)** now reports only findings on **newly-staged lines** by default — the hook blocks what you just wrote, not pre-existing debt in a file you touched. Opt out with `--all-lines` (CLI) or `diff_aware:false` (MCP).
- **`scan_changed_files` (MCP)** now reports only findings on **newly-added lines** vs the base by default (`diff_aware:false` for whole changed files).
- **Transparent, never silent:** both report how many pre-existing findings on unchanged lines were hidden (`preExistingHidden`; a note in the pre-commit markdown). Reuses the FAZ 2a git-free hunk parser and `getAddedLinesStaged`/`getAddedLinesForDiff`. Verified end-to-end in a temp repo. No rule or tool changes (441 / 37).

Gate green (build / lint / test / self-audit PASS / A / 0).

## [3.8.0] - 2026-06-07

### Fixed — auth-coverage no longer crashes on (and now understands) Clerk/Next.js middleware (441 rules / 37 tools)
- **Crash fix:** the Next.js/Clerk catch-all `config.matcher` contains `]` inside character classes (e.g. `[^?]`), which truncated the old matcher parser and then made `matcherToRegex` throw "Unterminated character class" — so `auth_coverage` errored out on essentially every Clerk app. The matcher array is now parsed string-aware (brackets/commas/escapes inside a pattern are preserved) and matcher-to-regex never throws (it tries path-style and regex-style forms, skipping any it can't compile).
- **Precision:** when the middleware uses Clerk's `createRouteMatcher([...])`, those patterns are used as the precise protected-route set (a sensitive route outside the list is correctly still reported unprotected) instead of the broad `config.matcher` run-scope.
- **Fewer false negatives:** a recognizably non-auth middleware (next-intl / i18n / analytics) with a catch-all matcher no longer marks routes as protected. Default remains lenient for everything else, so custom auth middleware still counts.
- New exported `parseProtectedRouteMatchers`; verified on the corpus (5 real middleware files, 0 crashes). No rule or tool changes (441 / 37).

Gate green (build / lint / test / self-audit PASS / A / 0).

## [3.7.0] - 2026-06-07

### Added — 3 fresh CVE rules from daily intel (438 → 441 rules / 37 tools)
- The freshness moat in action — June 2026 advisories (past typical model training cutoffs) for mainstream stack libraries, surfaced via `npm run intel`:
- **VG1085** — DOMPurify XSS via `<selectedcontent>` re-clone (CVE-2026-47423). Only `dompurify` 3.4.4 is affected; 3.4.5 fixes it.
- **VG1086** — React Router 7 multi-CVE cluster (CVE-2026-33245 RSC `javascript:` XSS, CVE-2026-42211 turbo-stream deserialization → unauth RCE, CVE-2026-42342 + CVE-2026-34077 DoS): `react-router` 7.0.0–7.14.x (fixed 7.15.0) and `@remix-run/server-runtime` 2.10.0–2.17.4 (fixed 2.17.5).
- **VG1087** — Better Auth device-authorization approval bypass (CVE-2026-45337): `better-auth` 1.6.0–1.6.10 (fixed 1.6.11).
- **0-FP semver:** patterns only match the genuinely-vulnerable pins — a caret/tilde range that resolves to the fixed patch is NOT flagged (DOMPurify/Better Auth exact-only; React Router exact/tilde, not caret). Validated against the corpus: **0 false positives** across all `package.json` files. 22 new version-range unit tests.
- Counts updated everywhere (consistency guard enforces 441); CVE-rule count 67 → 70.

Gate green (build / lint / test / self-audit PASS / A / 0).

## [3.6.0] - 2026-06-07

### Fixed — VG120 SSRF false-positive narrowing (sustain 0-FP) (438 rules / 37 tools)
- **VG120 (SSRF) no longer fires on URLs that are provably not request-controlled.** The regex flags `fetch(variable)` for any bare identifier; it now skips when the URL variable is assigned from a **literal `https://` constant** or **`process.env`** (including an env default parameter, e.g. `webhook = process.env.SOLUTIONS_WEBHOOK`), and skips **minified bundles**. `new URL(...)` is deliberately NOT treated as safe (it may wrap user input).
- **Validated against the corpus (clean old-vs-new diff): 1 false positive removed, 0 true positives lost, 0 new findings, 0 drift in any other rule.** Recall on genuinely user-controlled URLs is preserved (covered by tests).
- **Honest limitation:** URLs built from a constant *base variable* (`` `${apiBase}/path` ``) or returned from a helper still need real dataflow to classify safely, so they are intentionally left as-is for a future AST/dataflow engine rather than narrowed by regex (which would risk hiding a real SSRF). The precise signal for user-input→request flows already exists via the SSRF taint sink.
- No rule or tool changes (438 / 37).

Gate green (build / lint / test / self-audit PASS / A / 0).

## [3.5.0] - 2026-06-07

### Added — agent-native structured output (`guardvibe.agent.v1`) (438 rules / 37 tools)
- **New `agent` output format** that returns one stable, documented contract per finding so a coding agent can act on data instead of parsing prose: `{ id, name, severity, owasp, file, line, confidence, autoFixable, exactEdit, manualFix, verify }`.
- **`exactEdit`** is the structured line edit when the finding is auto-applicable (from `fix_code`); **`confidence`** is surfaced per finding; **`verify`** is a deterministic, runnable step (`guardvibe check … --format json`, expect the rule absent) so the agent can *prove* the fix landed.
- Exposed via CLI `guardvibe check <file> --format agent` and the MCP `scan_file` tool (`format: "agent"`). New module `src/tools/agent-output.ts` (`buildAgentReport`); deterministic, no new dependency.
- This unifies what was scattered across `fix_code`, `scan_file` and per-finding confidence into a single agent contract; complements `secure_this` (auto-apply loop) with a structured manual-fix path.
- No rule or tool changes (438 / 37).

Gate green (build / lint / test / self-audit PASS / A / 0).

## [3.4.0] - 2026-06-07

### Added — dependency reachability: is the vulnerable package actually imported? (438 rules / 37 tools)
- **The dependency scan now annotates each vulnerable package with reachability** — whether it is actually imported/required anywhere in your source. A flagged dependency you never import is far lower priority than one your code calls into; this turns the daily-CVE freshness signal into a *prioritized*, actionable one.
- **Annotate, never suppress:** findings are labeled `reachable: true/false` (and `[imported in source]` / `[not directly imported — likely unreachable]` in the audit), but nothing is dropped — a package can still be reached transitively or via dynamic/framework loading, so there are no new false negatives.
- New module `src/tools/reachability.ts`: `packageRoot` (specifier → installable name, scoped-package aware), `extractImportedPackages` (import/require/dynamic-import/re-export forms), `collectImportedPackages` (source-tree walk, node_modules excluded), `analyzeReachability`. Import-level (package granularity).
- Surfaced in `scan_dependencies` (per-package `reachable` + `reachabilityStatus`, summary `reachableVulnerable`) and the `audit` dependency section (`N of M directly imported in source`).
- No rule or tool changes (438 / 37).

Gate green (build / lint / test / self-audit PASS / A / 0).

## [3.3.0] - 2026-06-07

### Added — diff-aware scanning: block what you just wrote, not the backlog (438 rules / 37 tools)
- **`guardvibe diff [base]` is now diff-aware by default** — it reports only findings on lines the change actually **added**, instead of re-reporting pre-existing debt in every file you touched. This makes the gate actionable: it blocks the issues newly introduced vs the base, the ones an AI agent just wrote.
- **Transparent, never silent:** the report states the mode and how many pre-existing findings on unchanged lines were hidden (`preExistingHidden` in JSON; a note in markdown). `--all-lines` restores the whole-changed-file view.
- New module `src/tools/diff-aware.ts` — a pure, git-free unified-diff hunk parser (`addedLinesFromUnifiedDiff`) plus thin `git diff` wrappers (`getAddedLinesForDiff`, `getAddedLinesStaged`) and a `filterToAddedLines` helper. Unit-tested independent of git; works at any `--unified` context level; counts newly-added files as fully added; ignores deletions.
- No rule or tool changes (438 / 37).

Gate green (build / lint / test / self-audit PASS / A / 0).

## [3.2.0] - 2026-06-07

### Added — `secure_this`: close the loop from "warns" to "guarantees the fix landed" (438 rules / 37 tools)
- **New tool `secure_this`** (MCP + CLI `guardvibe secure-this <file>`). It scans a file, applies only the auto-fixes that **verifiably land**, and re-verifies — converting GuardVibe from a tool that *reports* findings into one that *guarantees the fix landed*.
- **Verify-and-rollback loop:** every candidate edit from `fix_code` is applied to a copy and re-scanned; the edit is kept only if it (1) strictly reduces the finding set and (2) introduces no new finding. Any edit that fails either check is rolled back. The loop repeats until no further verified fix is available.
- **Definition-of-done gate:** the result carries `definitionOfDone.passed` — the agent must pass it before claiming a task complete. `status` is `clean` / `secured` / `partial` / `no_autofix`; `applied[]` lists verified fixes, `remaining[]` lists findings that need a manual fix (with guidance).
- **Deterministic:** same code in → same code out (fixes applied in a fixed line/rule order; verified by the deterministic `analyzeFileSecurity`).
- **CLI:** `secure-this <file>` is dry-run by default (shows what would land + remaining manual work); `--write` applies only the verified fixes to disk; `--format json` for agents. Exit code gates a pre-commit hook / CI step (1 while real findings remain).
- Tool count 36 → 37. No rule changes (438).

Gate green (build / lint / test / self-audit PASS / A / 0).

## [3.1.42] - 2026-06-07

### Fixed — MCP registry description length (no rule-count change, 438 / 36)
- The MCP registry caps `server.json` `description` at 100 characters; the v3.1.41 moat one-liner exceeded it and the registry publish was rejected (npm publish succeeded). Shortened the `server.json` description to a 94-char moat line that keeps the `438 rules, 36 tools` substring. The full moat copy remains in the README, the npm `package.json` description, and the GitHub About.

## [3.1.41] - 2026-06-07

### Changed — positioning: lead with the durable moat (no rule-count change, 438 / 36)
- Surfaced the core value story across every user-facing surface: GuardVibe is the security layer an AI agent **structurally can't be** — (1) deterministic, (2) current past the model's training cutoff via daily GHSA/OSV/CISA KEV intel, (3) whole-repo aware, (4) independent of the code's author.
- **README** — new lead message + four-pillar bullets above the rule/tool counts, and a "Why a tool, when your AI is so good?" section.
- **package.json** / **server.json** descriptions — prepended the moat one-liner (rule/tool count substrings preserved).
- **`init` CLAUDE.md/cursorrules/GEMINI.md template** — added one line so the agent tells the user *why* GuardVibe catches what a single-file, training-cutoff-bound view can't.
- No engine, rule, or tool changes — counts unchanged (438 rules / 36 tools).

Gate green (build / lint / test / self-audit PASS / A / 0).

## [3.1.40] - 2026-06-07

### Added — recall: Mongoose direct mass-assignment (no rule-count change, 438 / 36)
- **VG953** now also flags request bodies passed *directly* as the update document to Mongoose writes — `findByIdAndUpdate(id, req.body)`, `findOneAndUpdate(q, req.body)`, `updateOne/updateMany/findOneAndReplace/replaceOne(q, req.body)` — not just the `{ ...req.body }` spread form. Explicit-field updates (`findByIdAndUpdate(id, { name, email })`) are not flagged. Zero new corpus hits (no false positives).

### Internal — test coverage
- Overall test coverage raised from ~90.6% to ~97% via 24 new offline, deterministic test files; the MCP server entry point (`src/index.ts`) is excluded from coverage (it is the stdio bootstrap, exercised via integration, not unit tests).

Gate green (build / lint / test / self-audit PASS / A / 0).

## [3.1.39] - 2026-06-07

### Added — SSRF taint detection + taint-engine precision (no rule-count change, 438 / 36)
- **SSRF taint sink** — user input flowing into the URL of an outbound request (fetch/axios/got/http.request) is now detected on the check path and in the audit. It is **host-position-aware**: only a tainted host is flagged, so a tainted path/query on a fixed host (`fetch(`${BASE}/api?${q}`)`), a tainted POST body, a same-origin relative URL, or a `new URL(path, base)` with a fixed base are NOT false-positived. Client components, test files, and SSRF-validated code are skipped. Validated against the corpus: 1 hit, a real SSRF, with zero false positives — far more precise than a plain `fetch(variable)` regex.
- **Minified/generated bundles are skipped for taint** (shared `looksMinified` heuristic), removing a false-positive class where mangled `e`/`t` parameters in bundles masquerade as taint sources.
- **Cross-file taint** now also detects command injection (`exec`/`execSync` via an imported helper), matching the per-file analyzer.
- The audit's secret section now skips test fixtures (matching the check path), so fake keys in `*.spec`/test files no longer surface as findings.

Gate green (build / lint / test / self-audit PASS / A / 0).

## [3.1.38] - 2026-06-07

### Fixed — false-positive precision, verified one rule at a time (no rule-count change, 438 / 36)
Each claimed false positive was checked against the actual code in the real-world corpus; only genuine FP classes were narrowed, with an old-vs-new diff confirming zero true-positive loss (14 FPs removed corpus-wide, 0 TP lost).
- **VG434** (Drizzle) retargeted from the *safe* `sql`${value}`` tag (which parameterizes interpolations) to the real injection vector — `sql.raw()` interpolated into an executed query. Renamed to "Drizzle sql.raw() Injection".
- **VG514** (Docker Compose secret) no longer fires when the value is an env-var reference (`${VAR}` / `$VAR`); hardcoded literals still fire.
- **VG001** (hardcoded credentials) skips kebab-case slug values under an uppercase-led enum/constant name (e.g. `UserMissingPassword = "missing-password"`) and values explicitly marked as mock/placeholder (e.g. `"MOCK_DAILY_API_KEY"`).
- **VG139** (TLS verification disabled) is skipped in test files and no longer matches a `skipVerify = false` substring; real `rejectUnauthorized: false` in production code still fires (the prior "FP" claim was wrong — those are real vulnerabilities).

Gate green (build / lint / test / self-audit PASS / A / 0).

## [3.1.37] - 2026-06-07

### Added — taint + secret scanning on the `check` path (no rule-count change, 438 / 36)
Until now only `audit` ran taint analysis and secret-pattern scanning; the everyday `check` / `scan <file>` commands, the MCP `check_code` / `scan_file` / `scan_changed_files` tools, the `diff` path and the pre-commit hook ran regex rules only. They now share one combined analyzer, so two-step variable-indirection flows and hardcoded secrets are caught before code is committed:
- **Two-step taint** — a query, file path or shell command assembled into a variable before reaching the sink (path traversal, SQL/code injection, XSS) is now reported on the check path, not just inline patterns.
- **Command-injection taint sink** — `exec()` / `execSync()` fed tainted input is now a sink (the lookbehind excludes method calls like `regex.exec()` / `db.execSync()`). Validated against the corpus: 2 hits, both real RCE, zero hits on 9 production repos.
- **Hardcoded secrets** — PEM private keys, cloud keys and tokens are flagged on the check path even when the variable name is innocuous.

### Fixed — taint precision (improves both `check` and `audit`)
- **Open redirect** no longer fires on same-origin root-relative targets (`redirect("/path")`, `` redirect(`/${slug}/settings`) ``); external (`https://…`) and protocol-relative (`//host`) targets are still flagged.
- Taint and secrets are skipped on minified/vendor bundles (`.min.js` and long-line content), matching the audit, and secret patterns are skipped in test fixtures that carry fake keys by design.

Gate green (build / lint / test / self-audit PASS / A / 0).

## [3.1.36] - 2026-06-07

### Added — high-value recall rules (436 → 438, 36 tools)
- **VG1083** JWT verification bypass — flags `jwt.decode()` of a request-supplied token used without a real signature check, and `jwt.verify(..., { algorithms: ['none'] })` (algorithm-confusion / signature stripping). The decode branch is suppressed when the same file also verifies the token (decode-then-verify is legitimate).
- **VG1084** DOM XSS via jQuery HTML insertion — `.html()/.append()/.prepend()/.after()/.before()/.replaceWith()` with user-controlled or concatenated/interpolated content (skips `.text()` and static literals).

Both validated against the real-world corpus: zero false positives (the one borderline juice-shop `jwt.decode`-then-`verify` hit is correctly suppressed). The ReDoS guard now re-measures any over-budget pattern and uses the minimum across runs, so CPU/GC load spikes can no longer cause a flaky failure while genuine backtracking (consistently slow) is still caught.

## [3.1.35] - 2026-06-07

### Fixed — false-positive precision on real production apps (no rule-count change, 436 / 36)
Surfaced by the precision half of the quality sweep; each narrowing was verified against the cited code and confirmed (via an old-vs-new diff over the corpus) to remove only false positives, with zero true-positive loss.
- **VG123 / VG010** no longer flag a parameterized IN-clause built from placeholder generation (`id IN (${ids.map(() => '?').join(',')})` with values passed as the params array).
- **VG137** (debug endpoint) no longer fires on build/test config files (`vite.config`, `jest-e2e`, `playwright.config`, `vitest`, etc.) where a `/test` path string sits near `process.env`.
- **VG1005** (Supabase `.or()` filter injection) now requires actual Supabase usage in the file, ending the collision with Zod's `.or()` schema combinator.
- **VG968** (cron `CRON_SECRET`) recognizes Vercel/QStash signature verification (`verifyVercelSignature`, `verifyQstashSignature`, `Receiver`) as valid cron auth.
- **VG951** (BOLA) recognizes tenant compound-where ownership (`where: { id, projectId | workspaceId | teamId }`).
- **VG601** (Stripe webhook) recognizes non-Stripe signature verification (QStash/Vercel/generic `verifySignature`).

Self-audit PASS / A / 0, gate green.

## [3.1.34] - 2026-06-07

### Added — recall (false-negative) improvements (433 → 436 rules, 36 tools)
Surfaced by a recall battery of canonical vulnerable snippets; each gap was reproduced, fixed, and given positive + negative tests. A ReDoS regression guard for all rule patterns (`tests/meta/redos.test.ts`) was added and caught a polynomial backtrack in one of these very changes before release.
- **VG010** now catches the most common concat-SQLi style where the SQL string embeds a quote to wrap the value (`"... name = '" + name + "'"`), and Sequelize `literal()` raw fragments.
- **VG014** extended to `vm.runInNewContext`/`runInContext`/`runInThisContext`/`compileFunction` and `new vm.Script`.
- **VG070** extended to `unserialize()` (node-serialize), funcster, cryo.
- **VG103** extended to user-controlled bracket assignment (`obj[req.body.key] = …`) and lodash `_.set`/`objectPath.set`.
- **VG102** extended to `res.sendFile`/`res.download` path traversal.
- **VG409** extended to open redirect via `res.setHeader("Location", userInput)`.
- **VG1080** (new) DOM XSS via `document.write()`/`writeln()` with user input.
- **VG1081** (new) insecure block cipher mode — AES/DES ECB and the deprecated `crypto.createCipher`.
- **VG1082** (new) server-side template injection — `Handlebars.compile`/`ejs.render`/`pug`/`nunjucks`/lodash `_.template` on user-controlled template source.

Self-audit PASS / A / 0, gate green, determinism preserved across the corpus.

## [3.1.33] - 2026-06-07

### Fixed — false-positive precision (no rule-count change, stays 433 / 36)
Surfaced by an end-to-end accuracy sweep across the labeled fixture set and the real-world corpus; each change has positive + negative tests and was cross-checked against an uncapped before/after diff (removal-only, zero real findings lost).
- **Engine:** multi-line `/* */` block comments are now stripped before matching (string-aware, scoped to C-style languages) so rules no longer fire on commented-out code; YAML/Python/shell/Dockerfile (which use `#`) are unaffected.
- **VG060** no longer flags MD5/SHA-1 used for file/build-artifact checksums (keeps real password-hashing).
- **VG1002** only flags query operators whose value is attacker-controlled (a static `{ $ne: true }` literal is skipped; `$where` built from a variable/concat/interpolation still fires).
- **VG123 / VG010 / taint** skip queries that are parameterized (`bind`/`replacements`/`$1`/`:name`) and whose only interpolation is a hash/encode helper.
- **VG951** recognizes ownership fields (`author`, `email`, `accountId`, …) in the where-clause.
- **VG138** ignores confirm-password (`password === cpassword`) and emptiness checks.
- **VG001** ignores UI/error-message string variables; **VG148**/**VG424** skip test (`.spec`) files.
- **VG013** renamed to "ORM/NoSQL query injection risk" with stack-aware remediation (Sequelize/TypeORM operator injection, not Mongo-only).

Tests 1820 → 1848. Self-audit PASS / A / 0. Determinism unchanged across the corpus.

## [3.1.32] - 2026-06-06

### Added — 4 new CVE rules (429 → 433), sourced via `npm run intel`
First rules added through the new intel-gap workflow: the daily check surfaced these as uncovered HIGH/CRITICAL npm advisories, each was written + tested + passed `npm run gate`.
- **VG1076** vitest < 4.1.0 — UI/API server arbitrary file read & execute (CVE-2026-47429, GHSA-5xrq-8626-4rwp, critical)
- **VG1077** @vitest/browser 4.0.17–4.1.5 + 5.0.0-beta.0→beta.2 — inline-script XSS via unsanitized `otelCarrier` query param (CVE-2026-47428, GHSA-2h32-95rg-cppp, critical)
- **VG1078** liquidjs < 10.26.0 — remote code execution via attacker-influenced templates (CVE-2026-45618, GHSA-gf2q-c269-pqgc, critical)
- **VG1079** tinymce < 5.11.1 / 6.0.0→7.9.2 / 8.0.0→8.5.0 — stored/DOM XSS cluster incl. media-plugin `data-mce-object` injection (CVE-2026-47759/47760/47761/47762, high)

CVE-version intelligence count 63 → 67. Tests +24. Self-audit PASS A 100.

## [3.1.31] - 2026-06-06

### Added — daily intel-gap triage
- **`npm run intel`** (`scripts/intel-check.mjs`) — pulls recently-published reviewed npm advisories from the GitHub Advisory Database and cross-references each against GuardVibe's existing coverage (every CVE id, GHSA id, and package name in `src/data/rules/`). Reports HIGH/CRITICAL advisories not yet covered — the candidate list for new rules. Flags: `--since <days>`, `--json`. Read-only; never writes rules or commits.
- **Daily scheduled workflow** (`.github/workflows/intel.yml`) — runs the gap check every morning and posts the report to the Actions step summary (no issue spam, injection-safe, `contents: read` only). The deliberate safe replacement for the old auto-update routine that committed untested rules: discovery is automated, but new rules are still written by a human and must pass `npm run gate` before release.

## [3.1.30] - 2026-06-06

### Added — release-integrity foundation
- **Metadata consistency guard** (`tests/meta/consistency.test.ts`) — makes the actual `builtinRules.length` the single source of truth and fails CI if any public surface (package.json, README, server.json, CLAUDE.md) advertises a different rule count, if tool-count strings diverge, if rule ids are not unique, if CHANGELOG lacks the current version, or if server.json and package.json versions drift apart. Ends the recurring count-drift (390 → 406 → 422 → 429 each previously needed a manual multi-file fix).
- **Release gate** (`npm run gate`, `scripts/release-gate.mjs`) — one command that runs build → lint → full test suite (incl. the consistency guard) → self-audit, and refuses to pass unless GuardVibe scans itself clean (PASS / A / 0). Run before every tag/release.
- **CI dogfood step** — `ci.yml` now runs `guardvibe audit . --fail-on high` so every PR must keep the project self-clean, not just green on tests.

## [3.1.29] - 2026-06-06

### Fixed — deep_scan (LLM) quality
- **Determinism**: deep_scan now calls the LLM with `temperature: 0`. The same code previously produced different findings across identical runs (e.g. 0 findings one call, 3 the next); it now returns stable results (verified: 3 identical runs on the same input).
- **Precision**: the prompt now enforces "precision over recall" — only report vulnerabilities present in the code shown, never speculate about code that isn't shown (imported middleware/helpers/DB layer), and never emit generic hardening suggestions (add rate limiting, shorten token lifetime) unless their absence is a concrete exploitable flaw. Correctly-handled concerns (ownership filter, validated input, parameterized query) are not flagged. A clean, auth-guarded, ownership-checked endpoint that previously drew 3 speculative findings now returns 0 while real IDOR/business-logic flaws are still caught.

### Validation
- Live before/after against the Anthropic API (Haiku): determinism 0/3-variance → identical-across-3-runs; clean-code false positives 3 → 0; real semantic vulns (IDOR, business-logic price tampering, TOCTOU race, auth-bypass) still detected
- 1 new prompt-builder unit test; full suite 1788 → 1789, self-audit PASS A 100

## [3.1.28] - 2026-06-06

### Fixed
- **VG010 now catches two-step SQL injection** — queries assembled into a variable (or returned) before reaching the DB sink. Previously only inline `db.query("..." + userInput)` / `db.query(`...${userInput}`)` fired; the classic login-bypass shape `const sql = "SELECT ... WHERE u='" + name + "'"; db.get(sql)` slipped through both the regex rules and the taint analyzer. The pattern requires a real DML statement (DML keyword at string start + structural keyword `FROM`/`INTO`/`SET`/`WHERE`/`VALUES`) built via concatenation or template interpolation, so natural-language strings that merely mention SQL (e.g. LLM prompts) are not flagged.

### Validation
- Surfaced by a labeled ground-truth benchmark (gt-sqli now detects 3/3 expected SQLi, up from 2/3)
- Cross-baseline across 11 real-world repos: 8 unchanged (no false-positive explosion), dvna +1 / payload +3 / unkey +7 — all genuine raw-SQL-construction sites (`sql.raw(`…${where}…`)`, ClickHouse builders, user-input login query). An LLM-prompt false-positive class found mid-validation was eliminated by requiring the DML keyword at string start
- 7 new unit tests (4 positive var-built shapes, 3 false-positive guards); full suite 1781 → 1788, self-audit PASS A 100, no ReDoS

## [3.1.27] - 2026-06-06

### Fixed
- **`audit --format sarif` now emits real SARIF v2.1.0** (was silently falling back to a markdown report). The audit SARIF covers all six sections — code, secrets, dependencies, config, taint, auth-coverage — so it is strictly richer than `scan --format sarif` (code-only). `audit --format sarif` now implies `--full` so CI gets every finding with no silent truncation; each result carries its originating section + severity in `properties`, and run-level `properties` carry verdict / score / grade / resultHash
- **`init claude` hook is now version-pinned** (was `guardvibe@latest`). The PostToolUse hook command now pins to the same version as the MCP server, restoring the determinism guarantee; re-running `init` also rewrites a stale `@latest` (or older-pinned) hook to the current version
- **Malformed `.guardviberc` no longer fails silently.** A `.guardviberc` that is not valid JSON now prints a warning to **stderr** (stdout stays clean for MCP JSON-RPC and machine formats) telling the user their `rules.disable` / `authExceptions` / `scan.exclude` are NOT being applied — previously the parse error was swallowed and defaults were used with no signal

### Notes
- Surfaced by a fresh-user end-to-end simulation (CLI commands, MCP tools, host inits, output formats, edge cases, real-world dogfood). Self-audit PASS A 100; dogfood result hashes unchanged (dvna 58, juice-shop 199, nodejs-goof 295)

## [3.1.26] - 2026-06-06

### Added — 5 new rules (424 → 429)
- **VG1071** axios proxy-auth credential leak on cross-origin redirect. Flags axios client pins on vulnerable ranges where `proxy.auth` Basic credentials are forwarded to the redirect target host; fix advises pinning via `overrides`/`resolutions` to the patched line and stripping `Proxy-Authorization` on host change via a request interceptor
- **VG1072** hono `setCookie` attribute injection / cookie smuggling. Detects untrusted input flowing into `setCookie(c, name, value, …)` without sanitization of CR / LF / `;` bytes — enables Set-Cookie header injection and downstream cookie smuggling on the same response
- **VG1073** drizzle `sql.raw()` user-input interpolation. Flags `sql.raw(`…${userInput}…`)` and `db.execute(sql.raw(…))` patterns that splice request data into raw SQL — bypasses drizzle's parameterized-query safety net. Fix advises switching to the `sql`…${userInput}`` tagged-template form which parameterizes the binding
- **VG1074** Miasma supply-chain IOC — `@redhat-cloud-services/*` namespace compromise (RHSB-2026-006). Pins the maintainer-account-takeover wave that shipped credential-exfil postinstall scripts under the Red Hat scope; fix advises pinning to pre-compromise versions via `overrides` and rotating any npm/CI tokens reachable from `npm install`
- **VG1075** Session messenger exfil endpoint IOC (`filev2.getsession.org`). Detects callsites and stringified URLs that point at the Session-relay endpoint used by the Miasma wave (and other recent supply-chain payloads) to POST exfiltrated `process.env` + `~/.npmrc` content to attacker infrastructure

### Changed
- `overrides` bumped: `hono` → `^4.12.21` (covers VG1042 + VG1072 patched line)
- CLI `rulesApplied` default 424 → 429 (src/index.ts + src/tools/full-audit.ts)
- `server.json` (MCP registry metadata) refreshed: 390 → 429 rules, version 3.1.22 → 3.1.26
- README updated end-to-end: hero count 422 → 429, CVE-version intelligence 60 → 63, new threat-intel bullet for VG1069 → VG1075, supply-chain section calls out VG1069 / VG1070 / VG1074 / VG1075

### Self-audit
- `npx guardvibe audit` after `npm audit fix` → PASS A 100 (0 findings, 0 advisories)

## [3.1.25] - 2026-05-16

### Added — 2 new rules (422 → 424)
- **VG1069** node-ipc malicious versions detection (CVE-2022-23812 / peacenotwar). Flags `node-ipc` pins on 9.2.2, 10.1.1–10.1.3, and the entire 11.x line — these versions ship maintainer-authored sabotage payloads (file overwrite on RU/BY-geolocated hosts and propaganda-file drops to `~/Desktop`). Fix advises pinning via `overrides`/`resolutions` to 12.0.0+ and treating any install host as compromised
- **VG1070** CI npm install/ci without supply-chain hardening flag. Fires on `.github/workflows/*.yml` (or any YAML CI file) that calls `npm ci`, `npm install`, or `npm i` without `--expect-provenance` (npm 10.2+) or `--ignore-scripts`. Mitigates lifecycle-script execution from typosquatted or compromised packages — the same path the 2026 @tanstack Mini Shai-Hulud wave used to reach CI secrets

### Changed
- Dogfood: GuardVibe's own `.github/workflows/ci.yml` and `publish.yml` now run `npm ci --ignore-scripts` (was plain `npm ci`)
- CLI `rulesApplied` default 422 → 424 (src/index.ts + src/tools/full-audit.ts)
- package.json description refreshed: 422 → 424 rules, 60 → 61 CVE rules, mentions VG1070 supply-chain hardening

### Skipped from the 2026-05-16 briefing (already covered)
- P1 Next.js 15.5.18 / 16.2.6 upgrade → VG1047 (May 2026 cluster) already detects 12.2.0–15.5.17 and 16.0.0–16.2.5
- P1 @tanstack/* compromised versions → VG1056 already detects the May 2026 Mini Shai-Hulud wave
- P2 MCP Tool Poisoning kural seti → VG1068 already implements the OWASP MCP Top 10 tool-description prompt-injection markers
- P3 EU AI Act August 2026 → handled by existing compliance_report module via `EUAIACT:Art14` / `EUAIACT:Art15` mappings; no new rule

## [3.1.24] - 2026-05-14

### Changed — docs / metadata refresh
- README "Why GuardVibe", "New in v3.1.x", "How GuardVibe Compares", and "What GuardVibe Scans" sections rewritten to reflect the v3.1.23 rule additions (22 new VG1047-VG1068 rules); rule count updated 390 → **422**; AI/LLM rule count updated to 68; CVE-version intelligence section expanded from 23 CVEs to 60 with grouped listings (Frameworks / Auth / ORMs / AI ecosystem / HTTP & parsing / Tools & supply chain)
- New OWASP MCP Top 10 callout for VG1068 (tool description prompt-injection markers) and VG1063 (model-controlled `dangerouslyDisableSandbox` flag)
- Database & ORM section now references Drizzle (CVE-2026-39356), MikroORM (CVE-2026-44680), Kysely (CVE-2026-44635)
- Supply chain section adds `@tanstack/*` Mini Shai-Hulud and `@wdio/browserstack-service` command injection
- package.json `description` rewritten with concrete CVE coverage anchors (was generic marketing copy claiming "406 rules")
- CLI `rulesApplied` default constant corrected 406 → 422 across `src/index.ts` and `src/tools/full-audit.ts`

## [3.1.23] - 2026-05-14

### Added — 20 new CVE/advisory rules (390 → 406)

- VG1047 Next.js May 2026 cluster — middleware bypass, SSRF, DoS, RSC issues (CVE-2026-44573 / 44574 / 44575 / 44578 / 44579 / 45109 + Server-Components DoS)
- VG1048 react-server-dom-* React Server Components DoS (CVE-2026-23870)
- VG1049 MikroORM SQL injection via runtime identifiers (CVE-2026-44680)
- VG1050 angular-expressions filter RCE (CVE-2026-44643)
- VG1051 @babel/plugin-transform-modules-systemjs arbitrary code generation (CVE-2026-44728)
- VG1052 OpenTelemetry Prometheus exporter process crash (CVE-2026-44902)
- VG1053 Drizzle ORM SQL identifier injection (CVE-2026-39356)
- VG1054 Vercel AI SDK file-type whitelist bypass (CVE-2025-48985)
- VG1055 Clerk clerkFrontendApiProxy SSRF — secret-key leak (CVE-2026-34076)
- VG1056 @tanstack/* mass-malware supply chain (Mini Shai-Hulud, May 2026)
- VG1057 Kysely JSON-path traversal injection (CVE-2026-44635)
- VG1058 @nyariv/sandboxjs sandbox escape via Function.caller (CVE-2026-43898)
- VG1059 @vitejs/plugin-rsc RSC DoS via bundled react-server-dom-webpack
- VG1060 @wdio/browserstack-service command injection via git branch names (CVE-2026-25244)
- VG1061 OpenClaude sandbox bypass via model-controlled dangerouslyDisableSandbox (CVE-2026-42074)
- VG1062 protobuf.js multi-CVE cluster (CVE-2026-44289 / 44290 / 44291 / 44293 / 44295 / 42290)
- VG1063 AI agent sandbox-disable flag detection (dangerouslyDisableSandbox: true code pattern)
- VG1064 Strapi content-type-builder SQL injection (CVE-2026-22599)
- VG1065 LangSmith SDK untrusted prompt-manifest deserialization (CVE-2026-45134)
- VG1066 systeminformation Linux command injection via NetworkManager profile (CVE-2026-44724)
- VG1067 tRPC experimental_nextAppDirCaller prototype pollution (CVE-2025-68130 / GHSA-43p4-m455-4f4j)
- VG1068 MCP / AI tool description prompt-injection markers (OWASP MCP Top 10 alignment)

### Changed
- VG1043 (Hono pre-4.12.18 cluster) description extended to acknowledge CVE-2026-29045 (serveStatic arbitrary file access) and CVE-2026-27700 (AWS Lambda ALB IP-spoofing auth bypass); version pattern already covered both
- CLI `rulesApplied` default constant bumped 390 → 406 (src/index.ts, src/tools/full-audit.ts)
- package description updated to reflect 406 rules

### Fixed — self-audit dependency hygiene
- Pinned transitive `hono` (^4.12.18), `fast-uri` (^3.1.2), `ip-address` (^10.2.0) via `package.json` overrides so the SDK chain picks up patched releases (8 GHSA dep advisories cleared)
- `.guardviberc` now excludes `package-lock.json` from regex code scan — VG1038 / VG1043 fire on peer-dep range strings inside the lockfile (e.g. `"hono": "^4.11.4"`) where the caret range already permits the patched version; the rule fires correctly on `package.json` declarations
- Self-audit returns to PASS / A / 100 (was WARN / C / 63 with 10 transitive findings since v3.1.22)

## [3.0.26] - 2026-04-25

### Fixed
- `init claude` now writes `.mcp.json` (Claude Code v2.x project-scope filename) instead of `.claude.json` — fixes silent install failure where MCP server was never loaded
- VG964 (server-only missing) now requires Next.js context (`from 'next/...'` or `require('next/...')`) — no longer fires on plain CommonJS Node files
- VG138 (plaintext password compare) no longer matches `typeof password !== 'string'` type guards
- VG148 (login brute-force) now detects rate-limit middleware passed as positional argument before bcrypt.compare
- VG061 (JWT no expiry) now correctly recognizes `expiresIn` anywhere in the `jwt.sign` argument list
- VG030 (missing rate limit) no longer fires when route declaration includes a `*Limiter`, `*Throttle`, `*RateLimit`, `*Brute`, or `*SlowDown` middleware

## [2.7.1] - 2026-04-04

### Fixed
- `--output` flag without value no longer creates a file named "true" — now errors with clear message
- `--fail-on` default standardized to "critical" across all CLI commands (was inconsistently "high" in `guardvibe-scan`)
- `--format` with invalid value (e.g., "yaml") now errors explicitly instead of silently falling back to markdown
- `--output` with nested path (e.g., `--output reports/deep/out.json`) now auto-creates parent directories
- CLI error messages now consistently use `[ERR]` prefix across all commands

### Changed
- Secret redaction expanded from 3 to 13 patterns — now covers AWS keys, GitHub tokens, Stripe keys, Google API keys, Slack tokens, SendGrid keys, private key headers, and DATABASE_URL
- `guardvibe-init` binary entry removed as part of early CLI surface cleanup. Use `guardvibe init` going forward. This simplifies the public CLI before wider adoption.

### Added
- 21 new stabilization tests covering all v2.7.1 fixes

## [2.7.0] - 2026-04-04

### Added
- `npx guardvibe doctor` CLI command with `--scope`, `--format`, `--output`, `--fail-on` flags
- CLI modular decomposition: `src/cli/` with args, init, hook, ci, scan, doctor, remediation modules
- Host-specific remediation: findings now include platform-tailored fix steps for Claude, Cursor, VS Code, Gemini, Windsurf, Shell, and .env files
- 13 new doctor CLI tests

## [2.6.0] - 2026-04-04

### Added
- Host security: `guardvibe_doctor` unified host hardening scanner
- `audit_mcp_config` — MCP configuration scanner (CVE-2025-59536 hook injection)
- `scan_host_config` — environment scanner (CVE-2026-21852 base URL hijack)
- Four-axis finding model: severity, trustState, verdict, confidence
- 14 new AI host security rules (VG880-VG895)
- Secret redaction in all output paths
- `.guardviberc` allowlist support for trusted servers, base URLs, registries

## [2.5.0] - 2026-04-04

### Added
- Cross-file taint analysis — tracks tainted data flowing across module boundaries (`analyze_cross_file_dataflow` tool)
- Import/export resolution, module graph building, and cross-file taint propagation
- Detects SQL injection, XSS, open redirect, code injection, and path traversal across files

## [2.4.5] - 2026-04-04

### Added
- Official MCP Registry support (`mcpName` in package.json, `server.json`)

## [2.4.4] - 2026-04-04

### Added
- Code coverage reporting with c8 (`npm run test:coverage`)
- Codecov integration in CI pipeline with coverage badge
- 89% line coverage across codebase

## [2.4.3] - 2026-04-04

### Added
- ESLint with typescript-eslint for static analysis (eslint.config.js)
- `npm run lint` script for code quality checks
- `npm audit` step in CI/CD pipelines
- Dependabot configuration for automated dependency updates
- `.gitattributes` for consistent line endings
- `main` field in package.json for maximum compatibility
- `funding` field in package.json

### Changed
- CI workflow now runs lint and security audit before tests
- Publish workflow now runs lint and security audit before publish
- Cleaned up unused imports and variables across codebase

## [2.4.1] - 2026-04-04

### Added
- VG910: Hono SSE injection detection via `streamSSE()` (CVE-2026-29085)
- VG911: Kubernetes Secret hardcoded value detection
- VG912: MongoDB NoSQL injection via query operators

## [2.4.0] - 2026-04-04

### Added
- Buddy format (`--format buddy`) — compact ASCII character with mood-based security feedback
- 5 face expressions based on security grade (A through F)
- Grade-aware contextual message pool

### Changed
- Claude Code hook now uses buddy format by default for real-time visual feedback

## [2.3.9] - 2026-04-03

### Added
- 6 new supply chain rules (VG860-868)
- Yarn and pnpm lockfile support
- Advanced typosquat detection

## [2.3.8] - 2026-04-03

### Changed
- Capitalize extension name to GuardVibe in Gemini CLI gallery

## [2.3.7] - 2026-04-02

### Added
- Gemini CLI extensions gallery support (gemini-extension.json)

## [2.3.6] - 2026-04-02

### Added
- Platform-specific setup guides for all 6 IDEs in README

## [2.3.5] - 2026-04-01

### Fixed
- Correct rule count: 322 → 307 (actual), update all module counts in README

## [2.3.4] - 2026-04-01

### Fixed
- Suppress false positives in generate-policy template strings

## [2.3.3] - 2026-04-01

### Changed
- README: add self-scan dogfooding section, update stats to 322 rules / 25 tools

## [2.3.2] - 2026-04-01

### Fixed
- Fix ReDoS in policy-check glob matching (VG107)

## [2.3.1] - 2026-04-01

### Changed
- Scan visibility rules: agent always reports GuardVibe results to user

## [1.7.1] - 2026-04-01

### Added
- 10 new XSS/injection rules covering form actions, file uploads, rich text editors, and template injection

## [1.7.0] - 2026-04-01

### Added
- 24 new rules from proactive threat research
- Supply chain attack detection rules
- CI/CD pipeline security rules
- Kubernetes misconfiguration detection
- AI/LLM security rules
- New CVE version intelligence entries

## [1.6.1] - 2026-04-01

### Added
- 4 new supply-chain rules for npm publish leak protection

### Security
- Self-hardening of the publish pipeline to prevent accidental credential leaks

## [1.6.0] - 2026-03-31

### Added
- Agent-native security layer
- Command guard for dangerous shell operations
- Config diff tool for detecting security regressions
- Repository security posture scoring
- Deep remediation with expanded fix suggestions

## [1.5.0] - 2026-03-31

### Added
- PR review security scanning
- Git history scan for leaked secrets
- Policy engine with compliance enforcement
- Taint analysis for data flow tracking
- 100% fixCode coverage across all rules
- Expanded patch generation for auto-fix suggestions

## [1.4.0] - 2026-03-31

### Added
- `check_package_health` tool for typosquat detection, maintenance status, and adoption metrics
- `exploit` and `audit` fields on SecurityRule for compliance demonstrations
- fixCode secure code examples added to all 25 rules that were missing them

### Changed
- Compliance mapping deepened with GDPR and ISO 27001 controls
- Performance improvements for large project scanning

## [1.3.3] - 2026-03-31

### Fixed
- Node.js 18 compatibility issue

### Security
- npm provenance via Sigstore for cryptographic package signing
- Branch protection enabled (force push disabled on main)
- Tag protection for version tags (`v*`)
- Minimal CI permissions (`contents: read` only)

## [1.3.2] - 2026-03-31

### Changed
- Rebranded project as GuardVibe with new description and metadata

## [0.6.1] - 2026-03-30

### Fixed
- OSV severity normalization returning incorrect values

### Changed
- Updated MCP SDK dependency

## [0.6.0] - 2026-03-30

### Added
- `.guardviberc` configuration file support with rule disable, severity override, and scan exclusions
- Compliance mapping for SOC2, PCI-DSS, and HIPAA with `compliance_report` tool
- Terraform IaC security rules (VG300-VG304): S3, IAM, RDS, security groups
- SARIF v2.1.0 output for CI/CD integration (`export_sarif` tool)

### Fixed
- `scan_dependencies` severity and summary showing undefined when fetching OSV details

## [0.5.0] - 2026-03-30

### Added
- `fixCode` field on SecurityRule type with secure code examples for core, Go, Java, PHP, Ruby rules
- `scan_staged` tool for pre-commit security scanning
- Dockerfile security rules (VG200-VG204): root user, secrets in ENV, untagged images
- CI/CD security rules (VG210-VG213): secrets interpolation, unpinned actions, write-all permissions
- Security guides for Django, NestJS, Hono, Supabase, and tRPC
- fixCode snippets rendered in security reports

### Changed
- Renamed project from VibeGuard to GuardVibe across entire codebase
- Cleaned up all old VibeGuard references and outdated specs

## [0.4.0] - 2026-03-30

### Added
- `scan_directory` tool for filesystem-native project scanning
- `scan_dependencies` tool with manifest parsing and OSV batch query
- `scan_secrets` tool with pattern-based and entropy-based secret detection
- `guardvibe-ignore` inline comment suppression (supports `//`, `#`, `<!-- -->`)
- Finding deduplication in analysis pipeline

### Changed
- `check_project` refactored to use structured findings instead of string parsing
- Extracted `analyzeCode()` as reusable analysis function
- Rules split into per-language modules for maintainability

## [0.3.0] - 2026-03-30

### Added
- Project scanning with `check_project` tool
- CLI auto-setup (`npx guardvibe init`) for Claude Code, Cursor, Gemini CLI
- Go security rules (SQL injection, command injection, template escaping)
- Java security rules
- PHP security rules
- Ruby security rules
- Test infrastructure with tsx and node:test
- Rule tests for core, Go, Java, PHP, Ruby

## [0.2.0] - 2026-03-30

### Added
- New security rules for Python
- Improved Python support

## [0.1.0] - 2026-03-30

### Added
- Initial release as VibeGuard Security MCP server
- Core OWASP security rules (SQL injection, XSS, CSRF, command injection)
- `check_code` tool for code snippet analysis
- MCP server with stdio transport
