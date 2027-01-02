import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
const CLI_ENTRY = fileURLToPath(new URL('../../src/cli.ts', import.meta.url));
const TSX_LOADER = new URL('../../node_modules/tsx/dist/loader.mjs', import.meta.url).href;
const PLAIN_LINE = 'const label = 1;\n';
const UNLIMITED_ROUTE = "app.get('/items', (req, res) => res.json([]));\n";
const PEM_HEADER = ['-----BEGIN', 'PRIVATE KEY-----'].join(' ');
const KEY_LINE = "const label = '" + PEM_HEADER + "';\n";
interface ReportedResult {
    ruleId: string;
    level: string;
    properties: { severity: string };
    locations: Array<{
        physicalLocation: {
            artifactLocation: { uri: string };
            region: { startLine: number };
        };
    }>;
}
interface ReportedRun {
    results: ReportedResult[];
    tool: { driver: { rules: Array<{ id: string }> } };
}
describe('SARIF reports for Git selections and exit gates', () => {
    let repoDir = '';
    const gitInRepo = (...args: string[]): void => {
        execFileSync('git', args, { cwd: repoDir, stdio: 'pipe' });
    };
    const writeInRepo = (name: string, body: string): void => {
        writeFileSync(join(repoDir, name), body);
    };
    function runForSarif(args: string[], expectedExit: number, outFile?: string): ReportedRun {
        const argv = ['--import', TSX_LOADER, CLI_ENTRY, ...args, '--format', 'sarif'];
        if (outFile) argv.push('--output', outFile);
        const child = spawnSync(process.execPath, argv, {
            cwd: repoDir,
            encoding: 'utf8',
            timeout: 30_000,
            env: { ...process.env, GUARDVIBE_NO_UPDATE_CHECK: '1', NO_COLOR: '1' },
        });
        assert.equal(child.status, expectedExit, child.stderr || String(child.error));
        const text = outFile ? readFileSync(join(repoDir, outFile), 'utf8') : child.stdout;
        assert.ok(!text.includes(PEM_HEADER), 'SARIF output must not contain matched source text');
        const parsed = JSON.parse(text) as { version: string; runs: ReportedRun[] };
        assert.equal(parsed.version, '2.1.0');
        assert.equal(parsed.runs.length, 1);
        return parsed.runs[0];
    }
    beforeEach(() => { // fresh repository per case
        repoDir = mkdtempSync(join(tmpdir(), 'gv-sarif-'));
        gitInRepo('init', '-q');
        writeInRepo('app.js', UNLIMITED_ROUTE);
        gitInRepo('add', '.');
        gitInRepo('-c', 'user.name=Test', '-c', 'user.email=test@example.org', 'commit', '-qm', 'base');
    }
    );
    afterEach(() => {
        rmSync(repoDir, { recursive: true, force: true });
    }
    );
    it('limits a diff report to added lines and still writes it when the gate fails', () => {
        writeInRepo('app.js', UNLIMITED_ROUTE + KEY_LINE);
        const gated = runForSarif(['diff', 'HEAD', '--fail-on', 'critical'], 1, 'out/pr.sarif');
        assert.equal(gated.results.length, 1);
        const first = gated.results[0];
        assert.equal(first.properties.severity, 'critical');
        assert.equal(first.locations[0].physicalLocation.region.startLine, 2);
        assert.equal(first.locations[0].physicalLocation.artifactLocation.uri, 'app.js');
        assert.ok(gated.tool.driver.rules.some((descriptor) => descriptor.id === first.ruleId));
        const whole = runForSarif(['diff', 'HEAD', '--all-lines'], 0);
        assert.equal(whole.results.length, 2);
    }
    );
    it('scans staged content, including names that need encoding, and skips untracked files', () => {
        const encodedName = '示例 #1.js';
        writeInRepo(encodedName, KEY_LINE);
        gitInRepo('add', encodedName);
        writeInRepo(encodedName, PLAIN_LINE);
        writeInRepo('untracked.js', KEY_LINE);
        const staged = runForSarif(['scan', '--staged'], 1);
        assert.equal(staged.results.length, 1);
        const uri = staged.results[0].locations[0].physicalLocation.artifactLocation.uri;
        assert.equal(uri, encodeURIComponent(encodedName));
        const ungated = runForSarif(['scan', '--staged', '--fail-on', 'none'], 0);
        assert.deepEqual(ungated.results, staged.results);
    }
    );
    it('does not treat a high finding as critical, and --all-lines reads the whole staged file', () => {
        writeInRepo('app.js', UNLIMITED_ROUTE + PLAIN_LINE);
        gitInRepo('add', 'app.js');
        writeInRepo('app.js', UNLIMITED_ROUTE + KEY_LINE);
        const addedOnly = runForSarif(['scan', '--staged'], 0);
        assert.deepEqual(addedOnly.results, []);
        const allLinesArgs = ['scan', '--staged', '--all-lines'];
        const highResult = runForSarif(allLinesArgs, 0).results[0];
        assert.equal(highResult.level, 'error');
        assert.equal(highResult.properties.severity, 'high');
        runForSarif([...allLinesArgs, '--fail-on', 'high'], 1);
    }
    );
    it('returns an empty SARIF document when the Git selection is empty', () => {
        assert.deepEqual(runForSarif(['diff', 'HEAD'], 0).results, []);
        assert.deepEqual(runForSarif(['scan', '--staged'], 0, 'empty.sarif').results, []);
    }
    );
    it('reports a single file through the file analyzer and gates directories only when asked', () => {
        writeInRepo('only.js', KEY_LINE);
        assert.equal(runForSarif(['check', 'only.js'], 1).results.length, 1);
        assert.equal(runForSarif(['scan', 'only.js', '--fail-on', 'none'], 0).results.length, 1);
        runForSarif(['scan', '.', '--fail-on', 'high'], 1);
        runForSarif(['scan', '.'], 1);
        runForSarif(['scan', '.', '--fail-on', 'none'], 0);
    }
    );
});