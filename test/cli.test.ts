import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';

const CLI_PATH = path.resolve('src', 'cli.ts');
const BIN_PATH = path.resolve('bin', 'sf-oauth-migrate.mjs');

test('CLI scan outputs JSON and Markdown reports, writes --out-dir, and returns exit code 2 on --fail-on-findings', () => {
  const workDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sf-oauth-cli-'));
  try {
    const repoDir = path.join(workDir, 'repo');
    const outDir = path.join(workDir, 'reports');
    fs.mkdirSync(repoDir, { recursive: true });
    fs.writeFileSync(
      path.join(repoDir, 'sf.js'),
      "const res = fetch('https://login.salesforce.com/services/oauth2/token', { body: 'grant_type=password&password=CliSecret99!' });\n",
      'utf8',
    );

    const run = spawnSync(
      process.execPath,
      ['--experimental-strip-types', CLI_PATH, 'scan', repoDir, '--format', 'both', '--out-dir', outDir, '--fail-on-findings'],
      { encoding: 'utf8' },
    );
    assert.equal(run.status, 2);
    assert.match(run.stdout, /Audit complete:/);

    const mdPath = path.join(outDir, 'salesforce-oauth-audit.md');
    const jsonPath = path.join(outDir, 'salesforce-oauth-audit.json');
    assert.ok(fs.existsSync(mdPath));
    assert.ok(fs.existsSync(jsonPath));

    const jsonContent = fs.readFileSync(jsonPath, 'utf8');
    const mdContent = fs.readFileSync(mdPath, 'utf8');
    assert.ok(!jsonContent.includes('CliSecret99!'));
    assert.ok(!mdContent.includes('CliSecret99!'));

    const parsed = JSON.parse(jsonContent) as { summary: { actionableFindings: number; redactedSnippets: number } };
    assert.ok(parsed.summary.actionableFindings >= 2);
    assert.ok(parsed.summary.redactedSnippets >= 1);
  } finally {
    fs.rmSync(workDir, { recursive: true, force: true });
  }
});

test('bin launcher handles scaffold and checklist commands', () => {
  const outDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sf-oauth-bin-'));
  try {
    const scaffoldRun = spawnSync(
      process.execPath,
      [BIN_PATH, 'scaffold', outDir, '--flow', 'client-credentials', '--lang', 'node'],
      { encoding: 'utf8' },
    );
    assert.equal(scaffoldRun.status, 0);
    assert.ok(fs.existsSync(path.join(outDir, 'node', 'client-credentials.ts')));
    assert.ok(fs.existsSync(path.join(outDir, '.env.example')));
    assert.ok(!fs.existsSync(path.join(outDir, 'python', 'client_credentials.py')));

    const checklistRun = spawnSync(process.execPath, [BIN_PATH, 'checklist'], { encoding: 'utf8' });
    assert.equal(checklistRun.status, 0);
    assert.match(checklistRun.stdout, /External Client App/);
  } finally {
    fs.rmSync(outDir, { recursive: true, force: true });
  }
});
