#!/usr/bin/env node
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const cliEntry = path.resolve(__dirname, '..', 'src', 'cli.ts');

const [majorStr = '0', minorStr = '0'] = process.versions.node.split('.');
const major = Number(majorStr);
const minor = Number(minorStr);

if (major < 22 || (major === 22 && minor < 12)) {
  process.stderr.write(
    `Error: salesforce-oauth-migration-kit requires Node.js >= 22.12.0 (detected ${process.versions.node}).\n`,
  );
  process.exit(1);
}

const nodeArgs = ['--experimental-strip-types', cliEntry, ...process.argv.slice(2)];
const result = spawnSync(process.execPath, nodeArgs, {
  stdio: 'inherit',
  env: process.env,
});

if (result.error) {
  process.stderr.write(`Failed to launch CLI: ${result.error.message}\n`);
  process.exit(1);
}

process.exit(result.status ?? 1);
