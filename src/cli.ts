#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { formatJsonReport, formatMarkdownReport } from './reporter.ts';
import { buildAdminChecklist, generateScaffold } from './scaffold.ts';
import { scanRepository, TOOL_NAME, TOOL_VERSION } from './scanner.ts';
import type { ScaffoldFlow, ScaffoldLang } from './types.ts';

const HELP_TEXT = `${TOOL_NAME} v${TOOL_VERSION}
Zero-dependency offline static auditor & External Client App scaffold generator
for Salesforce OAuth 2.0 Username-Password / User-Agent (2027-02-20) and
SOAP API login() (2027-01-31 / Summer '27) retirements.

Usage:
  sf-oauth-migrate scan [target-dir] [options]
  sf-oauth-migrate scaffold [out-dir] [options]
  sf-oauth-migrate checklist
  sf-oauth-migrate --help

Scan options:
  --format <md|json|both>     Output format (default: md)
  --out-dir <dir>             Write report.md / report.json to directory
  --no-docs                   Skip documentation files (.md, .rst, .txt)
  --no-tests                  Skip test files/directories
  --ignore <dir>              Additional directory name to skip (repeatable)
  --fail-on-findings          Exit with code 2 when actionable findings > 0

Scaffold options:
  --flow <jwt-bearer|client-credentials|both>   OAuth flow starter (default: both)
  --lang <node|python|both>                     Language starter (default: both)

Examples:
  node --experimental-strip-types src/cli.ts scan ./my-app --format both --out-dir ./audit
  node --experimental-strip-types src/cli.ts scaffold ./sf-migration-starter --flow both --lang both
  node --experimental-strip-types src/cli.ts checklist
`;

function parseFlagValue(args: string[], i: number, flag: string): string {
  const value = args[i + 1];
  if (!value || value.startsWith('--')) {
    throw new Error(`Missing value for flag ${flag}`);
  }
  return value;
}

function runScan(args: string[]): number {
  let targetDir = '.';
  let format: 'md' | 'json' | 'both' = 'md';
  let outDir: string | undefined;
  let includeDocs = true;
  let includeTests = true;
  let failOnFindings = false;
  const ignoreDirs: string[] = [];

  let positionalConsumed = false;
  for (let i = 0; i < args.length; i++) {
    const arg = args[i] ?? '';
    if (arg === '--format') {
      const val = parseFlagValue(args, i, arg);
      i++;
      if (val !== 'md' && val !== 'json' && val !== 'both') {
        throw new Error(`Invalid --format value: ${val}. Use md, json, or both.`);
      }
      format = val;
    } else if (arg === '--out-dir') {
      outDir = parseFlagValue(args, i, arg);
      i++;
    } else if (arg === '--ignore') {
      ignoreDirs.push(parseFlagValue(args, i, arg));
      i++;
    } else if (arg === '--no-docs') {
      includeDocs = false;
    } else if (arg === '--no-tests') {
      includeTests = false;
    } else if (arg === '--fail-on-findings') {
      failOnFindings = true;
    } else if (arg.startsWith('--')) {
      throw new Error(`Unknown option: ${arg}`);
    } else if (!positionalConsumed) {
      targetDir = arg;
      positionalConsumed = true;
    } else {
      throw new Error(`Unexpected positional argument: ${arg}`);
    }
  }

  const report = scanRepository({
    rootDir: targetDir,
    ignoreDirs,
    includeDocs,
    includeTests,
  });

  const md = format === 'md' || format === 'both' ? formatMarkdownReport(report) : '';
  const json = format === 'json' || format === 'both' ? formatJsonReport(report) : '';

  if (outDir) {
    const resolvedOut = path.resolve(outDir);
    fs.mkdirSync(resolvedOut, { recursive: true });
    if (format === 'md' || format === 'both') {
      fs.writeFileSync(path.join(resolvedOut, 'salesforce-oauth-audit.md'), md, 'utf8');
    }
    if (format === 'json' || format === 'both') {
      fs.writeFileSync(path.join(resolvedOut, 'salesforce-oauth-audit.json'), json, 'utf8');
    }
    process.stdout.write(
      `Audit complete: ${report.summary.actionableFindings} actionable, ${report.summary.advisoryFindings} advisory, ${report.summary.redactedSnippets} redacted. Reports saved to ${resolvedOut}\n`,
    );
  } else if (format === 'json') {
    process.stdout.write(json);
  } else if (format === 'md') {
    process.stdout.write(md);
  } else {
    process.stdout.write(`${md}\n---\n\n\`\`\`json\n${json}\`\`\`\n`);
  }

  if (failOnFindings && report.summary.actionableFindings > 0) {
    return 2;
  }
  return 0;
}

function runScaffold(args: string[]): number {
  let outDir = './sf-oauth-starter';
  let flow: ScaffoldFlow = 'both';
  let lang: ScaffoldLang = 'both';
  let positionalConsumed = false;

  for (let i = 0; i < args.length; i++) {
    const arg = args[i] ?? '';
    if (arg === '--flow') {
      const val = parseFlagValue(args, i, arg);
      i++;
      if (val !== 'jwt-bearer' && val !== 'client-credentials' && val !== 'both') {
        throw new Error(`Invalid --flow value: ${val}. Use jwt-bearer, client-credentials, or both.`);
      }
      flow = val;
    } else if (arg === '--lang') {
      const val = parseFlagValue(args, i, arg);
      i++;
      if (val !== 'node' && val !== 'python' && val !== 'both') {
        throw new Error(`Invalid --lang value: ${val}. Use node, python, or both.`);
      }
      lang = val;
    } else if (arg.startsWith('--')) {
      throw new Error(`Unknown option: ${arg}`);
    } else if (!positionalConsumed) {
      outDir = arg;
      positionalConsumed = true;
    } else {
      throw new Error(`Unexpected positional argument: ${arg}`);
    }
  }

  const result = generateScaffold(outDir, flow, lang);
  process.stdout.write(
    `Generated ${result.filesWritten.length} zero-secret scaffold file(s) in ${result.outDir}:\n`,
  );
  for (const file of result.filesWritten) {
    process.stdout.write(`  - ${path.relative(result.outDir, file).replace(/\\/g, '/')}\n`);
  }
  return 0;
}

export function main(argv: string[]): number {
  const [command, ...rest] = argv;
  if (!command || command === '--help' || command === '-h' || command === 'help') {
    process.stdout.write(HELP_TEXT);
    return 0;
  }
  if (command === '--version' || command === '-v') {
    process.stdout.write(`${TOOL_VERSION}\n`);
    return 0;
  }
  if (command === 'scan') {
    return runScan(rest);
  }
  if (command === 'scaffold') {
    return runScaffold(rest);
  }
  if (command === 'checklist') {
    process.stdout.write(buildAdminChecklist());
    return 0;
  }
  throw new Error(`Unknown command: ${command}. Run with --help for usage.`);
}

try {
  const code = main(process.argv.slice(2));
  process.exitCode = code;
} catch (error) {
  const message = error instanceof Error ? error.message : String(error);
  process.stderr.write(`Error: ${message}\n`);
  process.exitCode = 1;
}
