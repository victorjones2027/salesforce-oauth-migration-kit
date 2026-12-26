import fs from 'node:fs';
import path from 'node:path';
import { DEADLINES, DETECTION_RULES } from './rules.ts';
import { sanitizeSnippet } from './redact.ts';
import type {
  FileSummary,
  Finding,
  MatchContext,
  RecommendedTarget,
  RetirementTrack,
  RiskLevel,
  ScanOptions,
  ScanReport,
  SupportedLanguage,
} from './types.ts';

export const TOOL_NAME = 'salesforce-oauth-migration-kit';
export const TOOL_VERSION = '1.0.0';

const DEFAULT_IGNORE_DIRS = new Set([
  '.git',
  'node_modules',
  'vendor',
  '.venv',
  'venv',
  '__pycache__',
  '.mypy_cache',
  '.pytest_cache',
  'dist',
  'build',
  'out',
  'coverage',
  '.next',
  '.turbo',
  '.cache',
]);

const TEXT_EXTENSIONS = new Set([
  '.ts',
  '.tsx',
  '.mts',
  '.cts',
  '.js',
  '.jsx',
  '.mjs',
  '.cjs',
  '.py',
  '.pyw',
  '.php',
  '.phtml',
  '.go',
  '.json',
  '.yaml',
  '.yml',
  '.toml',
  '.ini',
  '.cfg',
  '.conf',
  '.env',
  '.example',
  '.sh',
  '.bash',
  '.zsh',
  '.ps1',
  '.xml',
  '.wsdl',
  '.md',
  '.rst',
  '.txt',
  '.tf',
  '.tfvars',
]);

const BINARY_EXTENSIONS = new Set([
  '.png',
  '.jpg',
  '.jpeg',
  '.gif',
  '.webp',
  '.ico',
  '.pdf',
  '.zip',
  '.tar',
  '.gz',
  '.7z',
  '.exe',
  '.dll',
  '.so',
  '.dylib',
  '.woff',
  '.woff2',
  '.ttf',
  '.mp4',
  '.mp3',
  '.wav',
  '.pyc',
  '.lock',
]);

const DOC_EXTENSIONS = new Set(['.md', '.rst', '.txt']);

function detectLanguage(filePath: string): SupportedLanguage {
  const base = path.basename(filePath).toLowerCase();
  const ext = path.extname(filePath).toLowerCase();

  if (base === '.env' || base.startsWith('.env.') || ext === '.env' || ext === '.ini' || ext === '.cfg' || ext === '.conf' || ext === '.toml' || ext === '.yaml' || ext === '.yml' || ext === '.json' || ext === '.tf' || ext === '.tfvars') {
    return 'config';
  }
  if (['.ts', '.tsx', '.mts', '.cts', '.js', '.jsx', '.mjs', '.cjs'].includes(ext)) return 'node';
  if (['.py', '.pyw'].includes(ext)) return 'python';
  if (['.php', '.phtml'].includes(ext)) return 'php';
  if (ext === '.go') return 'go';
  if (['.sh', '.bash', '.zsh', '.ps1'].includes(ext)) return 'shell';
  if (['.xml', '.wsdl'].includes(ext)) return 'xml';
  if (DOC_EXTENSIONS.has(ext)) return 'doc';
  return 'other';
}

function isTestPath(relPath: string): boolean {
  const normalized = relPath.replace(/\\/g, '/').toLowerCase();
  if (/(?:^|\/)(?:test|tests|__tests__|spec|specs|fixtures|mocks)(?:\/|$)/.test(normalized)) {
    return true;
  }
  if (/\.(?:test|spec)\.[a-z0-9]+$/.test(normalized)) return true;
  if (/(?:^|\/)test_[^/]+\.py$/.test(normalized)) return true;
  if (/_test\.go$/.test(normalized)) return true;
  if (/test\.php$/.test(normalized)) return true;
  return false;
}

function isCommentLine(line: string, language: SupportedLanguage, inBlockComment: boolean): boolean {
  const trimmed = line.trim();
  if (inBlockComment) return true;
  if (trimmed.length === 0) return false;

  if (language === 'node' || language === 'go' || language === 'php') {
    if (trimmed.startsWith('//') || trimmed.startsWith('/*') || trimmed.startsWith('*')) {
      return true;
    }
  }
  if (language === 'php' && trimmed.startsWith('#')) return true;
  if (language === 'python' || language === 'shell' || language === 'config') {
    if (trimmed.startsWith('#') || trimmed.startsWith(';')) return true;
  }
  if (language === 'xml' && trimmed.startsWith('<!--')) return true;
  return false;
}

function updateBlockCommentState(line: string, language: SupportedLanguage, current: boolean): boolean {
  if (language === 'node' || language === 'go' || language === 'php') {
    const openIdx = line.lastIndexOf('/*');
    const closeIdx = line.lastIndexOf('*/');
    if (current) {
      return closeIdx === -1 || openIdx > closeIdx;
    }
    return openIdx !== -1 && (closeIdx === -1 || openIdx > closeIdx);
  }
  if (language === 'xml') {
    const openIdx = line.lastIndexOf('<!--');
    const closeIdx = line.lastIndexOf('-->');
    if (current) {
      return closeIdx === -1 || openIdx > closeIdx;
    }
    return openIdx !== -1 && (closeIdx === -1 || openIdx > closeIdx);
  }
  return false;
}

function isSupportedFile(filePath: string): boolean {
  const base = path.basename(filePath).toLowerCase();
  const ext = path.extname(filePath).toLowerCase();
  if (BINARY_EXTENSIONS.has(ext)) return false;
  if (base === '.env' || base.startsWith('.env.')) return true;
  if (base === 'dockerfile' || base === 'makefile') return true;
  return TEXT_EXTENSIONS.has(ext);
}

function isLikelyBinary(buf: Buffer): boolean {
  const sampleLen = Math.min(buf.length, 4096);
  for (let i = 0; i < sampleLen; i++) {
    if (buf[i] === 0) return true;
  }
  return false;
}

function walkFiles(
  dir: string,
  ignoreDirs: Set<string>,
  results: string[],
): void {
  const entries = fs.readdirSync(dir, { withFileTypes: true });
  entries.sort((a, b) => a.name.localeCompare(b.name));
  for (const entry of entries) {
    if (entry.isDirectory()) {
      if (ignoreDirs.has(entry.name)) continue;
      walkFiles(path.join(dir, entry.name), ignoreDirs, results);
    } else if (entry.isFile()) {
      results.push(path.join(dir, entry.name));
    }
  }
}

function classifyContext(
  relPath: string,
  language: SupportedLanguage,
  comment: boolean,
): MatchContext {
  if (language === 'doc') return 'doc';
  if (comment) return 'comment';
  if (isTestPath(relPath)) return 'test';
  if (language === 'config') return 'config';
  return 'runtime';
}

function falsePositiveHintFor(context: MatchContext): string | undefined {
  if (context === 'comment') {
    return 'Matched inside a code comment — verify whether this is stale documentation or disabled legacy code before prioritizing.';
  }
  if (context === 'doc') {
    return 'Matched inside documentation — confirm README/runbook examples are updated after migrating runtime code.';
  }
  if (context === 'test') {
    return 'Matched inside a test file/fixture — update mocks after runtime auth migration, lower outage urgency than production paths.';
  }
  return undefined;
}

function detectFirstColumn(line: string): number {
  const match = /\S/.exec(line);
  return match ? match.index + 1 : 1;
}

function pickPrimaryFlow(byTarget: Record<RecommendedTarget, number>, actionableCount: number): RecommendedTarget | 'none' {
  if (actionableCount === 0) return 'none';
  if (byTarget.web_server_pkce > 0 && byTarget.jwt_bearer === 0 && byTarget.client_credentials_or_jwt_bearer === 0 && byTarget.client_credentials === 0) {
    return 'web_server_pkce';
  }
  if (byTarget.jwt_bearer > 0 && byTarget.jwt_bearer >= byTarget.client_credentials) {
    return 'jwt_bearer';
  }
  if (byTarget.client_credentials > 0) {
    return 'client_credentials';
  }
  return 'client_credentials_or_jwt_bearer';
}

export function scanRepository(options: ScanOptions): ScanReport {
  const rootDir = path.resolve(options.rootDir);
  if (!fs.existsSync(rootDir) || !fs.statSync(rootDir).isDirectory()) {
    throw new Error(`Scan target does not exist or is not a directory: ${rootDir}`);
  }

  const ignoreDirs = new Set([...DEFAULT_IGNORE_DIRS, ...(options.ignoreDirs ?? [])]);
  const includeDocs = options.includeDocs ?? true;
  const includeTests = options.includeTests ?? true;
  const maxFileSizeBytes = options.maxFileSizeBytes ?? 2 * 1024 * 1024;

  const discovered: string[] = [];
  walkFiles(rootDir, ignoreDirs, discovered);

  let scannedFiles = 0;
  let skippedFiles = 0;
  let redactedSnippets = 0;
  const findings: Finding[] = [];
  const fileMap = new Map<string, FileSummary>();

  for (const absPath of discovered) {
    const relPath = path.relative(rootDir, absPath).replace(/\\/g, '/');
    if (!isSupportedFile(absPath)) {
      skippedFiles++;
      continue;
    }

    const language = detectLanguage(absPath);
    if (!includeDocs && language === 'doc') {
      skippedFiles++;
      continue;
    }
    if (!includeTests && isTestPath(relPath)) {
      skippedFiles++;
      continue;
    }

    const stat = fs.statSync(absPath);
    if (stat.size > maxFileSizeBytes) {
      skippedFiles++;
      continue;
    }

    const buf = fs.readFileSync(absPath);
    if (isLikelyBinary(buf)) {
      skippedFiles++;
      continue;
    }

    scannedFiles++;
    const content = buf.toString('utf8');
    const lines = content.split(/\r?\n/);

    let inBlockComment = false;

    for (let i = 0; i < lines.length; i++) {
      const rawLine = lines[i] ?? '';
      const comment = isCommentLine(rawLine, language, inBlockComment);
      inBlockComment = updateBlockCommentState(rawLine, language, inBlockComment);

      for (const rule of DETECTION_RULES) {
        if (rule.languages !== 'any' && !rule.languages.includes(language)) {
          continue;
        }
        if (!rule.matchLine(rawLine, i, lines)) {
          continue;
        }

        const context = classifyContext(relPath, language, comment);
        const isAdvisory = context === 'comment' || context === 'doc' || context === 'test';
        const risk: RiskLevel = isAdvisory ? 'advisory' : rule.baseRisk;
        const sanitized = sanitizeSnippet(rawLine);
        if (sanitized.redacted) {
          redactedSnippets++;
        }

        const finding: Finding = {
          ruleId: rule.id,
          title: rule.title,
          file: relPath,
          line: i + 1,
          column: detectFirstColumn(rawLine),
          language,
          context,
          risk,
          track: rule.track,
          deadline: rule.deadline,
          recommendedTarget: rule.recommendedTarget,
          snippet: sanitized.text,
          redacted: sanitized.redacted,
          falsePositiveHint: falsePositiveHintFor(context),
          rationale: rule.rationale,
          remediation: rule.remediation,
        };
        findings.push(finding);

        const existing = fileMap.get(relPath);
        if (existing) {
          existing.findingCount++;
          if (isAdvisory) {
            existing.advisoryCount++;
          } else {
            existing.runtimeCount++;
          }
        } else {
          fileMap.set(relPath, {
            file: relPath,
            language,
            findingCount: 1,
            runtimeCount: isAdvisory ? 0 : 1,
            advisoryCount: isAdvisory ? 1 : 0,
          });
        }
      }
    }
  }

  const byRisk: Record<RiskLevel, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    advisory: 0,
  };
  const byTrack: Record<RetirementTrack, number> = {
    'oauth-retirement': 0,
    'soap-login-retirement': 0,
    'shared-migration': 0,
  };
  const byRecommendedTarget: Record<RecommendedTarget, number> = {
    client_credentials: 0,
    jwt_bearer: 0,
    web_server_pkce: 0,
    client_credentials_or_jwt_bearer: 0,
  };

  let actionableFindings = 0;
  let advisoryFindings = 0;

  for (const f of findings) {
    byRisk[f.risk]++;
    byTrack[f.track]++;
    if (f.risk === 'advisory') {
      advisoryFindings++;
    } else {
      actionableFindings++;
      byRecommendedTarget[f.recommendedTarget]++;
    }
  }

  const files = [...fileMap.values()].sort(
    (a, b) => b.runtimeCount - a.runtimeCount || b.findingCount - a.findingCount || a.file.localeCompare(b.file),
  );

  return {
    tool: TOOL_NAME,
    version: TOOL_VERSION,
    generatedAt: new Date().toISOString(),
    targetDir: rootDir,
    deadlines: { ...DEADLINES },
    summary: {
      scannedFiles,
      skippedFiles,
      totalFindings: findings.length,
      actionableFindings,
      advisoryFindings,
      redactedSnippets,
      byRisk,
      byTrack,
      byRecommendedTarget,
      recommendedPrimaryFlow: pickPrimaryFlow(byRecommendedTarget, actionableFindings),
    },
    findings,
    files,
  };
}
