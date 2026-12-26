import type { RecommendedTarget, RiskLevel, ScanReport } from './types.ts';

function riskBadge(risk: RiskLevel): string {
  switch (risk) {
    case 'critical':
      return 'CRITICAL';
    case 'high':
      return 'HIGH';
    case 'medium':
      return 'MEDIUM';
    case 'advisory':
      return 'ADVISORY';
  }
}

function targetLabel(target: RecommendedTarget | 'none'): string {
  switch (target) {
    case 'client_credentials':
      return 'OAuth 2.0 Client Credentials Flow (My Domain)';
    case 'jwt_bearer':
      return 'OAuth 2.0 JWT Bearer Flow (RS256)';
    case 'web_server_pkce':
      return 'OAuth 2.0 Web-Server Flow with PKCE';
    case 'client_credentials_or_jwt_bearer':
      return 'Client Credentials Flow (single-org S2S) or JWT Bearer Flow (multi-org / cert-backed)';
    case 'none':
      return 'None required';
  }
}

function escapeCell(text: string): string {
  return text.replace(/\|/g, '\\|').replace(/\r?\n/g, ' ');
}

export function formatJsonReport(report: ScanReport): string {
  return `${JSON.stringify(report, null, 2)}\n`;
}

export function formatMarkdownReport(report: ScanReport): string {
  const s = report.summary;
  const lines: string[] = [
    '# Salesforce OAuth 2.0 & SOAP `login()` Retirement Audit Report',
    '',
    `- **Generated at:** \`${report.generatedAt}\``,
    `- **Tool:** \`${report.tool}@${report.version}\` (offline, zero-dependency, secrets masked)`,
    `- **Files scanned / skipped:** ${s.scannedFiles} scanned, ${s.skippedFiles} skipped`,
    `- **Actionable findings:** **${s.actionableFindings}** (Critical: ${s.byRisk.critical}, High: ${s.byRisk.high}, Medium: ${s.byRisk.medium})`,
    `- **Advisory hits (comments/docs/tests):** ${s.advisoryFindings}`,
    `- **Sensitive values redacted:** ${s.redactedSnippets}`,
    `- **Recommended primary migration target:** ${targetLabel(s.recommendedPrimaryFlow)}`,
    '',
    '## Key Enforcement Dates',
    '',
    '| Retirement Track | Milestone | Date |',
    '|---|---|---|',
    `| OAuth 2.0 Username-Password & User-Agent / Hybrid Flow | Enforcement (new orgs blocked; existing orgs return \`invalid_grant\`) | \`${report.deadlines.oauthUsernamePasswordAndUserAgent}\` |`,
    `| SOAP API \`login()\` | \`Use Any API Auth\` permission mandatory | \`${report.deadlines.soapUseAnyApiAuth}\` |`,
    `| SOAP API \`login()\` | Broad-IP token check & 6-month inactive auto-disable (Sandbox) | \`${report.deadlines.soapBroadIpAndInactiveCheckSandbox}\` |`,
    `| SOAP API \`login()\` | Broad-IP token check & 6-month inactive auto-disable (Production) | \`${report.deadlines.soapBroadIpAndInactiveCheckProduction}\` |`,
    `| SOAP API \`login()\` | Full permanent retirement (v31.0–64.0) | ${report.deadlines.soapFullRetirement} |`,
    '',
  ];

  if (report.findings.length === 0) {
    lines.push('## Findings', '', 'No legacy Salesforce OAuth password, User-Agent, security-token, or SOAP `login()` patterns were detected.');
    return `${lines.join('\n')}\n`;
  }

  lines.push(
    '## Summary by File',
    '',
    '| File | Language | Actionable | Advisory | Total |',
    '|---|---|---:|---:|---:|',
  );
  for (const f of report.files) {
    lines.push(`| \`${escapeCell(f.file)}\` | ${f.language} | ${f.runtimeCount} | ${f.advisoryCount} | ${f.findingCount} |`);
  }

  lines.push(
    '',
    '## Detailed Findings',
    '',
    '| Risk | Track | Deadline | Location | Rule | Context | Redacted Snippet |',
    '|---|---|---|---|---|---|---|',
  );
  for (const f of report.findings) {
    const loc = `\`${escapeCell(f.file)}:${f.line}\``;
    const snip = `\`${escapeCell(f.snippet)}\``;
    lines.push(
      `| **${riskBadge(f.risk)}** | \`${f.track}\` | ${escapeCell(f.deadline)} | ${loc} | \`${f.ruleId}\` | ${f.context} | ${snip} |`,
    );
  }

  const actionable = report.findings.filter((f) => f.risk !== 'advisory');
  if (actionable.length > 0) {
    const seenRules = new Set<string>();
    lines.push('', '## Remediation Guide (Triggered Rules)', '');
    for (const f of actionable) {
      if (seenRules.has(f.ruleId)) continue;
      seenRules.add(f.ruleId);
      lines.push(
        `### \`${f.ruleId}\` — ${f.title}`,
        `- **Deadline:** ${f.deadline}`,
        `- **Recommended Target:** ${targetLabel(f.recommendedTarget)}`,
        `- **Why it breaks:** ${f.rationale}`,
        `- **How to fix:** ${f.remediation}`,
        '',
      );
    }
  }

  const advisories = report.findings.filter((f) => f.risk === 'advisory');
  if (advisories.length > 0) {
    lines.push(
      '## False-Positive / Advisory Notes',
      '',
      'Matches in comments, documentation, and tests are downgraded to `ADVISORY` so you can remediate production runtime paths first:',
      '',
    );
    for (const a of advisories.slice(0, 25)) {
      lines.push(`- \`${a.file}:${a.line}\` (${a.context}) — ${a.falsePositiveHint ?? 'Review context.'}`);
    }
    if (advisories.length > 25) {
      lines.push(`- ...and ${advisories.length - 25} more advisory match(es) in the JSON report.`);
    }
  }

  lines.push('');
  return lines.join('\n');
}
