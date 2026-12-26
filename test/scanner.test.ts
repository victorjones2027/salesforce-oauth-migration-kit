import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { formatJsonReport, formatMarkdownReport } from '../src/reporter.ts';
import { scanRepository } from '../src/scanner.ts';

function withTempRepo(files: Record<string, string>, fn: (dir: string) => void): void {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sf-oauth-kit-test-'));
  try {
    for (const [relPath, content] of Object.entries(files)) {
      const fullPath = path.join(dir, relPath);
      fs.mkdirSync(path.dirname(fullPath), { recursive: true });
      fs.writeFileSync(fullPath, content, 'utf8');
    }
    fn(dir);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

test('detects Node, Python, PHP, Go, User-Agent, SOAP login, and .env findings with secret masking', () => {
  withTempRepo(
    {
      'src/auth.ts': [
        "const url = 'https://login.salesforce.com/services/oauth2/token';",
        'const payload = {',
        '  grant_type: "password",',
        '  password: "HardcodedNodePassword!1",',
        '  client_secret: "NodeSecretValue999",',
        '};',
        'const authorizeUrl = `${url.replace("token", "authorize")}?response_type=token&client_id=abc`;',
      ].join('\n'),
      'scripts/sync.py': [
        'from simple_salesforce import Salesforce',
        'sf = Salesforce(',
        '    username="etl@acme.io",',
        '    password="PythonSecretPass!2",',
        '    security_token="PythonTokenABC123XYZ",',
        ')',
      ].join('\n'),
      'legacy/connector.php': [
        '<?php',
        '$endpoint = "https://test.salesforce.com/services/oauth2/token";',
        "$params = ['grant_type' => 'password', 'password' => 'PhpSecretPass!3'];",
        '$sforceClient->login($user, "PhpSoapPass!4");',
      ].join('\n'),
      'internal/sf/client.go': [
        'package sf',
        'import "net/url"',
        'func tokenBody() url.Values {',
        '  return url.Values{"grant_type": {"password"}, "password": {"GoSecretPass!5"}}',
        '}',
      ].join('\n'),
      'soap/login.xml': [
        '<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns:urn="urn:partner.soap.sforce.com">',
        '  <soapenv:Body>',
        '    <urn:login><urn:username>u@acme.io</urn:username><urn:password>XmlSoapPass!6</urn:password></urn:login>',
        '  </soapenv:Body>',
        '</soapenv:Envelope>',
      ].join('\n'),
      '.env.local': [
        'SF_SECURITY_TOKEN=EnvSecretTokenABC987654',
        'SALESFORCE_SECURITY_TOKEN=SecondEnvSecretTokenXYZ123',
      ].join('\n'),
    },
    (dir) => {
      const report = scanRepository({ rootDir: dir });

      assert.equal(report.summary.scannedFiles, 6);
      assert.ok(report.summary.actionableFindings >= 10);
      assert.ok(report.summary.redactedSnippets >= 6);

      const ruleIds = new Set(report.findings.map((f) => f.ruleId));
      assert.ok(ruleIds.has('SF-OAUTH-001'));
      assert.ok(ruleIds.has('SF-OAUTH-002'));
      assert.ok(ruleIds.has('SF-OAUTH-003'));
      assert.ok(ruleIds.has('SF-CONFIG-001'));
      assert.ok(ruleIds.has('SF-SOAP-001'));
      assert.ok(ruleIds.has('SF-SOAP-003'));

      // Check deadline tracks stay cleanly separated
      const oauthFinding = report.findings.find((f) => f.ruleId === 'SF-OAUTH-001');
      assert.equal(oauthFinding?.track, 'oauth-retirement');
      assert.equal(oauthFinding?.deadline, '2027-02-20');

      const soapFinding = report.findings.find((f) => f.ruleId === 'SF-SOAP-001');
      assert.equal(soapFinding?.track, 'soap-login-retirement');
      assert.match(soapFinding?.deadline ?? '', /2027-01-31/);
      assert.equal(soapFinding?.recommendedTarget, 'jwt_bearer');

      const uaFinding = report.findings.find((f) => f.ruleId === 'SF-OAUTH-002');
      assert.equal(uaFinding?.recommendedTarget, 'web_server_pkce');

      // Zero plaintext secrets anywhere in JSON or Markdown reports!
      const json = formatJsonReport(report);
      const md = formatMarkdownReport(report);
      for (const secret of [
        'HardcodedNodePassword!1',
        'NodeSecretValue999',
        'PythonSecretPass!2',
        'PythonTokenABC123XYZ',
        'PhpSecretPass!3',
        'PhpSoapPass!4',
        'GoSecretPass!5',
        'XmlSoapPass!6',
        'EnvSecretTokenABC987654',
        'SecondEnvSecretTokenXYZ123',
      ]) {
        assert.ok(!json.includes(secret), `JSON report leaked secret: ${secret}`);
        assert.ok(!md.includes(secret), `Markdown report leaked secret: ${secret}`);
      }
      assert.match(md, /2027-02-20/);
      assert.match(md, /2027-01-31/);
    },
  );
});

test('downgrades comments, docs, and test files to advisory with false-positive hints', () => {
  withTempRepo(
    {
      'src/safe.ts': [
        '// Deprecated example: grant_type=password',
        '/* Previously called https://login.salesforce.com/services/oauth2/token */',
        'export const ok = true;',
      ].join('\n'),
      'README.md': 'Old setup used `SF_SECURITY_TOKEN` and `grant_type=password`.',
      'test/auth.test.ts': "const body = 'grant_type=password';",
    },
    (dir) => {
      const report = scanRepository({ rootDir: dir });
      assert.equal(report.summary.actionableFindings, 0);
      assert.ok(report.summary.advisoryFindings >= 4);
      assert.equal(report.summary.recommendedPrimaryFlow, 'none');

      for (const f of report.findings) {
        assert.equal(f.risk, 'advisory');
        assert.ok(f.falsePositiveHint && f.falsePositiveHint.length > 10);
      }

      const md = formatMarkdownReport(report);
      assert.match(md, /False-Positive \/ Advisory Notes/);
    },
  );
});

test('skips ignored directories such as node_modules and .git and reports exact line numbers', () => {
  withTempRepo(
    {
      'node_modules/fake/index.js': 'const g = "grant_type=password";',
      '.git/config': 'SF_SECURITY_TOKEN=should_be_ignored',
      'app/login.js': [
        'line1',
        'line2',
        "const body = 'grant_type=password';",
      ].join('\n'),
    },
    (dir) => {
      const report = scanRepository({ rootDir: dir });
      assert.equal(report.summary.scannedFiles, 1);
      assert.equal(report.findings.length, 1);
      assert.equal(report.findings[0]?.file, 'app/login.js');
      assert.equal(report.findings[0]?.line, 3);
    },
  );
});

test('ignores generic response_type=token without Salesforce context and ignores empty conn.login({})', () => {
  withTempRepo(
    {
      'src/other-oauth.ts': "const url = 'https://auth.example.com/authorize?response_type=token';",
      'src/modern-jsforce.ts': [
        "import jsforce from 'jsforce';",
        'const conn = new jsforce.Connection({ loginUrl: "https://acme.my.salesforce.com" });',
        'await conn.login({});',
      ].join('\n'),
    },
    (dir) => {
      const report = scanRepository({ rootDir: dir });
      assert.equal(report.summary.totalFindings, 0);
    },
  );
});
