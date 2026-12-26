import type { DetectionRule } from './types.ts';

const GRANT_PASSWORD_RE =
  /(?:grant_type\s*=\s*['"]?password['"]?(?:\b|&|$)|['"]?grant_type['"]?\s*(?::|=>|=)\s*(?:\{\s*)?['"]password['"])/i;

const LOGIN_OAUTH_ENDPOINT_RE =
  /(?:https?:\/\/)?(?:login|test)\.salesforce\.com\/services\/oauth2\/token\b/i;

const SF_SECURITY_TOKEN_ENV_RE =
  /\b(?:SF|SALESFORCE|SFDC)_SECURITY_TOKEN\b/i;

const SIMPLE_SF_IMPORT_OR_CALL_RE =
  /\b(?:from\s+simple_salesforce\s+import|import\s+simple_salesforce|Salesforce\s*\()/;

const SECURITY_TOKEN_PARAM_RE =
  /\bsecurity_token\b\s*(?:=|:|=>)/i;

const USER_AGENT_FLOW_RE =
  /(?:response_type\s*=\s*['"]?token(?:\s|\+|%20)+id_token['"]?|response_type\s*=\s*['"]?token['"]?(?:\b|&|$)|['"]?response_type['"]?\s*(?::|=>|=)\s*(?:\{\s*)?['"]token(?:\s+id_token)?['"])/i;

const SOAP_ENDPOINT_RE =
  /\/services\/Soap\/(?:u|c|s|m|t)\/\d+(?:\.\d+)?/i;

const SOAP_LOGIN_ENVELOPE_RE =
  /(?:<(?:[a-zA-Z0-9_-]+:)?login\s+xmlns|<urn:login\b|<soapenv:Body[^>]*>[\s\S]*?<(?:\w+:)?login\b)/i;

const SDK_SOAP_LOGIN_CALL_RE =
  /(?:\b(?:conn|client|[a-zA-Z_]*(?:salesforce|sforce|sfdc|soap|partner|enterprise)[a-zA-Z0-9_]*|sf)\s*(?:\.|->)\s*login\s*\(|\bnew\s+(?:SforcePartnerClient|SforceEnterpriseClient)\b)/i;

const SALESFORCE_HINT_RE =
  /(?:salesforce|jsforce|simple_salesforce|sforce|force\.com|my\.salesforce\.com|SF_USERNAME|SALESFORCE_USERNAME|SF_SECURITY_TOKEN|SALESFORCE_SECURITY_TOKEN|SFDC_)/i;

function hasFileHint(lines: string[], pattern: RegExp): boolean {
  for (const line of lines) {
    if (pattern.test(line)) return true;
  }
  return false;
}

function hasNearbyPattern(lines: string[], index: number, radius: number, pattern: RegExp): boolean {
  const start = Math.max(0, index - radius);
  const end = Math.min(lines.length - 1, index + radius);
  for (let i = start; i <= end; i++) {
    const candidate = lines[i];
    if (candidate !== undefined && pattern.test(candidate)) return true;
  }
  return false;
}

export const DEADLINES = {
  oauthUsernamePasswordAndUserAgent: '2027-02-20',
  soapUseAnyApiAuth: '2026-12-01',
  soapBroadIpAndInactiveCheckSandbox: '2026-12-15',
  soapBroadIpAndInactiveCheckProduction: '2027-01-31',
  soapFullRetirement: "Summer '27 (~June 2027; API v65.0+ already disabled)",
} as const;

export const DETECTION_RULES: DetectionRule[] = [
  {
    id: 'SF-OAUTH-001',
    title: 'OAuth 2.0 Username-Password Flow (grant_type=password)',
    track: 'oauth-retirement',
    deadline: '2027-02-20',
    baseRisk: 'critical',
    recommendedTarget: 'client_credentials_or_jwt_bearer',
    rationale:
      'Salesforce retires OAuth 2.0 Username-Password Flow on 2027-02-20. New orgs already block it; existing orgs will return invalid_grant after enforcement.',
    remediation:
      'Migrate single-tenant server-to-server integrations to OAuth 2.0 Client Credentials Flow (using your My Domain token URL) or multi-org / certificate-backed automation to OAuth 2.0 JWT Bearer Flow via an External Client App.',
    languages: 'any',
    matchLine: (line) => GRANT_PASSWORD_RE.test(line),
  },
  {
    id: 'SF-OAUTH-002',
    title: 'OAuth 2.0 User-Agent / Hybrid User-Agent Flow (response_type=token)',
    track: 'oauth-retirement',
    deadline: '2027-02-20',
    baseRisk: 'critical',
    recommendedTarget: 'web_server_pkce',
    rationale:
      'Salesforce retires OAuth 2.0 User-Agent and Hybrid User-Agent Flows (implicit grant returning tokens in URL fragments) on 2027-02-20.',
    remediation:
      'Migrate SPAs, mobile, and browser-based apps to the OAuth 2.0 Web-Server Flow with PKCE (response_type=code + code_challenge/code_verifier) or Hybrid Web-Server Flow with PKCE.',
    languages: 'any',
    matchLine: (line, _index, lines) =>
      USER_AGENT_FLOW_RE.test(line) && hasFileHint(lines, SALESFORCE_HINT_RE),
  },
  {
    id: 'SF-OAUTH-003',
    title: 'Legacy global OAuth token endpoint (login/test.salesforce.com/services/oauth2/token)',
    track: 'oauth-retirement',
    deadline: '2027-02-20',
    baseRisk: 'high',
    recommendedTarget: 'client_credentials_or_jwt_bearer',
    rationale:
      'Direct calls to login.salesforce.com or test.salesforce.com token endpoints are commonly paired with the retiring Username-Password Flow. Client Credentials Flow requires your My Domain token URL (https://<domain>.my.salesforce.com/services/oauth2/token) and will fail on login/test.salesforce.com.',
    remediation:
      'Audit the grant_type sent to this endpoint. Switch Client Credentials to your org My Domain URL, or keep login/test.salesforce.com only as the JWT Bearer aud/token endpoint (or use My Domain).',
    languages: 'any',
    matchLine: (line) => LOGIN_OAUTH_ENDPOINT_RE.test(line),
  },
  {
    id: 'SF-CONFIG-001',
    title: 'Salesforce security token environment variable (SF_SECURITY_TOKEN / SALESFORCE_SECURITY_TOKEN)',
    track: 'shared-migration',
    deadline: '2027-02-20 (OAuth) / 2027-01-31 (SOAP)',
    baseRisk: 'high',
    recommendedTarget: 'client_credentials_or_jwt_bearer',
    rationale:
      'Static security tokens are only required by legacy Username-Password OAuth or SOAP API login() authentication — both of which are retiring. Leaving them wired implies a retiring auth path.',
    remediation:
      'Remove password + security token env vars after migrating to External Client App OAuth 2.0 Client Credentials (client_id + client_secret + My Domain) or JWT Bearer (client_id + username + RS256 private key).',
    languages: 'any',
    matchLine: (line) => SF_SECURITY_TOKEN_ENV_RE.test(line),
  },
  {
    id: 'SF-SOAP-001',
    title: 'Python simple_salesforce paired with security_token (uses SOAP login())',
    track: 'soap-login-retirement',
    deadline: "2027-01-31 (Prod) / Summer '27 (Full)",
    baseRisk: 'critical',
    recommendedTarget: 'jwt_bearer',
    rationale:
      'When instantiated with username, password, and security_token, simple_salesforce performs a SOAP Partner API login() call under the hood. SOAP login() is already unavailable in API v65.0+, requires "Use Any API Auth" since 2026-12-01, hits broad-IP / inactivity checks on 2027-01-31 (Prod), and permanently retires in Summer \'27.',
    remediation:
      'Authenticate first with OAuth 2.0 JWT Bearer Flow or Client Credentials Flow via an External Client App, then pass instance_url + session_id (access_token) directly to Salesforce(...).',
    languages: ['python'],
    matchLine: (line, index, lines) =>
      SECURITY_TOKEN_PARAM_RE.test(line) &&
      hasFileHint(lines, SIMPLE_SF_IMPORT_OR_CALL_RE) &&
      hasNearbyPattern(lines, index, 15, /Salesforce\s*\(|simple_salesforce|password/i),
  },
  {
    id: 'SF-SOAP-002',
    title: 'Direct SOAP API endpoint (/services/Soap/{u,c,s,...}/XX.X)',
    track: 'soap-login-retirement',
    deadline: "2027-01-31 (Prod) / Summer '27 (Full)",
    baseRisk: 'high',
    recommendedTarget: 'jwt_bearer',
    rationale:
      'Direct SOAP endpoints (especially v31.0–64.0) indicate legacy SOAP integrations. SOAP API login() is disabled in v65.0+, enforced with Use Any API Auth (2026-12-01), checked for broad IP/inactivity (2026-12-15 Sandbox / 2027-01-31 Prod), and permanently retired in Summer \'27.',
    remediation:
      'Keep SOAP data calls only if required, but replace SOAP login() with an OAuth 2.0 access token obtained via JWT Bearer Flow or Client Credentials Flow and pass it in the SessionHeader.',
    languages: 'any',
    matchLine: (line) => SOAP_ENDPOINT_RE.test(line),
  },
  {
    id: 'SF-SOAP-003',
    title: 'SOAP API login() XML envelope or SDK login() call',
    track: 'soap-login-retirement',
    deadline: "2027-01-31 (Prod) / Summer '27 (Full)",
    baseRisk: 'critical',
    recommendedTarget: 'jwt_bearer',
    rationale:
      'Legacy SOAP login() XML envelopes and SDK calls (e.g., JSforce conn.login(user, pass), PHP SforcePartnerClient->login()) fail without "Use Any API Auth" (2026-12-01), face 2027-01-31 prod restrictions, and retire permanently in Summer \'27.',
    remediation:
      'Replace login(username, password) with OAuth 2.0 Client Credentials Flow (My Domain) or JWT Bearer Flow (RS256 certificate) configured on an External Client App.',
    languages: ['node', 'python', 'php', 'go', 'xml', 'shell', 'other'],
    matchLine: (line, _index, lines) => {
      if (SOAP_LOGIN_ENVELOPE_RE.test(line)) return true;
      if (SDK_SOAP_LOGIN_CALL_RE.test(line) && hasFileHint(lines, SALESFORCE_HINT_RE)) {
        // Avoid flagging JWT-style zero-arg or empty-object `conn.login({})`
        if (/\.login\s*\(\s*(?:\{\s*\})?\s*\)/.test(line)) return false;
        return true;
      }
      return false;
    },
  },
  {
    id: 'SF-CONFIG-002',
    title: 'Generic Salesforce security_token parameter in code or config',
    track: 'shared-migration',
    deadline: '2027-02-20 (OAuth) / 2027-01-31 (SOAP)',
    baseRisk: 'medium',
    recommendedTarget: 'client_credentials_or_jwt_bearer',
    rationale:
      'A security_token parameter inside a Salesforce-related file strongly suggests legacy username+password+token auth that will break under the OAuth 2.0 (2027-02-20) or SOAP login() (2027-01-31 / Summer \'27) retirements.',
    remediation:
      'Confirm whether this line feeds an active integration; migrate credential acquisition to Client Credentials or JWT Bearer Flow and delete the token field.',
    languages: 'any',
    matchLine: (line, index, lines) => {
      if (SF_SECURITY_TOKEN_ENV_RE.test(line)) return false;
      if (!SECURITY_TOKEN_PARAM_RE.test(line)) return false;
      if (!hasFileHint(lines, SALESFORCE_HINT_RE)) return false;
      // Do not duplicate SF-SOAP-001 on the same line
      if (
        hasFileHint(lines, SIMPLE_SF_IMPORT_OR_CALL_RE) &&
        hasNearbyPattern(lines, index, 15, /Salesforce\s*\(|simple_salesforce|password/i)
      ) {
        return false;
      }
      return true;
    },
  },
];
