import { pathToFileURL } from 'node:url';

// Zero-dependency Node.js 22+ OAuth 2.0 Client Credentials Flow starter.
// IMPORTANT: Salesforce requires your My Domain URL (NOT login.salesforce.com or test.salesforce.com).

export interface ClientCredentialsConfig {
  myDomainUrl: string; // e.g. https://your-domain.my.salesforce.com
  clientId: string; // External Client App Consumer Key
  clientSecret: string; // External Client App Consumer Secret
}

export interface SalesforceTokenResponse {
  access_token: string;
  instance_url: string;
  id: string;
  token_type: string;
  issued_at: string;
  scope?: string;
}

function assertMyDomainUrl(url: string): string {
  const normalized = url.replace(/\/+$/, '');
  const parsed = new URL(normalized);
  if (parsed.hostname === 'login.salesforce.com' || parsed.hostname === 'test.salesforce.com') {
    throw new Error(
      'Client Credentials Flow requires your My Domain URL (https://<domain>.my.salesforce.com), not login/test.salesforce.com.',
    );
  }
  return normalized;
}

export async function requestClientCredentialsToken(
  config: ClientCredentialsConfig,
): Promise<SalesforceTokenResponse> {
  const baseUrl = assertMyDomainUrl(config.myDomainUrl);
  const tokenEndpoint = `${baseUrl}/services/oauth2/token`;

  const body = new URLSearchParams({
    grant_type: 'client_credentials',
    client_id: config.clientId,
    client_secret: config.clientSecret,
  });

  const response = await fetch(tokenEndpoint, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body,
  });

  if (!response.ok) {
    const errorText = await response.text();
    throw new Error(`Salesforce Client Credentials token request failed (${response.status}): ${errorText}`);
  }

  return (await response.json()) as SalesforceTokenResponse;
}

// Direct CLI smoke-test (reads strictly from environment variables; never hardcode secrets)
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const myDomainUrl = process.env.SF_MY_DOMAIN_URL;
  const clientId = process.env.SF_CLIENT_ID;
  const clientSecret = process.env.SF_CLIENT_SECRET;

  if (!myDomainUrl || !clientId || !clientSecret) {
    throw new Error('Set SF_MY_DOMAIN_URL, SF_CLIENT_ID, and SF_CLIENT_SECRET.');
  }

  const token = await requestClientCredentialsToken({ myDomainUrl, clientId, clientSecret });
  console.log(`Authenticated successfully. instance_url=${token.instance_url} token_type=${token.token_type}`);
}
