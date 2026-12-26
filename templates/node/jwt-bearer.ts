// Zero-dependency Node.js 22+ OAuth 2.0 JWT Bearer Flow starter (fetch + node:crypto RS256).
// Run with: node --experimental-strip-types jwt-bearer.ts (or import requestJwtBearerToken).
import crypto from 'node:crypto';
import fs from 'node:fs';
import { pathToFileURL } from 'node:url';

export interface JwtBearerConfig {
  loginUrl: string; // https://login.salesforce.com (prod) or https://test.salesforce.com (sandbox)
  clientId: string; // External Client App Consumer Key
  username: string; // Pre-authorized Salesforce integration username
  privateKeyPem: string; // Unencrypted PKCS#8 RSA private key PEM
  expiresInSeconds?: number; // Max 180 seconds allowed by Salesforce
}

export interface SalesforceTokenResponse {
  access_token: string;
  instance_url: string;
  id: string;
  token_type: string;
  scope?: string;
}

function base64UrlEncode(input: string | Buffer): string {
  return Buffer.from(input)
    .toString('base64')
    .replace(/=/g, '')
    .replace(/\+/g, '-')
    .replace(/\//g, '_');
}

export function buildSignedJwtAssertion(config: JwtBearerConfig, nowEpochSec = Math.floor(Date.now() / 1000)): string {
  const ttl = Math.min(config.expiresInSeconds ?? 180, 180);
  const header = { alg: 'RS256', typ: 'JWT' };
  const payload = {
    iss: config.clientId,
    sub: config.username,
    aud: config.loginUrl.replace(/\/+$/, ''),
    exp: nowEpochSec + ttl,
  };

  const signingInput = `${base64UrlEncode(JSON.stringify(header))}.${base64UrlEncode(JSON.stringify(payload))}`;
  const signer = crypto.createSign('RSA-SHA256');
  signer.update(signingInput);
  signer.end();
  const signature = signer.sign(config.privateKeyPem);
  return `${signingInput}.${base64UrlEncode(signature)}`;
}

export async function requestJwtBearerToken(config: JwtBearerConfig): Promise<SalesforceTokenResponse> {
  const tokenEndpoint = `${config.loginUrl.replace(/\/+$/, '')}/services/oauth2/token`;
  const assertion = buildSignedJwtAssertion(config);

  const body = new URLSearchParams({
    grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer',
    assertion,
  });

  const response = await fetch(tokenEndpoint, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body,
  });

  if (!response.ok) {
    const errorText = await response.text();
    throw new Error(`Salesforce JWT Bearer token request failed (${response.status}): ${errorText}`);
  }

  return (await response.json()) as SalesforceTokenResponse;
}

// Direct CLI smoke-test (reads strictly from environment variables; never hardcode secrets)
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const loginUrl = process.env.SF_LOGIN_URL ?? 'https://login.salesforce.com';
  const clientId = process.env.SF_CLIENT_ID;
  const username = process.env.SF_USERNAME;
  const privateKeyPem =
    process.env.SF_PRIVATE_KEY?.replace(/\\n/g, '\n') ??
    (process.env.SF_PRIVATE_KEY_PATH ? fs.readFileSync(process.env.SF_PRIVATE_KEY_PATH, 'utf8') : undefined);

  if (!clientId || !username || !privateKeyPem) {
    throw new Error('Set SF_CLIENT_ID, SF_USERNAME, and SF_PRIVATE_KEY or SF_PRIVATE_KEY_PATH.');
  }

  const token = await requestJwtBearerToken({ loginUrl, clientId, username, privateKeyPem });
  console.log(`Authenticated successfully. instance_url=${token.instance_url} token_type=${token.token_type}`);
}
