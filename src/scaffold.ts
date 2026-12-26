import fs from 'node:fs';
import path from 'node:path';
import type { ScaffoldFlow, ScaffoldLang, ScaffoldResult } from './types.ts';

export function buildEnvExample(): string {
  return `# Salesforce External Client App OAuth 2.0 Configuration
# NEVER commit a populated .env file or private key to source control.

# ---------------------------------------------------------------------------
# Shared: My Domain / Login URL
# ---------------------------------------------------------------------------
# For Client Credentials Flow, SF_MY_DOMAIN_URL is MANDATORY
# (login.salesforce.com and test.salesforce.com reject grant_type=client_credentials).
# Sandbox example: https://<my-domain>--<sandbox>.sandbox.my.salesforce.com
SF_MY_DOMAIN_URL=https://YOUR_MY_DOMAIN.my.salesforce.com

# For JWT Bearer Flow: https://login.salesforce.com (prod) or https://test.salesforce.com (sandbox)
SF_LOGIN_URL=https://login.salesforce.com

# Consumer Key from Setup -> External Client App Manager -> Settings -> OAuth Settings
SF_CLIENT_ID=YOUR_ECA_CONSUMER_KEY

# ---------------------------------------------------------------------------
# Option A: OAuth 2.0 Client Credentials Flow (single-org server-to-server)
# ---------------------------------------------------------------------------
# Consumer Secret from your External Client App (keep in a secret manager)
SF_CLIENT_SECRET=YOUR_ECA_CONSUMER_SECRET

# ---------------------------------------------------------------------------
# Option B: OAuth 2.0 JWT Bearer Flow (certificate-backed / multi-user)
# ---------------------------------------------------------------------------
# Salesforce username of the pre-authorized integration user
SF_USERNAME=integration-user@your-company.example
# Path to unencrypted PKCS#8 RSA private key (PEM) generated via openssl
SF_PRIVATE_KEY_PATH=./certs/jwt-signing-pkcs8.key
# Optional: inline PEM content (use \\n for newlines if injected by secret manager)
# SF_PRIVATE_KEY=
`;
}

export function buildAdminChecklist(): string {
  return `# Salesforce External Client App (ECA) — Async Admin Setup Checklist

Use this checklist to prepare Salesforce for **OAuth 2.0 JWT Bearer Flow** or **OAuth 2.0 Client Credentials Flow** without sharing any live credentials or passwords with external contractors.

## Why Two Different Deadlines Matter

- **2027-02-20 (OAuth 2.0 Retirement):** OAuth 2.0 Username-Password Flow (\`grant_type=password\`) and User-Agent / Hybrid User-Agent Flows (\`response_type=token\`) are enforced globally. Existing orgs start returning \`invalid_grant\`.
- **SOAP API \`login()\` Track (separate):** \`Use Any API Auth\` enforced \`2026-12-01\`; broad-IP token & 6-month inactivity checks \`2026-12-15\` (Sandbox) / \`2027-01-31\` (Production); permanent retirement in **Summer '27** (~June 2027; already removed in API v65.0+).

---

## Step 1 — Choose the Right Flow

| Use Case | Recommended Flow | Token URL | Needs OpenSSL Cert? |
|---|---|---|---|
| Single-org headless worker / cron / ETL / backend | **Client Credentials Flow** | \`https://<my-domain>.my.salesforce.com/services/oauth2/token\` (**must be My Domain**) | No |
| Multi-org SaaS, certificate-only security policy, or impersonating pre-authorized users | **JWT Bearer Flow** | \`https://login.salesforce.com/services/oauth2/token\` (or \`test.salesforce.com\` for sandbox) | **Yes (RS256)** |
| Browser SPA / mobile / interactive user login | **Web-Server Flow with PKCE** | \`https://<my-domain>.my.salesforce.com/services/oauth2/authorize\` + \`/token\` | No |

---

## Step 2 — Generate Self-Signed Certificate (JWT Bearer Flow Only)

Run locally in a secure folder (never commit \`.key\` files to Git!):

\`\`\`bash
mkdir -p certs

# 1. Generate a 2048-bit RSA private key + X.509 public certificate (valid 730 days)
openssl req -x509 -newkey rsa:2048 -nodes \\
  -keyout certs/jwt-signing.key \\
  -out certs/jwt-signing.crt \\
  -days 730 \\
  -subj "/CN=SalesforceJWTSigningCert"

# 2. Convert the private key to unencrypted PKCS#8 PEM format
openssl pkcs8 -topk8 -nocrypt \\
  -in certs/jwt-signing.key \\
  -out certs/jwt-signing-pkcs8.key

# 3. Restrict local key permissions (Linux/macOS)
chmod 600 certs/jwt-signing.key certs/jwt-signing-pkcs8.key
\`\`\`

- **Upload to Salesforce:** \`certs/jwt-signing.crt\` (public certificate only).
- **Store in your secret manager / runtime env:** \`certs/jwt-signing-pkcs8.key\` (never email or commit it).

---

## Step 3 — Create & Configure the External Client App (ECA)

1. In Salesforce Setup, open **Quick Find** → **External Client App Manager** → **New External Client App**.
2. Fill in **Basic Information** (App Name, Contact Email); keep Distribution State as **Local**.
3. Expand **API (Enable OAuth Settings)** and check **Enable OAuth**:
   - **Callback URL:** \`https://localhost:1717/OauthRedirect\` (required placeholder for headless flows; for Web-Server PKCE use your real HTTPS callback).
   - **Selected OAuth Scopes:** add \`Manage user data via APIs (api)\` and (for JWT Bearer if needed) \`Perform requests at any time (refresh_token, offline_access)\`.
4. Under **Flow Enablement**:
   - *Client Credentials:* check **Enable Client Credentials Flow**.
   - *JWT Bearer:* check **Enable JWT Bearer Flow** (or **Use digital signatures**) and upload \`certs/jwt-signing.crt\`.
5. Click **Create**.

---

## Step 4 — Policies & Pre-Authorization (Most Common Cause of \`invalid_grant\`)

1. Open the new ECA in **External Client App Manager** → **Policies** tab → **Edit**.
2. Set **Permitted Users** to **Admin approved users are pre-authorized**.
3. *(Client Credentials only)* Assign the **Run As** dedicated Integration User (recommended: least-privilege **Salesforce API Only System Integrations** profile + custom Permission Set).
4. Click **Save**.
5. Assign the ECA to the integration user's **Permission Set** or **Profile**:
   - Setup → **Permission Sets** → select your integration Permission Set → **External Client App Access** (or **Assigned Connected Apps**) → add the new ECA.
6. Verify your **My Domain URL** under Setup → **My Domain** → **Current My Domain URL**.

---

## Step 5 — Async Cutover & Verification (Zero Shared Passwords)

- [ ] Copy \`.env.example\` to your deployment secret manager (do NOT commit \`.env\`).
- [ ] Populate \`SF_CLIENT_ID\`, \`SF_MY_DOMAIN_URL\`, and either \`SF_CLIENT_SECRET\` (Client Credentials) or \`SF_USERNAME\` + \`SF_PRIVATE_KEY_PATH\` (JWT Bearer).
- [ ] Test in **Sandbox first** (\`--sandbox\` or \`test.salesforce.com\` / \`*.sandbox.my.salesforce.com\`).
- [ ] Confirm Login History shows the new OAuth flow instead of Username-Password or SOAP \`login()\`.
- [ ] Remove legacy \`SF_PASSWORD\` and \`SF_SECURITY_TOKEN\` variables and rotate the old integration user password/token.
- [ ] Schedule a calendar reminder 30 days before \`jwt-signing.crt\` expiry (730 days) for zero-downtime cert rotation.
`;
}

export function buildNodeJwtBearerTemplate(): string {
  return `// Zero-dependency Node.js 22+ OAuth 2.0 JWT Bearer Flow starter (fetch + node:crypto RS256).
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
    .replace(/\\+/g, '-')
    .replace(/\\//g, '_');
}

export function buildSignedJwtAssertion(config: JwtBearerConfig, nowEpochSec = Math.floor(Date.now() / 1000)): string {
  const ttl = Math.min(config.expiresInSeconds ?? 180, 180);
  const header = { alg: 'RS256', typ: 'JWT' };
  const payload = {
    iss: config.clientId,
    sub: config.username,
    aud: config.loginUrl.replace(/\\/+$/, ''),
    exp: nowEpochSec + ttl,
  };

  const signingInput = \`\${base64UrlEncode(JSON.stringify(header))}.\${base64UrlEncode(JSON.stringify(payload))}\`;
  const signer = crypto.createSign('RSA-SHA256');
  signer.update(signingInput);
  signer.end();
  const signature = signer.sign(config.privateKeyPem);
  return \`\${signingInput}.\${base64UrlEncode(signature)}\`;
}

export async function requestJwtBearerToken(config: JwtBearerConfig): Promise<SalesforceTokenResponse> {
  const tokenEndpoint = \`\${config.loginUrl.replace(/\\/+$/, '')}/services/oauth2/token\`;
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
    throw new Error(\`Salesforce JWT Bearer token request failed (\${response.status}): \${errorText}\`);
  }

  return (await response.json()) as SalesforceTokenResponse;
}

// Direct CLI smoke-test (reads strictly from environment variables; never hardcode secrets)
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const loginUrl = process.env.SF_LOGIN_URL ?? 'https://login.salesforce.com';
  const clientId = process.env.SF_CLIENT_ID;
  const username = process.env.SF_USERNAME;
  const privateKeyPem =
    process.env.SF_PRIVATE_KEY?.replace(/\\\\n/g, '\\n') ??
    (process.env.SF_PRIVATE_KEY_PATH ? fs.readFileSync(process.env.SF_PRIVATE_KEY_PATH, 'utf8') : undefined);

  if (!clientId || !username || !privateKeyPem) {
    throw new Error('Set SF_CLIENT_ID, SF_USERNAME, and SF_PRIVATE_KEY or SF_PRIVATE_KEY_PATH.');
  }

  const token = await requestJwtBearerToken({ loginUrl, clientId, username, privateKeyPem });
  console.log(\`Authenticated successfully. instance_url=\${token.instance_url} token_type=\${token.token_type}\`);
}
`;
}

export function buildNodeClientCredentialsTemplate(): string {
  return `import { pathToFileURL } from 'node:url';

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
  const normalized = url.replace(/\\/+$/, '');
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
  const tokenEndpoint = \`\${baseUrl}/services/oauth2/token\`;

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
    throw new Error(\`Salesforce Client Credentials token request failed (\${response.status}): \${errorText}\`);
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
  console.log(\`Authenticated successfully. instance_url=\${token.instance_url} token_type=\${token.token_type}\`);
}
`;
}

export function buildPythonClientCredentialsTemplate(): string {
  return `"""Salesforce OAuth 2.0 Client Credentials Flow starter (Python stdlib only).

Drop-in replacement for legacy simple_salesforce(username, password, security_token)
or grant_type=password scripts. Requires your org's My Domain URL.
"""

from __future__ import annotations

import json
import os
import urllib.parse
import urllib.request


def request_client_credentials_token(
    my_domain_url: str,
    client_id: str,
    client_secret: str,
) -> dict:
    base_url = my_domain_url.rstrip("/")
    if base_url.endswith(("login.salesforce.com", "test.salesforce.com")):
        raise ValueError(
            "Client Credentials Flow requires your My Domain URL "
            "(https://<domain>.my.salesforce.com), not login/test.salesforce.com."
        )

    endpoint = f"{base_url}/services/oauth2/token"
    payload = urllib.parse.urlencode(
        {
            "grant_type": "client_credentials",
            "client_id": client_id,
            "client_secret": client_secret,
        }
    ).encode("utf-8")

    req = urllib.request.Request(
        endpoint,
        data=payload,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.loads(resp.read().decode("utf-8"))


if __name__ == "__main__":
    token = request_client_credentials_token(
        my_domain_url=os.environ["SF_MY_DOMAIN_URL"],
        client_id=os.environ["SF_CLIENT_ID"],
        client_secret=os.environ["SF_CLIENT_SECRET"],
    )
    print(f"Authenticated: instance_url={token['instance_url']} token_type={token.get('token_type')}")

    # Optional: pass directly into simple_salesforce (bypasses retired SOAP login()):
    # from simple_salesforce import Salesforce
    # sf = Salesforce(instance_url=token["instance_url"], session_id=token["access_token"], sf_version="65.0")
`;
}

export function buildPythonJwtBearerTemplate(): string {
  return `"""Salesforce OAuth 2.0 JWT Bearer Flow starter (Python).

Requires PyJWT + cryptography for RS256 signing:
    pip install "PyJWT[crypto]"

Alternatively, if you want zero third-party Python packages, you can sign the RS256
assertion by shelling out to \`openssl dgst -sha256 -sign jwt-signing-pkcs8.key\`.
"""

from __future__ import annotations

import json
import os
import time
import urllib.parse
import urllib.request
from pathlib import Path

try:
    import jwt  # type: ignore[import-not-found]
except ImportError as exc:
    raise SystemExit(
        'PyJWT with cryptography is required: install via \`pip install "PyJWT[crypto]"\` '
        "(or sign via openssl dgst -sha256 -sign)."
    ) from exc


def request_jwt_bearer_token(
    login_url: str,
    client_id: str,
    username: str,
    private_key_pem: str,
    expires_in_seconds: int = 180,
) -> dict:
    base_url = login_url.rstrip("/")
    now = int(time.time())
    assertion = jwt.encode(
        {
            "iss": client_id,
            "sub": username,
            "aud": base_url,
            "exp": now + min(expires_in_seconds, 180),
        },
        private_key_pem,
        algorithm="RS256",
    )

    payload = urllib.parse.urlencode(
        {
            "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
            "assertion": assertion,
        }
    ).encode("utf-8")

    req = urllib.request.Request(
        f"{base_url}/services/oauth2/token",
        data=payload,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.loads(resp.read().decode("utf-8"))


if __name__ == "__main__":
    private_key = os.environ.get("SF_PRIVATE_KEY")
    if private_key:
        private_key = private_key.replace("\\\\n", "\\n")
    else:
        private_key = Path(os.environ["SF_PRIVATE_KEY_PATH"]).read_text(encoding="utf-8")

    token = request_jwt_bearer_token(
        login_url=os.environ.get("SF_LOGIN_URL", "https://login.salesforce.com"),
        client_id=os.environ["SF_CLIENT_ID"],
        username=os.environ["SF_USERNAME"],
        private_key_pem=private_key,
    )
    print(f"Authenticated: instance_url={token['instance_url']} token_type={token.get('token_type')}")

    # Optional: pass directly into simple_salesforce (bypasses retired SOAP login()):
    # from simple_salesforce import Salesforce
    # sf = Salesforce(instance_url=token["instance_url"], session_id=token["access_token"], sf_version="65.0")
`;
}

function writeFileSafe(filePath: string, content: string, written: string[]): void {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  fs.writeFileSync(filePath, content, 'utf8');
  written.push(filePath);
}

export function generateScaffold(
  outDir: string,
  flow: ScaffoldFlow = 'both',
  lang: ScaffoldLang = 'both',
): ScaffoldResult {
  const resolvedOut = path.resolve(outDir);
  const filesWritten: string[] = [];

  writeFileSafe(path.join(resolvedOut, '.env.example'), buildEnvExample(), filesWritten);
  writeFileSafe(
    path.join(resolvedOut, 'external-client-app-checklist.md'),
    buildAdminChecklist(),
    filesWritten,
  );

  const wantNode = lang === 'node' || lang === 'both';
  const wantPython = lang === 'python' || lang === 'both';
  const wantJwt = flow === 'jwt-bearer' || flow === 'both';
  const wantCc = flow === 'client-credentials' || flow === 'both';

  if (wantNode && wantJwt) {
    writeFileSafe(path.join(resolvedOut, 'node', 'jwt-bearer.ts'), buildNodeJwtBearerTemplate(), filesWritten);
  }
  if (wantNode && wantCc) {
    writeFileSafe(
      path.join(resolvedOut, 'node', 'client-credentials.ts'),
      buildNodeClientCredentialsTemplate(),
      filesWritten,
    );
  }
  if (wantPython && wantJwt) {
    writeFileSafe(path.join(resolvedOut, 'python', 'jwt_bearer.py'), buildPythonJwtBearerTemplate(), filesWritten);
  }
  if (wantPython && wantCc) {
    writeFileSafe(
      path.join(resolvedOut, 'python', 'client_credentials.py'),
      buildPythonClientCredentialsTemplate(),
      filesWritten,
    );
  }

  return {
    outDir: resolvedOut,
    filesWritten,
    flow,
    lang,
  };
}
