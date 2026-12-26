# Salesforce External Client App (ECA) — Async Admin Setup Checklist

Use this checklist to prepare Salesforce for **OAuth 2.0 JWT Bearer Flow** or **OAuth 2.0 Client Credentials Flow** without sharing any live credentials or passwords with external contractors.

## Why Two Different Deadlines Matter

- **2027-02-20 (OAuth 2.0 Retirement):** OAuth 2.0 Username-Password Flow (`grant_type=password`) and User-Agent / Hybrid User-Agent Flows (`response_type=token`) are enforced globally. Existing orgs start returning `invalid_grant`.
- **SOAP API `login()` Track (separate):** `Use Any API Auth` enforced `2026-12-01`; broad-IP token & 6-month inactivity checks `2026-12-15` (Sandbox) / `2027-01-31` (Production); permanent retirement in **Summer '27** (~June 2027; already removed in API v65.0+).

---

## Step 1 — Choose the Right Flow

| Use Case | Recommended Flow | Token URL | Needs OpenSSL Cert? |
|---|---|---|---|
| Single-org headless worker / cron / ETL / backend | **Client Credentials Flow** | `https://<my-domain>.my.salesforce.com/services/oauth2/token` (**must be My Domain**) | No |
| Multi-org SaaS, certificate-only security policy, or impersonating pre-authorized users | **JWT Bearer Flow** | `https://login.salesforce.com/services/oauth2/token` (or `test.salesforce.com` for sandbox) | **Yes (RS256)** |
| Browser SPA / mobile / interactive user login | **Web-Server Flow with PKCE** | `https://<my-domain>.my.salesforce.com/services/oauth2/authorize` + `/token` | No |

---

## Step 2 — Generate Self-Signed Certificate (JWT Bearer Flow Only)

Run locally in a secure folder (never commit `.key` files to Git!):

```bash
mkdir -p certs

# 1. Generate a 2048-bit RSA private key + X.509 public certificate (valid 730 days)
openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout certs/jwt-signing.key \
  -out certs/jwt-signing.crt \
  -days 730 \
  -subj "/CN=SalesforceJWTSigningCert"

# 2. Convert the private key to unencrypted PKCS#8 PEM format
openssl pkcs8 -topk8 -nocrypt \
  -in certs/jwt-signing.key \
  -out certs/jwt-signing-pkcs8.key

# 3. Restrict local key permissions (Linux/macOS)
chmod 600 certs/jwt-signing.key certs/jwt-signing-pkcs8.key
```

- **Upload to Salesforce:** `certs/jwt-signing.crt` (public certificate only).
- **Store in your secret manager / runtime env:** `certs/jwt-signing-pkcs8.key` (never email or commit it).

---

## Step 3 — Create & Configure the External Client App (ECA)

1. In Salesforce Setup, open **Quick Find** → **External Client App Manager** → **New External Client App**.
2. Fill in **Basic Information** (App Name, Contact Email); keep Distribution State as **Local**.
3. Expand **API (Enable OAuth Settings)** and check **Enable OAuth**:
   - **Callback URL:** `https://localhost:1717/OauthRedirect` (required placeholder for headless flows; for Web-Server PKCE use your real HTTPS callback).
   - **Selected OAuth Scopes:** add `Manage user data via APIs (api)` and (for JWT Bearer if needed) `Perform requests at any time (refresh_token, offline_access)`.
4. Under **Flow Enablement**:
   - *Client Credentials:* check **Enable Client Credentials Flow**.
   - *JWT Bearer:* check **Enable JWT Bearer Flow** (or **Use digital signatures**) and upload `certs/jwt-signing.crt`.
5. Click **Create**.

---

## Step 4 — Policies & Pre-Authorization (Most Common Cause of `invalid_grant`)

1. Open the new ECA in **External Client App Manager** → **Policies** tab → **Edit**.
2. Set **Permitted Users** to **Admin approved users are pre-authorized**.
3. *(Client Credentials only)* Assign the **Run As** dedicated Integration User (recommended: least-privilege **Salesforce API Only System Integrations** profile + custom Permission Set).
4. Click **Save**.
5. Assign the ECA to the integration user's **Permission Set** or **Profile**:
   - Setup → **Permission Sets** → select your integration Permission Set → **External Client App Access** (or **Assigned Connected Apps**) → add the new ECA.
6. Verify your **My Domain URL** under Setup → **My Domain** → **Current My Domain URL**.

---

## Step 5 — Async Cutover & Verification (Zero Shared Passwords)

- [ ] Copy `.env.example` to your deployment secret manager (do NOT commit `.env`).
- [ ] Populate `SF_CLIENT_ID`, `SF_MY_DOMAIN_URL`, and either `SF_CLIENT_SECRET` (Client Credentials) or `SF_USERNAME` + `SF_PRIVATE_KEY_PATH` (JWT Bearer).
- [ ] Test in **Sandbox first** (`--sandbox` or `test.salesforce.com` / `*.sandbox.my.salesforce.com`).
- [ ] Confirm Login History shows the new OAuth flow instead of Username-Password or SOAP `login()`.
- [ ] Remove legacy `SF_PASSWORD` and `SF_SECURITY_TOKEN` variables and rotate the old integration user password/token.
- [ ] Schedule a calendar reminder 30 days before `jwt-signing.crt` expiry (730 days) for zero-downtime cert rotation.
