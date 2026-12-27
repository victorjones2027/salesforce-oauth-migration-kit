# Salesforce OAuth 2.0 & SOAP `login()` Migration Kit

Zero-dependency **Node.js 22+ TypeScript** offline static auditor and starter scaffold generator for two separate Salesforce authentication retirements:

| Track | What Retires | Official Enforcement Dates | Replacement |
|---|---|---|---|
| **OAuth 2.0 Flows** | Username-Password Flow (`grant_type=password`) and User-Agent / Hybrid User-Agent Flows (`response_type=token`) | **`2027-02-20`** (new orgs already blocked; existing orgs return `invalid_grant`) | **Client Credentials Flow** (single-org S2S, My Domain URL), **JWT Bearer Flow** (multi-org / cert-backed), or **Web-Server Flow with PKCE** (SPAs/browsers) |
| **SOAP API `login()`** | SOAP `login()` authentication (v31.0–64.0; already removed in v65.0+), including `simple_salesforce(username, password, security_token)` and JSforce `conn.login(user, pass)` | `2026-12-01` (`Use Any API Auth` enforced) · `2026-12-15` Sandbox / **`2027-01-31` Prod** (broad-IP token & 6-mo inactive check) · **Summer '27** (~June 2027 full removal) | OAuth 2.0 **JWT Bearer** or **Client Credentials** via an **External Client App (ECA)** |

> **Zero dependencies. Zero network calls. Zero credential access.**
> Runs 100% locally via `node --experimental-strip-types` and automatically masks passwords, security tokens, client secrets, session IDs, JWTs, and PEM private keys before emitting JSON or Markdown reports.

---

## Quick Start

Requires **Node.js >= 22.12.0** (no `npm install` needed).

### 1. Audit a local codebase (Node, Python, PHP, Go, config, XML)

```bash
# Print Markdown report to stdout
node --experimental-strip-types src/cli.ts scan /path/to/your-repo

# Or use the bin launcher
node bin/sf-oauth-migrate.mjs scan /path/to/your-repo --format both --out-dir ./audit

# Fail CI with exit code 2 if actionable runtime/config findings exist
node bin/sf-oauth-migrate.mjs scan /path/to/your-repo --format json --fail-on-findings
```

### 2. Generate zero-secret External Client App starter code

```bash
# Generates Node (fetch + node:crypto RS256), Python (stdlib / PyJWT),
# .env.example, and the async External Client App Admin Checklist
node bin/sf-oauth-migrate.mjs scaffold ./sf-migration-starter --flow both --lang both

# Single target examples
node bin/sf-oauth-migrate.mjs scaffold ./starter-cc --flow client-credentials --lang node
node bin/sf-oauth-migrate.mjs scaffold ./starter-jwt --flow jwt-bearer --lang python
```

### 3. Print the External Client App Admin Async Checklist

```bash
node bin/sf-oauth-migrate.mjs checklist
```

### 4. Run the test suite

```bash
npm test
# equivalent to: node --experimental-strip-types --test test/*.test.ts
```

---

## What the Auditor Detects

| Rule ID | Pattern | Track | Base Risk | Recommended Target |
|---|---|---|---|---|
| `SF-OAUTH-001` | `grant_type=password`, `grant_type: "password"`, PHP arrays, Go `url.Values` | `oauth-retirement` (`2027-02-20`) | `CRITICAL` | Client Credentials or JWT Bearer |
| `SF-OAUTH-002` | `response_type=token` / `response_type=token id_token` (User-Agent & Hybrid Flow) | `oauth-retirement` (`2027-02-20`) | `CRITICAL` | Web-Server Flow with PKCE |
| `SF-OAUTH-003` | `login.salesforce.com/services/oauth2/token` & `test.salesforce.com/services/oauth2/token` | `oauth-retirement` (`2027-02-20`) | `HIGH` | Client Credentials (My Domain!) or JWT Bearer |
| `SF-CONFIG-001` | `SF_SECURITY_TOKEN`, `SALESFORCE_SECURITY_TOKEN`, `SFDC_SECURITY_TOKEN` | `shared-migration` | `HIGH` | Client Credentials or JWT Bearer |
| `SF-SOAP-001` | Python `simple_salesforce` paired with `security_token` (calls SOAP `login()` internally) | `soap-login-retirement` (`2027-01-31` / Summer '27) | `CRITICAL` | JWT Bearer (or Client Credentials) |
| `SF-SOAP-002` | Direct `/services/Soap/{u,c,s,m,t}/XX.X` endpoints | `soap-login-retirement` (`2027-01-31` / Summer '27) | `HIGH` | JWT Bearer |
| `SF-SOAP-003` | SOAP `<login>` envelopes & SDK `login(user, pass)` calls (JSforce, PHP `SforcePartnerClient`, etc.) | `soap-login-retirement` (`2027-01-31` / Summer '27) | `CRITICAL` | JWT Bearer |
| `SF-CONFIG-002` | Generic `security_token` parameters inside Salesforce-related files | `shared-migration` | `MEDIUM` | Client Credentials or JWT Bearer |

**Smart Noise Reduction:** Matches inside code comments, Markdown/text docs, and test files/fixtures are downgraded to `ADVISORY` with a `falsePositiveHint` so teams fix production runtime paths first.

**Automatic Secret Masking:** Values assigned to passwords, security tokens, client secrets, session IDs, Bearer headers, XML `<password>` tags, JWT assertions, `3MVG9...` consumer keys, `00D...!` session IDs, and PEM private key blocks are replaced with `[REDACTED...]` markers while keeping env var lookups (e.g. `process.env.SF_PASSWORD`) readable.

---

## Important Gotcha: Client Credentials Requires Your My Domain URL

`login.salesforce.com` and `test.salesforce.com` **reject** `grant_type=client_credentials`. The generated Node and Python starters explicitly enforce using your org's My Domain endpoint:

- **Production:** `https://<your-my-domain>.my.salesforce.com/services/oauth2/token`
- **Sandbox:** `https://<your-my-domain>--<sandbox>.sandbox.my.salesforce.com/services/oauth2/token`

---

## Browsable Templates

Pre-generated zero-secret templates are checked directly into [`templates/`](templates/):

- [`templates/.env.example`](templates/.env.example)
- [`templates/external-client-app-checklist.md`](templates/external-client-app-checklist.md) (includes `openssl` RS256 cert commands)
- [`templates/node/jwt-bearer.ts`](templates/node/jwt-bearer.ts) & [`templates/node/client-credentials.ts`](templates/node/client-credentials.ts)
- [`templates/python/jwt_bearer.py`](templates/python/jwt_bearer.py) & [`templates/python/client_credentials.py`](templates/python/client_credentials.py)

## Official References

- Salesforce Help: *OAuth 2.0 Username-Password Flow Retirement* and *OAuth User-Agent / Hybrid User-Agent Flows Retirement* (`2027-02-20`)
- Salesforce Help: *Retirement of SOAP API `login()`* (API v65.0+ removal, `Use Any API Auth` `2026-12-01`, broad-IP / inactivity check `2026-12-15` Sandbox / `2027-01-31` Prod, full retirement Summer '27)
- Salesforce Setup: *External Client Apps* (OAuth 2.0 Client Credentials Flow & JWT Bearer Flow)

---

## License

## Async Migration Service

Need a tested, fixed-price async PR migrating your repository off retiring Salesforce OAuth 2.0 Password / User-Agent flows (zero meetings, zero real Salesforce credentials or org access ever requested)?

| Package | Price (USD) | Turnaround | Checkout |
| --- | --- | --- | --- |
| **Production Setup Pack & Priority Support** — checklist, config review & same-day async Q&A | **$49** | Same day | [Pay via Creem →](https://www.creem.io/product/prod_wruZuMHHoLCgZgMmSAb58) |
| **Done-For-You Migration Sprint (Async PR)** — drop-in adapter wiring, tests & rollback runbook | **$149** | 72h | [Pay via Creem →](https://www.creem.io/product/prod_5aRRJnZCU4jIUqDwNRQKH) |

- **Payment methods (USD fiat only):** Creem Instant Checkout (cards / Apple Pay / Google Pay) · PayPal · Payoneer · Upwork Direct Contracts.
- **After checkout / custom quotes:** Email `victorjones2027@gmail.com` with your order email + repo link.

## License

MIT © 2026 Victor Jones
