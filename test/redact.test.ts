import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import test from 'node:test';
import { redactSecrets, sanitizeSnippet } from '../src/redact.ts';

test('redacts form-encoded password and security token literals', () => {
  const raw = 'grant_type=password&username=ops@acme.io&password=SuperSecret99!&client_secret=abc123def456';
  const res = redactSecrets(raw);
  assert.equal(res.redacted, true);
  assert.ok(!res.text.includes('SuperSecret99!'));
  assert.ok(!res.text.includes('abc123def456'));
  assert.match(res.text, /password=\[REDACTED\]/);
  assert.match(res.text, /client_secret=\[REDACTED\]/);
});

test('redacts .env style SF_SECURITY_TOKEN and SF_PASSWORD values', () => {
  const line1 = 'SF_SECURITY_TOKEN=Zz9xYzAbCdEfGhIjKlMnOpQr';
  const line2 = 'SALESFORCE_PASSWORD="MyRealPassword!2026"';
  const r1 = redactSecrets(line1);
  const r2 = redactSecrets(line2);
  assert.equal(r1.redacted, true);
  assert.ok(!r1.text.includes('Zz9xYzAbCdEfGhIjKlMnOpQr'));
  assert.equal(r2.redacted, true);
  assert.ok(!r2.text.includes('MyRealPassword!2026'));
});

test('redacts XML password tags, Bearer tokens, JWTs, SF session IDs, and PEM private keys', () => {
  const { privateKey } = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });

  const pemRes = redactSecrets(privateKey);
  assert.equal(pemRes.redacted, true);
  assert.equal(pemRes.text.trim(), '[REDACTED_PRIVATE_KEY]');
  assert.ok(!pemRes.text.includes('BEGIN'));

  const xmlRes = redactSecrets('<urn:password>RawPassPlusToken123</urn:password>');
  assert.equal(xmlRes.redacted, true);
  assert.equal(xmlRes.text, '<urn:password>[REDACTED]</urn:password>');

  const sfToken = '00D5g00000AbCdE!ARoAQKfakeSessionTokenValue123456';
  const tokRes = redactSecrets(`Authorization: Bearer ${sfToken}`);
  assert.equal(tokRes.redacted, true);
  assert.ok(!tokRes.text.includes('ARoAQKfakeSessionTokenValue123456'));

  const fakeJwt = 'eyJhbGciOiJSUzI1NiJ9.eyJpc3MiOiIzTVZHOXNhbXBsZSJ9.c2lnbmF0dXJlMTIzNDU2Nzg5';
  const jwtRes = redactSecrets(`assertion=${fakeJwt}`);
  assert.equal(jwtRes.redacted, true);
  assert.ok(!jwtRes.text.includes('eyJhbGciOiJSUzI1NiJ9'));
});

test('preserves env lookups and placeholders without unnecessary redaction', () => {
  const snippet = "const body = { grant_type: 'password', password: process.env.SF_PASSWORD, security_token: YOUR_SECURITY_TOKEN };";
  const res = sanitizeSnippet(snippet);
  assert.equal(res.redacted, false);
  assert.ok(res.text.includes('process.env.SF_PASSWORD'));
  assert.ok(res.text.includes('YOUR_SECURITY_TOKEN'));
});

test('redacts literal password in SDK login() calls and simple_salesforce kwargs', () => {
  const jsRes = redactSecrets("await conn.login('svc@acme.io', 'UltraPass123Token456');");
  assert.equal(jsRes.redacted, true);
  assert.ok(!jsRes.text.includes('UltraPass123Token456'));
  assert.match(jsRes.text, /\[REDACTED\]/);

  const pyRes = redactSecrets("sf = Salesforce(username='ops@acme.io', password='PyPassValue!', security_token='TokValue9876')");
  assert.equal(pyRes.redacted, true);
  assert.ok(!pyRes.text.includes('PyPassValue!'));
  assert.ok(!pyRes.text.includes('TokValue9876'));
});
