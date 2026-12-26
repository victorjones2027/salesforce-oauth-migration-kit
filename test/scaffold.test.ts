import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import test from 'node:test';
import { generateScaffold } from '../src/scaffold.ts';

test('generates zero-secret Node/Python scaffolds, .env.example, and OpenSSL ECA checklist', async () => {
  const outDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sf-oauth-scaffold-'));
  try {
    const result = generateScaffold(outDir, 'both', 'both');
    assert.equal(result.filesWritten.length, 6);

    const expectedRelPaths = [
      '.env.example',
      'external-client-app-checklist.md',
      'node/jwt-bearer.ts',
      'node/client-credentials.ts',
      'python/jwt_bearer.py',
      'python/client_credentials.py',
    ];
    for (const rel of expectedRelPaths) {
      assert.ok(fs.existsSync(path.join(outDir, rel)), `Missing scaffold file: ${rel}`);
    }

    const checklist = fs.readFileSync(path.join(outDir, 'external-client-app-checklist.md'), 'utf8');
    assert.match(checklist, /openssl req -x509 -newkey rsa:2048/);
    assert.match(checklist, /openssl pkcs8 -topk8 -nocrypt/);
    assert.match(checklist, /External Client App/);
    assert.match(checklist, /2027-02-20/);
    assert.match(checklist, /2027-01-31/);
    assert.match(checklist, /Summer '27/);

    const envExample = fs.readFileSync(path.join(outDir, '.env.example'), 'utf8');
    assert.match(envExample, /SF_MY_DOMAIN_URL=/);
    assert.match(envExample, /SF_CLIENT_ID=/);
    assert.match(envExample, /SF_CLIENT_SECRET=/);
    assert.match(envExample, /SF_PRIVATE_KEY_PATH=/);
    assert.ok(!envExample.includes('-----BEGIN'));

    // Verify generated Node JWT Bearer module executes cleanly and signs valid RS256 assertions
    const jwtModulePath = path.join(outDir, 'node', 'jwt-bearer.ts');
    const jwtMod = (await import(pathToFileURL(jwtModulePath).href)) as {
      buildSignedJwtAssertion: (cfg: {
        loginUrl: string;
        clientId: string;
        username: string;
        privateKeyPem: string;
      }, now?: number) => string;
    };

    const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', {
      modulusLength: 2048,
      publicKeyEncoding: { type: 'spki', format: 'pem' },
      privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    });

    const assertion = jwtMod.buildSignedJwtAssertion(
      {
        loginUrl: 'https://login.salesforce.com',
        clientId: 'demo-consumer-key',
        username: 'ops@example.com',
        privateKeyPem: privateKey,
      },
      1766700000,
    );

    const parts = assertion.split('.');
    assert.equal(parts.length, 3);
    const [headerB64, payloadB64, sigB64] = parts;
    const header = JSON.parse(Buffer.from(headerB64!, 'base64url').toString('utf8')) as { alg: string };
    const payload = JSON.parse(Buffer.from(payloadB64!, 'base64url').toString('utf8')) as {
      iss: string;
      sub: string;
      aud: string;
      exp: number;
    };
    assert.equal(header.alg, 'RS256');
    assert.equal(payload.iss, 'demo-consumer-key');
    assert.equal(payload.sub, 'ops@example.com');
    assert.equal(payload.aud, 'https://login.salesforce.com');
    assert.equal(payload.exp, 1766700180);

    const verifier = crypto.createVerify('RSA-SHA256');
    verifier.update(`${headerB64}.${payloadB64}`);
    verifier.end();
    assert.equal(verifier.verify(publicKey, Buffer.from(sigB64!, 'base64url')), true);

    // Verify generated Node Client Credentials module rejects login.salesforce.com
    const ccModulePath = path.join(outDir, 'node', 'client-credentials.ts');
    const ccMod = (await import(pathToFileURL(ccModulePath).href)) as {
      requestClientCredentialsToken: (cfg: {
        myDomainUrl: string;
        clientId: string;
        clientSecret: string;
      }) => Promise<unknown>;
    };
    await assert.rejects(
      ccMod.requestClientCredentialsToken({
        myDomainUrl: 'https://login.salesforce.com',
        clientId: 'id',
        clientSecret: 'secret',
      }),
      /My Domain URL/,
    );
  } finally {
    fs.rmSync(outDir, { recursive: true, force: true });
  }
});
