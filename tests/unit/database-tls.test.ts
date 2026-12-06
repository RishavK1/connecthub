import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, X509Certificate } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { createPool } from '../../packages/database/src/index.ts';

test('RDS public CA bundle parses as CA certificates and pg loads it without disabling full TLS verification', async () => {
  const bundle = readFileSync('infra/aws/rds-global-bundle.pem');
  const certificates = bundle.toString().match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g) ?? [];
  assert.ok(certificates.length > 0);
  for (const pem of certificates) assert.equal(new X509Certificate(pem).ca, true);
  assert.equal(bundle.includes(Buffer.from('PRIVATE KEY')), false);
  const pool = createPool('postgresql://synthetic:synthetic@db.example.test/connecthub?sslmode=verify-full&sslrootcert=infra/aws/rds-global-bundle.pem');
  try {
    // Pool parses its connection string lazily when constructing a client.
    // Construct that same installed pg client, without opening a connection.
    const { Client }: typeof import('pg') = createRequire(new URL('../../packages/database/package.json', import.meta.url))('pg');
    const client = new Client(pool.options);
    const ssl: unknown = client.ssl;
    assert.ok(ssl && typeof ssl === 'object');
    assert.notEqual(Reflect.get(ssl, 'rejectUnauthorized'), false);
    assert.equal(createHash('sha256').update(String(Reflect.get(ssl, 'ca'))).digest('hex'), createHash('sha256').update(bundle).digest('hex'));
  } finally { await pool.end(); }
});
