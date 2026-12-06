import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, statSync, writeFileSync, unlinkSync, rmdirSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
// JS script intentionally shared with the CLI; types live in setup-local.d.mts.
import { prepareLocalEnv } from '../../scripts/setup-local.mjs';
test('setup is idempotent, private, preserves values and refuses production', () => {
  const directory = mkdtempSync(join(tmpdir(), 'connecthub-env-test-'));
  const path = join(directory, '.env');
  try {
    const first = prepareLocalEnv(path, {});
    const content = readFileSync(path, 'utf8');
    // Secret material is generated; reviewed identifiers keep their defaults.
    assert.equal(first.LOCAL_VAULT_KEY_ID, 'local-v1');
    assert.match(first.LOCAL_VAULT_MASTER_KEY ?? '', /^[a-f0-9]{64}$/);
    assert.match(first.LOCAL_SESSION_SECRET ?? '', /^[a-f0-9]{64}$/);
    const second = prepareLocalEnv(path, {});
    assert.equal(second.LOCAL_SESSION_SECRET, first.LOCAL_SESSION_SECRET);
    assert.equal(readFileSync(path, 'utf8'), content);
    assert.equal(statSync(path).mode & 0o777, 0o600);
    assert.throws(() => prepareLocalEnv(path, { APP_MODE: 'production' }));
    assert.equal(readFileSync(path, 'utf8'), content);
    writeFileSync(path, 'LOCAL_VAULT_MASTER_KEY=""\n');
    assert.throws(() => prepareLocalEnv(path, {}), /present but empty/);
    writeFileSync(path, 'APP_MODE=production\n');
    assert.throws(() => prepareLocalEnv(path, {}));
    assert.equal(readFileSync(path, 'utf8'), 'APP_MODE=production\n');
  } finally { unlinkSync(path); rmdirSync(directory); }
});
