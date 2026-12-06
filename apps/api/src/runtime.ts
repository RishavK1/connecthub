import { AppError } from '../../../packages/contracts/src/index.ts';
import { assertRuntimeDatabaseRole } from '../../../packages/database/src/roles.ts';
import type { Config } from '../../../packages/config/src/index.ts';
import type { Database } from '../../../packages/database/src/index.ts';
import { credentialVault, localKeyWrapper } from './modules/vault/vault.ts';
import { serverKeyWrapper } from './modules/vault/server.ts';
import { serverVaultKeys } from '../../../packages/config/src/index.ts';
import { kmsKeyWrapper } from './modules/vault/kms.ts';
import { buildLiveOAuthBindings } from './modules/oauth/live.ts';
import type { OAuthBinding } from './modules/oauth/service.ts';
import { createLocalBilling } from './modules/billing/local.ts';
import { billingService } from './modules/billing/service.ts';
import { razorpayBillingAdapter } from './modules/billing/razorpay.ts';

async function localProviders(config: Config) {
  if (config.APP_MODE !== 'local') throw new Error('Fixture startup forbidden outside local mode');
  const started: { close(): Promise<void> }[] = [];
  const track = <T extends { close(): Promise<void> }>(value: T) => { started.push(value); return value; };
  try {
    const fixture = track(await (await import('../../../packages/test-fixtures/src/github.ts')).startGithubFixture(config.APP_MODE));
    const notionFixture = track(await (await import('../../../packages/test-fixtures/src/notion.ts')).startNotionFixture(config.APP_MODE));
    const linearFixture = track(await (await import('../../../packages/test-fixtures/src/linear.ts')).startLinearFixture(config.APP_MODE));
    const slackFixture = track(await (await import('../../../packages/test-fixtures/src/slack.ts')).startSlackFixture(config.APP_MODE));
    const calendarFixture = track(await (await import('../../../packages/test-fixtures/src/calendar.ts')).startCalendarFixture(config.APP_MODE));
    const sheetsFixture = track(await (await import('../../../packages/test-fixtures/src/sheets.ts')).startSheetsFixture(config.APP_MODE));
    const gmailFixture = track(await (await import('../../../packages/test-fixtures/src/gmail.ts')).startGmailFixture(config.APP_MODE));
    const hubspotFixture = track(await (await import('../../../packages/test-fixtures/src/hubspot.ts')).startHubspotFixture(config.APP_MODE));
    return { fixture, notionFixture, linearFixture, slackFixture, calendarFixture, sheetsFixture, gmailFixture, hubspotFixture,
      async close() { await Promise.allSettled(started.map(item => item.close())); } };
  } catch (error) {
    await Promise.allSettled(started.map(item => item.close()));
    throw error;
  }
}

// Construction only: KMS/provider clients perform no network calls until used.
// No fixture import or demo credential can be selected by a nonlocal profile.
export function liveDependencies(config: Config) {
  if (config.APP_MODE === 'local' || config.APP_MODE === 'auth-test') throw new Error('Live dependencies forbidden in this profile');
  if (!config.CLERK_SECRET_KEY || !config.CLERK_ISSUER || !config.NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY) throw new Error('Live global authentication configuration required');
  if (config.VAULT_BACKEND === 'kms' && (!config.AWS_REGION || !config.AWS_KMS_KEY_ID)) throw new Error('Live global authentication and vault configuration required');
  const vault = credentialVault(config.VAULT_BACKEND === 'server'
    ? serverKeyWrapper({ mode: config.APP_MODE, keyring: config.SERVER_VAULT_KEYRING, activeKeyId: config.SERVER_VAULT_ACTIVE_KEY_ID })
    : kmsKeyWrapper({ mode: config.APP_MODE, region: config.AWS_REGION, keyArn: config.AWS_KMS_KEY_ID }));
  const bindings = buildLiveOAuthBindings(config);
  const adapter = config.BILLING_ENABLED ? razorpayBillingAdapter({ keyId: config.RAZORPAY_KEY_ID,
    secret: config.RAZORPAY_KEY_SECRET, webhookSecret: config.RAZORPAY_WEBHOOK_SECRET, planId: config.RAZORPAY_PRO_PLAN_ID }) : undefined;
  if (adapter && !adapter.keyId.startsWith(`rzp_${config.RAZORPAY_MODE}_`)) throw new Error('Razorpay key does not match configured test/live mode');
  return { vault, bindings, adapter };
}

export async function applicationRuntime(config: Config, db: Database, bindings?: readonly OAuthBinding[]) {
  if (config.APP_MODE === 'local') {
    const providers = await localProviders(config);
    try {
      const localBilling = await createLocalBilling(config, db);
      return { source: 'fixture' as const, providers, billingFixture: localBilling.fixture,
        vault: credentialVault(localKeyWrapper(config.LOCAL_VAULT_MASTER_KEY, 'local', config.LOCAL_VAULT_KEY_ID)),
        bindings: bindings ?? [], billing: localBilling.billing,
        async close() { await Promise.allSettled([providers.close(), localBilling.fixture.close()]); } };
    } catch (error) { await providers.close(); throw error; }
  }
  if (bindings) throw new Error('Injected OAuth bindings are forbidden in nonlocal application startup');
  if (config.APP_MODE === 'auth-test') {
    if (config.AUTH_DATABASE_PROVIDER === 'supabase') await assertRuntimeDatabaseRole(db);
    const contaminated = await db.query(`SELECT 1 WHERE EXISTS(SELECT 1 FROM users WHERE clerk_subject !~ '^user_[A-Za-z0-9]+$')
      OR EXISTS(SELECT 1 FROM credentials) OR EXISTS(SELECT 1 FROM connected_accounts) OR EXISTS(SELECT 1 FROM subscriptions)`);
    if (contaminated.rowCount) throw new Error('Authentication test requires a dedicated database without demo identities or external credentials');
    const unavailable = async (): Promise<never> => { throw new AppError('UNAVAILABLE', 'Credential storage is disabled during authentication testing. Configure the reviewed live-test environment for provider connections.', 503); };
    return { source: 'live' as const, providers: undefined, billingFixture: undefined,
      vault: credentialVault({ wrap: unavailable, unwrap: unavailable }), bindings: [],
      billing: billingService(db, { mode: 'auth-test' }), async close() {} };
  }
  const live = liveDependencies(config);
  const serverKeys = config.VAULT_BACKEND === 'server' ? Object.keys(serverVaultKeys(config.SERVER_VAULT_KEYRING, config.SERVER_VAULT_ACTIVE_KEY_ID)) : [];
  const contaminated = await db.query(`SELECT 1 WHERE EXISTS(SELECT 1 FROM users WHERE clerk_subject !~ '^user_[A-Za-z0-9]+$')
    OR EXISTS(SELECT 1 FROM credentials WHERE CASE WHEN $1::text='server' THEN NOT(key_id=ANY($2::text[])) ELSE key_id NOT LIKE 'arn:%:kms:%' END)
    OR EXISTS(SELECT 1 FROM connected_accounts WHERE source='fixture') OR EXISTS(SELECT 1 FROM subscriptions WHERE source='fixture')`, [config.VAULT_BACKEND, serverKeys]);
  if (contaminated.rowCount) throw new Error('Live runtime requires a separate database without local identities or fixture records');
  return { source: 'live' as const, providers: undefined, billingFixture: undefined,
    vault: live.vault, bindings: live.bindings,
    billing: billingService(db, { mode: config.APP_MODE, ...(live.adapter ? { adapter: live.adapter } : {}) }),
    async close() {} };
}

export function localResource<T>(value: T | undefined): T {
  if (!value) throw new Error('Local fixture resources are unavailable in this profile');
  return value;
}
