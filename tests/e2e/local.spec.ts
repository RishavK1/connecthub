import { test, expect } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
test('local sign-in, HTTP fixture, write consent, scoped MCP read, metering and revocation', async ({ page }) => {
  const errors: string[] = [];
  page.on('pageerror', error => errors.push(error.message));
  const label = `E2E fixture ${Date.now()}`;
  let client: Client | undefined;
  try {
  await page.goto('/sign-in');
  await page.getByRole('button', { name: 'Continue as Alice' }).click();
  await expect(page.getByRole('heading', { name: 'Your connected tools' })).toBeVisible();
  await page.goto('/app/apps/github');
  await page.getByRole('textbox', { name: 'Account label' }).fill(label);
  await page.getByRole('button', { name: 'Connect fixture', exact: true }).click();
  await expect(page.getByRole('status').filter({ hasText: 'Local GitHub fixture connected.' })).toBeVisible();
  const account = page.getByRole('listitem').filter({ has: page.getByText(label, { exact: true }) });
  // The success notice precedes the refreshed account list. Wait for the new
  // row before deciding whether it must become the selected account.
  await expect(account).toBeVisible();
  await expect(page.getByRole('status').filter({ hasText: 'Loading workspace data' })).toHaveCount(0);
  const makeDefault = account.getByRole('button', { name: 'Use as default' });
  if (await makeDefault.count()) { await makeDefault.click(); await expect(account.getByRole('button', { name: 'Default account' })).toBeVisible(); }
  await page.getByText('Create issue (write)', { exact: true }).click();
  await page.getByLabel('Enable github_create_issue').check();
  await page.getByRole('button', { name: 'Save tool permissions' }).click();
  await expect(page.getByRole('alert').filter({ hasText: 'Review the write risks' })).toBeVisible();
  await page.getByLabel('I reviewed the write risks, provider permissions and selected account.').check();
  await page.getByRole('button', { name: 'Save tool permissions' }).click();
  await expect(page.getByRole('status').filter({ hasText: 'Tool permissions saved.' })).toBeVisible();
  await page.goto('/app/connect');
  await page.getByLabel('Key label').fill(label);
  await expect(page.getByRole('status').filter({ hasText: 'Loading workspace data' })).toHaveCount(0);
  await expect(page.locator('input[name=allowedTool][value=github_list_repositories]')).toBeVisible();
  for (const checkbox of await page.locator('input[name=allowedTool]').all()) await checkbox.uncheck();
  await page.locator('input[name=allowedTool][value=github_list_repositories]').check();
  await page.getByRole('button', { name: 'Create key', exact: true }).click();
  const tokenField = page.getByRole('textbox', { name: 'New MCP key' });
  await expect(tokenField).toBeVisible();
  const token = await tokenField.inputValue();
  // Hide the one-time credential before assertions/provider work can fail and
  // cause Playwright to capture the current page in a failure artifact.
  await page.getByRole('button', { name: 'I saved the key' }).click();
  await expect(tokenField).toHaveCount(0);
  try {
    client = new Client({ name: 'browser-flow-sdk', version: '0.1.0' });
    await client.connect(new StreamableHTTPClientTransport(new URL('http://localhost:4000/mcp'), { requestInit: { headers: { Authorization: `Bearer ${token}` } } }));
    const tools = (await client.listTools()).tools;
    expect(tools.filter(tool => tool.name.startsWith('github_')).map(tool => tool.name).sort()).toEqual(['github_list_repositories']);
    expect(tools.every(tool => tool.annotations?.readOnlyHint === true)).toBe(true);
    const result = await client.callTool({ name: 'github_list_repositories', arguments: { limit: 20 } });
    expect(result.isError).not.toBe(true);
    await page.goto('/app/usage');
    await expect(page.getByRole('heading', { name: 'Usage', exact: true })).toBeVisible();
    await expect(page.getByText('github:', { exact: false })).toBeVisible();
    const accessibility = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21aa', 'wcag22aa']).analyze();
    expect(accessibility.violations.map(item => ({ id: item.id, impact: item.impact }))).toEqual([]);
    await page.goto('/app/settings');
    const activeKey = () => page.getByRole('listitem').filter({ has: page.getByText(label, { exact: true }) })
      .filter({ has: page.locator('button:enabled').filter({ hasText: 'Rotate key' }) });
    page.once('dialog', dialog => dialog.accept());
    await activeKey().getByRole('button', { name: 'Rotate key' }).click();
    await expect(tokenField).toBeVisible();
    const rotatedToken = await tokenField.inputValue();
    await page.getByRole('button', { name: 'I saved the key' }).click();
    await expect(tokenField).toHaveCount(0);
    await expect(client.listTools()).rejects.toThrow();
    await client.close();
    client = new Client({ name: 'browser-rotated-key-sdk', version: '0.1.0' });
    await client.connect(new StreamableHTTPClientTransport(new URL('http://localhost:4000/mcp'), { requestInit: { headers: { Authorization: `Bearer ${rotatedToken}` } } }));
    expect((await client.listTools()).tools.every(tool => tool.annotations?.readOnlyHint === true)).toBe(true);
    const key = activeKey();
    page.once('dialog', dialog => dialog.accept());
    await key.getByRole('button', { name: 'Revoke key' }).click();
    // Buttons disable while the request is pending; that is not revocation evidence.
    await expect(page.getByRole('status').filter({ hasText: 'MCP key revoked.' })).toBeVisible();
    await expect(page.getByRole('listitem').filter({ has: page.getByText(label, { exact: true }) }).getByRole('button', { name: 'Revoke key' }).and(page.locator(':enabled'))).toHaveCount(0);
    await expect(client.listTools()).rejects.toThrow();
  } finally { await client?.close(); }
  await page.goto('/app/connections');
  const connection = page.getByRole('listitem').filter({ has: page.getByRole('heading', { name: label, exact: true }) });
  await connection.getByRole('button', { name: 'Check connection', exact: true }).click();
  await expect(page.getByRole('status').filter({ hasText: 'GitHub identity, installation and saved permissions verified' })).toBeVisible();
  page.once('dialog', dialog => dialog.accept());
  await connection.getByRole('button', { name: 'Reconnect fixture', exact: true }).click();
  await expect(page.getByRole('status').filter({ hasText: 'Local fixture reconnected.' })).toBeVisible();
  await expect(connection.getByRole('heading', { name: label, exact: true })).toBeVisible();
  await page.getByRole('button', { name: 'Sign out', exact: true }).first().click();
  await page.getByRole('button', { name: 'Continue as Alice' }).click();
  await page.goto('/app/connections');
  await expect(connection).toHaveCount(1);
  await expect(connection).toContainText('github: active');
  for (const width of [360, 768, 1280, 1536]) {
    await page.setViewportSize({ width, height: 900 });
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
    await page.screenshot({ path: `test-results/connections-reconnect-${width}.png` });
  }
  page.once('dialog', dialog => dialog.accept());
  await connection.getByRole('button', { name: 'Disconnect', exact: true }).click();
  await expect(connection).toHaveCount(0);
  await page.getByLabel('Show disconnected account history').check();
  await expect(connection.getByRole('button', { name: 'Disconnect', exact: true })).toBeDisabled();
  expect(errors).toEqual([]);
  } finally {
    await client?.close();
    // Clean only resources created by this invocation, including assertion
    // failures. Never reset the shared demo workspace or unrelated accounts.
    const session = await page.evaluate(() => sessionStorage.getItem('connecthub.local-session')).catch(() => null);
    if (session) {
      const headers = { Authorization: `Bearer ${session}`, Origin: 'http://localhost:3000' };
      const me = await page.request.get('http://localhost:4000/v1/me', { headers });
      if (me.ok()) {
        const project = (await me.json()).data.default_project_id;
        const prefix = `http://localhost:4000/v1/projects/${project}`;
        const keys = await page.request.get(`${prefix}/mcp-keys`, { headers });
        if (keys.ok()) for (const key of (await keys.json()).data.items) {
          if (key.label === label && !key.revoked_at) await page.request.delete(`${prefix}/mcp-keys/${key.id}`, { headers, data: { confirmation: 'REVOKE KEY' } });
        }
        const accounts = await page.request.get(`${prefix}/connections`, { headers });
        if (accounts.ok()) for (const account of (await accounts.json()).data.items) {
          if (account.label === label && account.status !== 'revoked') await page.request.delete(`${prefix}/connections/${account.id}`, { headers, data: { confirmation: 'DISCONNECT' } });
        }
      }
    }
  }
});

test('Calendar fixture onboarding shows bounded tools, supports account selection and disconnect', async ({ page }) => {
  const label = `Calendar E2E ${Date.now()}`;
  await page.goto('/sign-in');
  await page.getByRole('button', { name: 'Continue as Bob' }).click();
  await expect(page.getByRole('heading', { name: 'Your connected tools' })).toBeVisible();
  await page.goto('/app/apps/calendar');
  await expect(page.getByRole('heading', { name: 'Google Calendar', exact: true })).toBeVisible();
  await page.getByRole('textbox', { name: 'Account label' }).fill(label);
  await page.getByRole('button', { name: 'Connect fixture', exact: true }).click();
  await expect(page.getByRole('status').filter({ hasText: 'fixture connected.' })).toBeVisible();
  const account = page.getByRole('listitem').filter({ has: page.getByText(label, { exact: true }) });
  await expect(account).toBeVisible();
  await expect(page.getByRole('status').filter({ hasText: 'Loading workspace data' })).toHaveCount(0);
  const select = account.getByRole('button', { name: 'Use as default' });
  if (await select.count()) await select.click();
  await expect(account.getByRole('button', { name: 'Default account' })).toBeVisible();
  await page.getByText('Update event (write)', { exact: true }).click();
  await expect(page.getByLabel('Enable calendar_update_event')).not.toBeChecked();
  await expect(page.getByText('Stale versions fail;', { exact: false })).toBeVisible();
  const result = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21aa', 'wcag22aa']).analyze();
  expect(result.violations.map(item => ({ id: item.id, impact: item.impact }))).toEqual([]);
  for (const width of [360, 768, 1280, 1536]) {
    await page.setViewportSize({ width, height: 900 });
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
    await page.screenshot({ path: `test-results/calendar-${width}.png`, fullPage: true });
  }
  await page.goto('/app/connections');
  const connection = page.getByRole('listitem').filter({ has: page.getByRole('heading', { name: label, exact: true }) });
  page.once('dialog', dialog => dialog.accept());
  await connection.getByRole('button', { name: 'Disconnect', exact: true }).click();
  await expect(connection).toHaveCount(0);
  await page.getByLabel('Show disconnected account history').check();
  await expect(connection.getByRole('button', { name: 'Disconnect', exact: true })).toBeDisabled();
});

test('Sheets fixture onboarding exposes RAW-write warning without enabling writes', async ({ page }) => {
  const label = `Sheets E2E ${Date.now()}`;
  await page.goto('/sign-in');
  await page.getByRole('button', { name: 'Continue as Bob' }).click();
  await expect(page.getByRole('heading', { name: 'Your connected tools' })).toBeVisible();
  await page.goto('/app/apps/sheets');
  await expect(page.getByRole('heading', { name: 'Google Sheets', exact: true })).toBeVisible();
  await page.getByRole('textbox', { name: 'Account label' }).fill(label);
  await page.getByRole('button', { name: 'Connect fixture', exact: true }).click();
  await expect(page.getByRole('status').filter({ hasText: 'fixture connected.' })).toBeVisible();
  const account = page.getByRole('listitem').filter({ has: page.getByText(label, { exact: true }) });
  await expect(account).toBeVisible();
  await expect(page.getByRole('status').filter({ hasText: 'Loading workspace data' })).toHaveCount(0);
  const select = account.getByRole('button', { name: 'Use as default' });
  if (await select.count()) await select.click();
  await expect(account.getByRole('button', { name: 'Default account' })).toBeVisible();
  await page.getByText('Append values (write)', { exact: true }).click();
  await expect(page.getByLabel('Enable sheets_append_values')).not.toBeChecked();
  await expect(page.getByText('OVERWRITE can replace destination cells.', { exact: false })).toBeVisible();
  const result = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21aa', 'wcag22aa']).analyze();
  expect(result.violations.map(item => ({ id: item.id, impact: item.impact }))).toEqual([]);
  for (const width of [360, 768, 1280, 1536]) {
    await page.setViewportSize({ width, height: 900 });
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
    await page.screenshot({ path: `test-results/sheets-${width}.png`, fullPage: true });
  }
  await page.goto('/app/connections');
  const connection = page.getByRole('listitem').filter({ has: page.getByRole('heading', { name: label, exact: true }) });
  page.once('dialog', dialog => dialog.accept());
  await connection.getByRole('button', { name: 'Disconnect', exact: true }).click();
  await expect(connection).toHaveCount(0);
  await page.getByLabel('Show disconnected account history').check();
  await expect(connection.getByRole('button', { name: 'Disconnect', exact: true })).toBeDisabled();
});

for (const provider of [
  { slug: 'gmail', name: 'Gmail', write: 'Send message', id: 'gmail_send_message', warning: 'Irreversible external delivery;' },
  { slug: 'hubspot', name: 'HubSpot', write: 'Create contact', id: 'hubspot_create_contact', warning: 'May trigger existing CRM automations;' },
]) test(`${provider.name} fixture onboarding keeps consequential writes disabled`, async ({ page }) => {
  const label = `${provider.name} E2E ${Date.now()}`;
  await page.goto('/sign-in');
  await page.getByRole('button', { name: 'Continue as Bob' }).click();
  await expect(page.getByRole('heading', { name: 'Your connected tools' })).toBeVisible();
  await page.goto(`/app/apps/${provider.slug}`);
  await expect(page.getByRole('heading', { name: provider.name, exact: true })).toBeVisible();
  await page.getByRole('textbox', { name: 'Account label' }).fill(label);
  await page.getByRole('button', { name: 'Connect fixture', exact: true }).click();
  await expect(page.getByRole('status').filter({ hasText: 'fixture connected.' })).toBeVisible();
  const account = page.getByRole('listitem').filter({ has: page.getByText(label, { exact: true }) });
  await expect(account).toBeVisible();
  await expect(page.getByRole('status').filter({ hasText: 'Loading workspace data' })).toHaveCount(0);
  const select = account.getByRole('button', { name: 'Use as default' });
  if (await select.count()) await select.click();
  await expect(account.getByRole('button', { name: 'Default account' })).toBeVisible();
  await page.getByText(`${provider.write} (write)`, { exact: true }).click();
  await expect(page.getByLabel(`Enable ${provider.id}`)).not.toBeChecked();
  await expect(page.getByText(provider.warning, { exact: false })).toBeVisible();
  const result = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21aa', 'wcag22aa']).analyze();
  expect(result.violations.map(item => ({ id: item.id, impact: item.impact }))).toEqual([]);
  for (const width of [360, 768, 1280, 1536]) {
    await page.setViewportSize({ width, height: 900 });
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
    // Viewport images avoid the repeated-region bug observed in some long captures.
    await page.screenshot({ path: `test-results/${provider.slug}-${width}.png` });
  }
  await page.goto('/app/connections');
  const connection = page.getByRole('listitem').filter({ has: page.getByRole('heading', { name: label, exact: true }) });
  page.once('dialog', dialog => dialog.accept());
  await connection.getByRole('button', { name: 'Disconnect', exact: true }).click();
  await expect(connection).toHaveCount(0);
  await page.getByLabel('Show disconnected account history').check();
  await expect(connection.getByRole('button', { name: 'Disconnect', exact: true })).toBeDisabled();
});

test('billing dashboard runs local simulation without card fields or real charges, and shows verified paid state', async ({ page }) => {
  await page.goto('/sign-in');
  await page.getByRole('button', { name: 'Continue as Bob' }).click();
  await expect(page.getByRole('heading', { name: 'Your connected tools' })).toBeVisible();
  await page.goto('/app/billing');
  await expect(page.getByRole('heading', { name: 'Billing', exact: true })).toBeVisible();
  await expect(page.getByText('Try local billing', { exact: true })).toBeVisible();
  await expect(page.getByText('No card details, external checkout or real charge.', { exact: false })).toBeVisible();
  await expect(page.locator('input[type="text"], input[type="email"], input[type="tel"]')).toHaveCount(0);
  const accessibility = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21aa', 'wcag22aa']).analyze();
  expect(accessibility.violations.map(item => ({ id: item.id, impact: item.impact }))).toEqual([]);
  const prepare = page.getByRole('button', { name: 'Prepare local checkout' });
  if (await prepare.isEnabled()) {
    await prepare.click();
    await expect(page.getByRole('status').filter({ hasText: 'Local checkout prepared. No payment has been made.' })).toBeVisible();
    await expect(page.getByRole('button', { name: 'Simulate successful payment' }).first()).toBeVisible();
    await page.getByRole('button', { name: 'Simulate successful payment' }).first().click();
    await expect(page.getByRole('status').filter({ hasText: 'Simulated payment verified.' })).toBeVisible();
    await expect(page.getByText(/Current plan: Pro/)).toBeVisible();
  }
  // A pending checkout is not payment evidence; the ledger shows only verified
  // records and never exposes provider or card material.
  await expect(page.getByRole('heading', { name: 'Payment history', exact: true })).toBeVisible();
  await expect(page.getByText(/Paid at:|No verified payments recorded\./).first()).toBeVisible();
  for (const width of [360, 768, 1280, 1536]) {
    await page.setViewportSize({ width, height: 900 });
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
    await page.screenshot({ path: `test-results/billing-${width}.png`, fullPage: true });
  }
});

for (const width of [360, 768, 1280, 1536]) test(`responsive, keyboard and accessibility ${width}px`, async ({ page }) => {
  await page.setViewportSize({ width, height: 900 });
  await page.goto('/');
  await page.keyboard.press('Tab');
  await expect(page.getByRole('link', { name: 'Skip to content' })).toBeFocused();
  const rootAxe = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21aa', 'wcag22aa']).analyze();
  expect(rootAxe.violations.map(item => ({ id: item.id, impact: item.impact }))).toEqual([]);
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
  await page.screenshot({ path: `test-results/home-${width}.png`, fullPage: true });
  await page.goto('/sign-in');
  await page.getByRole('button', { name: 'Continue as Bob' }).click();
  await expect(page.getByRole('heading', { name: 'Your connected tools' })).toBeVisible();
  await page.goto('/app/apps');
  await expect(page.getByRole('heading', { name: 'GitHub', exact: true })).toBeVisible();
  await page.getByRole('searchbox', { name: 'Search apps' }).fill('GitHub');
  await expect(page.getByRole('heading', { name: 'GitHub', exact: true })).toBeVisible();
  await expect(page.getByRole('searchbox', { name: 'Search apps' })).toBeFocused();
  await expect(page.getByRole('heading', { name: 'Notion', exact: true })).toHaveCount(0);
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
  await page.screenshot({ path: `test-results/catalog-${width}.png`, fullPage: true });
  const appAxe = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21aa', 'wcag22aa']).analyze();
  expect(appAxe.violations.map(item => ({ id: item.id, impact: item.impact }))).toEqual([]);
  if (width === 360) {
    await page.getByText('Dashboard navigation', { exact: true }).click();
    await expect(page.getByRole('navigation', { name: 'Mobile dashboard' })).toBeVisible();
  }
});

test('OAuth client controls show local access separately and block it with confirmation without exposing tokens', async ({ page }) => {
  const { readFileSync } = await import('node:fs');
  const { parseEnv } = await import('node:util');
  const { createPool } = await import('../../packages/database/src/index.ts');
  const env = parseEnv(readFileSync('.env','utf8'));
  const url = new URL(env.DATABASE_URL!);
  if (env.APP_MODE !== 'local' || url.hostname !== 'localhost' || url.port !== '15432' || url.pathname !== '/connect') throw new Error('Disposable local fixture profile required');
  const db = createPool(env.DATABASE_URL!);
  let grantId: string | undefined;
  const clientId = `client_browser_fixture_${Date.now()}`;
  try {
    await page.goto('/sign-in');await page.getByRole('button',{name:'Continue as Alice'}).click();
    await expect(page.getByRole('heading',{name:'Your connected tools'})).toBeVisible();
    const token = await page.evaluate(()=>sessionStorage.getItem('connecthub.local-session'));
    const response = await page.request.get('http://localhost:4000/v1/me',{headers:{Authorization:`Bearer ${token}`}});
    const me=(await response.json()).data;
    grantId=(await db.query(`INSERT INTO mcp_grants(workspace_id,project_id,user_id,issuer,client_id,scopes,expires_at,last_used_at)
      SELECT w.id,p.id,w.owner_user_id,'https://oauth-fixture.invalid',$3,'["mcp:tools"]',now()+interval '1 hour',now()
      FROM workspaces w JOIN projects p ON p.workspace_id=w.id WHERE w.id=$1 AND p.id=$2 RETURNING mcp_grants.id`,[me.workspace_id,me.default_project_id,clientId])).rows[0].id;
    await page.goto('/app/settings');
    const row=page.getByRole('listitem').filter({has:page.getByText(clientId,{exact:true})});
    await expect(row).toBeVisible();
    page.once('dialog',dialog=>dialog.accept());await row.getByRole('button',{name:'Revoke OAuth client'}).click();
    await expect(row).toContainText('Blocked locally');await expect(row.getByRole('button',{name:'Revoke OAuth client'})).toBeDisabled();
    expect((await db.query('SELECT revoked_at FROM mcp_grants WHERE id=$1',[grantId])).rows[0].revoked_at).toBeTruthy();
    await page.getByRole('button',{name:'Sign out',exact:true}).first().click();await page.getByRole('button',{name:'Continue as Bob'}).click();await page.goto('/app/settings');await expect(page.getByText(clientId,{exact:true})).toHaveCount(0);
  } finally { if(grantId) await db.query('DELETE FROM mcp_grants WHERE id=$1 AND client_id=$2',[grantId,clientId]);await db.end(); }
});
