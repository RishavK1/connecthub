'use client';
import Link from 'next/link';
import { useEffect, useState, type FormEvent } from 'react';
import { usePathname, useRouter } from 'next/navigation';
import { BillingPanel, type BillingView } from './billing-panel';
import { openTestSubscriptionCheckout, type CheckoutPreparation } from '../lib/razorpay';
const api = process.env.NEXT_PUBLIC_API_ORIGIN || 'http://localhost:4000';
type Me = { display_name: string; workspace_name: string; default_project_id: string; plan: string; limits: { projects: number; keys: number; accounts: number; invocations: number } };
type Toolkit = { slug: string; name: string; description: string; category: string; availability: string; connected: boolean; oauthAvailable?: boolean; installationUrl?: string | null };
type Tool = { slug: string; title: string; description: string; risk: 'read' | 'write'; required_permissions: string[]; schema: object };
type Account = { id: string; label: string; toolkit_slug: string; status: string; scopes: string[]; source: string; last_used_at: string | null };
type Key = { allowed_tool_ids: string[] | null; id: string; label: string; public_prefix: string; allow_write: boolean; revoked_at: string | null; expires_at: string };
type Policy = { mode: 'direct' | 'discovery'; policies: { slug: string; enabled: boolean; write_enabled: boolean }[]; defaults: { toolkit_slug: string; connected_account_id: string }[] };
type Usage = { admitted: number; success: number; errors: number; unknown: number; p50_ms: number | null; p95_ms: number | null; monthlyAdmitted: number; quota: number; topApps: { toolkit_slug: string; admitted: number }[] };
type Project = { id: string; name: string; is_default: boolean; state: string };
type OAuthClients = { enabled: boolean; resource: string; scope: string; items: { id: string; client_id: string; scopes: string[]; expires_at: string; revoked_at: string | null; last_used_at: string | null }[] };
type Audit = { action: string; target_type: string; timestamp: string };
const navigation = [['/app', 'Overview'], ['/app/apps', 'Apps'], ['/app/connections', 'Connections'], ['/app/connect', 'Connect agent'], ['/app/usage', 'Usage'], ['/app/billing', 'Billing'], ['/app/settings', 'Settings']];
function form(event: FormEvent<HTMLFormElement>) { event.preventDefault(); return new FormData(event.currentTarget); }
export type DashboardAuth = { sessionId: string; getToken: () => Promise<string | null>; signOut: () => Promise<void> };
export function Dashboard({ name, auth, authOnly = false, readOnlyDevelopment = false }: { name: string; auth?: DashboardAuth; authOnly?: boolean; readOnlyDevelopment?: boolean }) {
  const pathname = usePathname();
  const router = useRouter();
  const [token, setToken] = useState<string | null>(null);
  const [me, setMe] = useState<Me | null>(null);
  const [accounts, setAccounts] = useState<Account[]>([]);
  const [apps, setApps] = useState<Toolkit[]>([]);
  const [detail, setDetail] = useState<(Toolkit & { tools: Tool[]; unavailableReason: string | null }) | null>(null);
  const [policy, setPolicy] = useState<Policy | null>(null);
  const [installations, setInstallations] = useState<{ items: { id: number; label: string }[]; pending: boolean }>({ items: [], pending: false });
  const [keys, setKeys] = useState<Key[]>([]);
  const [usage, setUsage] = useState<Usage | null>(null);
  const [projects, setProjects] = useState<Project[]>([]);
  const [audit, setAudit] = useState<Audit[]>([]);
  const [billing, setBilling] = useState<BillingView | null>(null);
  const [query, setQuery] = useState('');
  const [category, setCategory] = useState('');
  const [connected, setConnected] = useState(false);
  const [oauthClients, setOAuthClients] = useState<OAuthClients | null>(null);
  const [keyTools, setKeyTools] = useState<{ slug: string; title: string; toolkit: string; risk: string }[]>([]);
  const [showHistory, setShowHistory] = useState(false);
  const [sort, setSort] = useState('popular');
  const [secret, setSecret] = useState('');
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [revision, setRevision] = useState(0);
  async function request<T>(path: string, method = 'GET', body?: unknown, credential = token, signal?: AbortSignal): Promise<T> {
    let timer: ReturnType<typeof setTimeout> | undefined;
    let bearer: string | null;
    try {
      bearer = auth ? await Promise.race([auth.getToken(), new Promise<never>((_, reject) => {
        timer = setTimeout(() => reject(new Error('Session refresh timed out. Retry or sign in again.')), 15000);
      })]) : credential;
    } finally { if (timer) clearTimeout(timer); }
    if (!bearer) { router.replace('/sign-in'); throw new Error('Session expired. Sign in again.'); }
    const response = await fetch(`${api}${path}`, {
      method, signal: signal ? AbortSignal.any([signal, AbortSignal.timeout(15000)]) : AbortSignal.timeout(15000),
      headers: { Authorization: `Bearer ${bearer}`, ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}) },
      ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
    });
    const result = await response.json();
    if (response.status === 401) {
      if (!auth) sessionStorage.removeItem('connecthub.local-session');
      setToken(null); router.replace('/sign-in');
    }
    if (!response.ok) throw new Error(result.error?.message || 'Request failed. Retry after checking service health.');
    return result.data as T;
  }
  useEffect(() => {
    if (auth) { setToken(auth.sessionId); return; }
    const stored = sessionStorage.getItem('connecthub.local-session');
    if (!stored) router.replace('/sign-in'); else setToken(stored);
  }, [router, auth?.sessionId]);
  // A data refresh after rotation must not erase the only copy of the new key.
  // Clear it on navigation/session changes, explicit dismissal or a new action.
  useEffect(() => { setSecret(''); }, [token, pathname]);
  useEffect(() => {
    if (!token) return;
    const controller = new AbortController();
    setLoading(true); setError('');
    void (async () => {
      try {
        const connectionSlug = pathname.match(/^\/app\/apps\/([a-z]+)$/)?.[1];
        if (pathname === '/app/connections' || connectionSlug) {
          const view = await request<{ me: Me; accounts: Account[]; detail: (Toolkit & { tools: Tool[]; unavailableReason: string | null }) | null; policy: Policy | null; installations: { items: { id: number; label: string }[]; pending: boolean } }>(`/v1/connection-view${connectionSlug ? `?toolkit=${encodeURIComponent(connectionSlug)}` : ''}`, 'GET', undefined, token, controller.signal);
          if (!controller.signal.aborted) { setMe(view.me); setAccounts(view.accounts); setDetail(view.detail); setPolicy(view.policy); setInstallations(view.installations); }
          return;
        }
        const identity = await request<Me>('/v1/me', 'GET', undefined, token, controller.signal);
        setMe(identity);
        const project = identity.default_project_id;
        const owned = await request<{ items: Account[] }>(`/v1/projects/${project}/connections`, 'GET', undefined, token, controller.signal);
        setAccounts(owned.items);
        const slug = pathname.match(/^\/app\/apps\/([a-z]+)$/)?.[1];
        if (pathname === '/app/apps') {
          const filters = new URLSearchParams({ q: query, connected: String(connected), sort, ...(category ? { category } : {}) });
          setApps((await request<{ items: Toolkit[] }>(`/v1/toolkits?${filters}`, 'GET', undefined, token, controller.signal)).items);
        }
        if (slug) {
          setDetail(await request<Toolkit & { tools: Tool[]; unavailableReason: string | null }>(`/v1/toolkits/${slug}`, 'GET', undefined, token, controller.signal));
          setPolicy(await request<Policy>(`/v1/projects/${project}/tool-policy`, 'GET', undefined, token, controller.signal));
        }
        if (pathname === '/app/connect' || pathname === '/app/settings') {
          setOAuthClients(await request<OAuthClients>('/v1/mcp-grants', 'GET', undefined, token, controller.signal));
          setKeyTools((await request<{ items: { slug: string; title: string; toolkit: string; risk: string }[] }>(`/v1/projects/${project}/mcp-key-tools`, 'GET', undefined, token, controller.signal)).items);
          setKeys((await request<{ items: Key[] }>(`/v1/projects/${project}/mcp-keys`, 'GET', undefined, token, controller.signal)).items);
        }
        if (pathname === '/app/usage') setUsage(await request<Usage>('/v1/usage?days=7', 'GET', undefined, token, controller.signal));
        if (pathname === '/app/billing') setBilling(await request<BillingView>('/v1/billing', 'GET', undefined, token, controller.signal));
        if (pathname === '/app/settings') {
          setProjects((await request<{ items: Project[] }>('/v1/projects', 'GET', undefined, token, controller.signal)).items);
          setAudit((await request<{ items: Audit[] }>('/v1/audit', 'GET', undefined, token, controller.signal)).items);
        }
      } catch (error) { if (!controller.signal.aborted) setError(error instanceof Error ? error.message : 'Service unavailable. Run pnpm doctor and retry.'); }
      finally { if (!controller.signal.aborted) setLoading(false); }
    })();
    return () => controller.abort();
    // Request captures the explicit token. Mutations trigger revision; do not refetch on unrelated state updates.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [token, pathname, query, category, connected, sort, revision]);
  async function perform(action: () => Promise<void | string>, success: string) {
    setBusy(true); setError(''); setNotice(''); setSecret('');
    try { const message = await action(); setNotice(message ?? success); setRevision(value => value + 1); }
    catch (error) { setError(error instanceof Error ? error.message : 'Service unavailable. Retry after checking service health.'); }
    finally { setBusy(false); }
  }
  async function logout() {
    if (auth) { await auth.signOut(); return; }
    await perform(async () => {
      await request('/v1/local/sign-out', 'POST', {});
      sessionStorage.removeItem('connecthub.local-session'); setToken(null); router.replace('/sign-in');
    }, 'Signed out.');
  }
  function links() { return navigation.map(([path, label]) => <Link key={path} href={path} aria-current={pathname === path || (path === '/app/apps' && pathname.startsWith('/app/apps/')) ? 'page' : undefined}>{label}</Link>); }
  const project = me?.default_project_id || '';
  const defaultAccount = policy?.defaults.find(item => item.toolkit_slug === detail?.slug)?.connected_account_id;
  const matching = accounts.filter(account => account.toolkit_slug === detail?.slug && account.status === 'active');
  const visibleAccounts = accounts.filter(account => showHistory || account.status !== 'revoked');
  return <div className="shell">
    <aside className="sidebar"><Link className="wordmark" href="/">{name}</Link><nav aria-label="Dashboard">{links()}</nav><div className="sidebar-foot"><Link href="/docs">Documentation</Link><button disabled={busy} onClick={logout}>Sign out</button></div></aside>
    <div className="workspace">
      <header className="workspace-header"><span>{me?.workspace_name || 'Workspace'}</span><span>{me?.display_name}</span></header>
      <details className="mobile-nav"><summary>Dashboard navigation</summary><nav aria-label="Mobile dashboard">{links()}<button disabled={busy} onClick={logout}>Sign out</button></nav></details>
      <main id="main" className="dashboard">
        <p className="profile-notice">{authOnly ? 'Authentication test. Real Clerk login with the configured development database. Provider connections, MCP and payments are disabled.' : auth ? 'Private live-test environment. External actions use your authorized accounts.' : 'Local demo. Provider activity is a fixture, not a live account connection.'} Active project: Default.</p>
        {notice && <p className="success" role="status">{notice}</p>}
        {error && <div className="error" role="alert"><p>{error}</p><button disabled={busy} onClick={() => setRevision(value => value + 1)}>Retry loading</button></div>}
        {loading && <p role="status" className="loading">Loading workspace data…</p>}
        {!me ? (!loading && <p><Link href="/sign-in">Sign in to continue</Link></p>) : <>
          {readOnlyDevelopment && <p className="notice">GitHub development access: read-only tools and scoped MCP keys. Provider writes, other connections and payments are disabled.</p>}
          {pathname === '/app' && <section><h1>Your connected tools</h1><p>{accounts.filter(account => account.status === 'active').length} active {auth ? 'connected' : 'fixture'} accounts in the Default project.</p>
            <ol className="checklist"><li><Link href="/app/apps">Choose an app</Link><p>{auth ? 'Configured providers support account authorization. Review requested permissions before consenting.' : 'Available apps use local HTTP fixtures, not live accounts. Unimplemented adapters remain unavailable.'}</p></li><li><Link href="/app/connections">Review connections</Link><p>Check the selected account and granted permissions.</p></li><li><Link href="/app/connect">Connect an MCP agent</Link><p>Create a scoped read-only key. Enable writes separately after reviewing risk.</p></li></ol>
            <Link className="button primary" href="/app/apps">Browse apps</Link></section>}
          {pathname === '/app/apps' && <section><h1>Apps</h1><p>Inspect tools and authentication requirements before connecting an account.</p>
            <div className="filters"><label>Search apps<input type="search" value={query} onChange={event => setQuery(event.target.value)} maxLength={200} /></label>
              <label>Category<select value={category} onChange={event => setCategory(event.target.value)}><option value="">All categories</option>{['Developer', 'Productivity', 'Communication', 'Sales & CRM'].map(value => <option key={value}>{value}</option>)}</select></label>
              <label>Sort<select value={sort} onChange={event => setSort(event.target.value)}><option value="popular">Curated order</option><option value="alphabetical">Alphabetical</option></select></label>
              <label className="check"><input type="checkbox" checked={connected} onChange={event => setConnected(event.target.checked)} />Connected only</label></div>
            {!apps.length ? <p className="empty">No apps match these filters. Clear the search or show all categories.</p> : <div className="catalog">{apps.map(app => <article key={app.slug}><h2><Link href={`/app/apps/${app.slug}`}>{app.name}</Link></h2><p>{app.description}</p><p className="secondary">{app.category}</p><p>{app.availability === 'available' ? (auth ? 'OAuth configured for private testing' : 'Local fixture available') : 'Connection unavailable; operator configuration required'}</p></article>)}</div>}
          </section>}
          {pathname.startsWith('/app/apps/') && detail && <section><Link href="/app/apps">All apps</Link><h1>{detail.name}</h1><p>{detail.description}</p>
            {!['github', 'notion', 'linear', 'slack', 'calendar', 'sheets', 'gmail', 'hubspot'].includes(detail.slug) ? <p className="notice">{detail.unavailableReason || 'This provider adapter is not enabled in the current build.'} No OAuth or token collection is offered.</p> : <>
              {auth ? <>{matching.length > 0 && <section className="success"><h2>Connected</h2><p>{matching.map(account => account.label).join(', ')} is saved to this project. Signing out of ConnectHub does not disconnect this account.</p><Link href="/app/connections">Manage connected accounts</Link></section>}<details open={matching.length === 0}><summary>{matching.length ? 'Connect another account' : 'Connect your account'}</summary><p>You will choose your account on {detail.name}’s own website. An existing approval may let the provider return you without asking for consent again. {readOnlyDevelopment ? 'Only read access is enabled in this development deployment.' : 'Provider permissions are listed below; write tools remain disabled until you opt in.'}</p>
                <form onSubmit={event => { form(event); void perform(async () => {
                  const result = await request<{ authorizationUrl: string }>(`/v1/projects/${project}/connections/${detail.slug}/oauth/start`, 'POST', {});
                  window.location.assign(result.authorizationUrl);
                }, 'Opening provider authorization.'); }}>
                  {detail.slug === 'github' && <p>Choose the GitHub account and repositories you want to connect. Your credentials stay encrypted on the server.</p>}
                  <button className="primary" disabled={busy || !detail.oauthAvailable}>Connect {detail.name}</button>
                  {detail.slug === 'github' && detail.installationUrl && <p>First time connecting this account? <a href={detail.installationUrl} target="_blank" rel="noopener noreferrer">Install the GitHub App and select repositories (opens a new tab)</a>, then return here and click Connect GitHub.</p>}
                  {!detail.oauthAvailable && <p className="notice">{detail.unavailableReason}</p>}
                </form></details></> : <><h2>Connect a local fixture</h2><p>No {detail.name} login or real token is needed. This calls a local provider HTTP fixture and encrypts its credential.</p>
              <form onSubmit={event => { const values = form(event); void perform(async () => { await request(`/v1/projects/${project}/local/${detail.slug}-fixture`, 'POST', { label: values.get('label') }); }, `Local ${detail.name} fixture connected.`); }}>
                <label>Account label<input name="label" required maxLength={80} defaultValue={`${detail.name} local fixture`} /></label><button className="primary" disabled={busy}>{busy ? 'Connecting…' : 'Connect fixture'}</button></form></>}
              {detail.slug === 'github' && installations.pending && <section className="notice"><h2>{installations.items.length ? 'Choose a GitHub account' : 'Install the GitHub App'}</h2>
                <p>{installations.items.length ? 'Select the personal account or organization for this connection. GitHub will confirm access before saving it.' : 'No active installation was found. Install the App using the link above, then connect again.'}</p>
                <div className="actions">{installations.items.map(item => <button key={item.id} disabled={busy} onClick={() => { void perform(async () => {
                  const result = await request<{ authorizationUrl: string }>(`/v1/projects/${project}/connections/github/installation`, 'POST', { installationId: item.id });
                  window.location.assign(result.authorizationUrl);
                }, 'Opening GitHub account authorization.'); }}>{item.label}</button>)}</div></section>}
              <h2>Selected account</h2>{!matching.length ? <p>No active account. Connect {auth ? 'an authorized account' : 'a fixture'} to enable read tools.</p> : <ul className="ledger">{matching.map(account => <li key={account.id}><strong>{account.label}</strong><p>Permissions: {account.scopes.join(', ')}. Source: {account.source}.</p><button disabled={busy || account.id === defaultAccount} onClick={() => perform(async () => { await request(`/v1/projects/${project}/defaults/${detail.slug}`, 'PUT', { accountId: account.id }); }, 'Default account selected. Write tools disabled until reviewed again.')}>{account.id === defaultAccount ? 'Default account' : 'Use as default'}</button></li>)}</ul>}
              <h2>Tool permissions</h2><p>Writes modify the selected provider account and may notify collaborators. Enabling them confirms the selected account above. Keys also need explicit write permission.</p>
              {policy && <form key={JSON.stringify(policy)} onSubmit={event => {
                const values = form(event); const enabled = values.getAll('enabledTools'); const writes = values.getAll('writeTools');
                void perform(async () => { await request(`/v1/projects/${project}/tool-policy`, 'PUT', { toolkit: detail.slug, mode: values.get('mode'), enabledTools: [...new Set([...enabled, ...writes])], writeTools: writes, confirmWriteRisk: values.get('confirm') === 'on', ...(defaultAccount ? { acknowledgedAccounts: [{ toolkit: detail.slug, accountId: defaultAccount }] } : {}) }); }, 'Tool permissions saved.');
              }}><label>Tool discovery mode<select name="mode" defaultValue={policy.mode}><option value="direct">Direct tools</option><option value="discovery">Discovery meta-tools</option></select></label>
                <div className="tool-list">{detail.tools.map(tool => <details key={tool.slug}><summary>{tool.title} ({tool.risk})</summary><p>{tool.description}</p><p>Required permissions: {tool.required_permissions.join(', ')}</p>
                  <label className="check"><input type="checkbox" name={tool.risk === 'write' ? 'writeTools' : 'enabledTools'} value={tool.slug} disabled={!defaultAccount || busy || (readOnlyDevelopment && tool.risk === 'write')} defaultChecked={policy.policies.some(item => item.slug === tool.slug && item.enabled && (tool.risk === 'read' || item.write_enabled))} />Enable {tool.slug}</label>
                  <details><summary>Input schema</summary><pre>{JSON.stringify(tool.schema, null, 2)}</pre></details></details>)}</div>
                <label className="check"><input name="confirm" type="checkbox" disabled={!defaultAccount || readOnlyDevelopment} />I reviewed the write risks, provider permissions and selected account.</label>
                <button className="primary" disabled={busy || !defaultAccount}>Save tool permissions</button>{!defaultAccount && <p>Connect and select an account before enabling tools.</p>}</form>}
            </>}
          </section>}
          {pathname === '/app/connections' && <section><h1>Connections</h1><p>{auth ? 'Your connected accounts belong to this project. Reconnect if authorization expires. Disconnect stops new calls and removes saved credentials; an already authorized request may finish.' : 'Accounts belong to this project only. After an API restart, reconnect a stale local fixture without creating another account. Reconnection replaces its encrypted credential and disables selected-account writes for review. Disconnecting removes the credential and clears the default.'}</p>
            <label className="check"><input type="checkbox" checked={showHistory} onChange={event => setShowHistory(event.target.checked)} />Show disconnected account history</label>
            {!visibleAccounts.length ? <p className="empty">No current connections. <Link href="/app/apps">Choose an app to connect</Link>.</p> : <ul className="ledger">{visibleAccounts.map(account => <li key={account.id}><h2>{account.label}</h2><p>{account.toolkit_slug}: {account.status}. Source: {account.source}.</p><p>Permissions: {account.scopes.join(', ')}.</p><p>Last successful use: {account.last_used_at ? new Date(account.last_used_at).toLocaleString() : 'Not used yet'}.</p>
              <div className="actions"><Link href={`/app/apps/${account.toolkit_slug}`}>Review tools</Link>{account.toolkit_slug === 'github' && account.status === 'active' && <button disabled={busy || loading} onClick={() => { void perform(async () => { try { const result = await request<{ notice: string }>(`/v1/projects/${project}/connections/${account.id}/check`, 'POST', {}); return result.notice; } catch (error) { const current = await request<{ items: Account[] }>(`/v1/projects/${project}/connections`); setAccounts(current.items); throw error; } }, 'Connection checked.'); }}>Check connection</button>}{account.source === 'fixture' && ['active', 'needs_reauth', 'error'].includes(account.status) && <button disabled={busy || loading} onClick={() => { if (window.confirm(`Reconnect the local fixture ${account.label}? Its credential will be replaced and selected-account writes disabled for review.`)) void perform(async () => { await request(`/v1/projects/${project}/connections/${account.id}/reconnect`, 'POST', { confirmation: 'RECONNECT FIXTURE' }); }, 'Local fixture reconnected. Review selected-account writes before enabling them again.'); }}>Reconnect fixture</button>}{auth && account.source === 'live' && ['active', 'needs_reauth', 'error'].includes(account.status) && <button disabled={busy || loading} onClick={() => { if (window.confirm(`Reauthorize ${account.label}? Review provider consent and selected-account writes again.`)) void perform(async () => { const result = await request<{ authorizationUrl: string }>(`/v1/projects/${project}/connections/${account.id}/reconnect`, 'POST', { confirmation: 'RECONNECT OAUTH' }); window.location.assign(result.authorizationUrl); }, 'Opening provider authorization.'); }}>Reconnect account</button>}<button disabled={busy || account.status === 'revoked'} onClick={() => { if (window.confirm(`Disconnect ${account.label}? New calls stop immediately. An already-authorized request may finish.`)) void perform(async () => { const result = await request<{ notice?: string }>(`/v1/projects/${project}/connections/${account.id}`, 'DELETE', { confirmation: 'DISCONNECT' }); return result.notice ?? 'Connection disconnected. Local credential removed.'; }, 'Connection disconnected.'); }}>Disconnect</button></div></li>)}</ul>}
          </section>}
          {pathname === '/app/connect' && <section className="settings"><h1>Connect an agent</h1><p>One Streamable HTTP endpoint. A key binds only the Default project in this view. Connect using a scoped API key or an approved OAuth client when enabled below.</p><label>MCP endpoint<input readOnly value={`${api}/mcp`} /></label>
            <h2>Create a scoped key</h2><p>Keys are shown once and default to read-only. Do not put a key in a URL, screenshot, terminal command or source file.</p>
            <form onSubmit={event => {
              const values = form(event);
              setBusy(true); setError(''); setSecret('');
              void request<{ key: string }>(`/v1/projects/${project}/mcp-keys`, 'POST', { label: values.get('label'), expiresInDays: Number(values.get('days')), allowWrite: false, allowedToolIds: values.getAll('allowedTool').map(String) }).then(value => { setSecret(value.key); setNotice('Key created. Save it now; it cannot be retrieved again.'); }).catch(error => setError(error instanceof Error ? error.message : 'Key creation failed.')).finally(() => setBusy(false));
            }}><fieldset key={keyTools.map(tool => tool.slug).join(',')}><legend>Allowed read tools</legend><p>Choose the tools this key can use. Project permissions still apply on every call.</p>{keyTools.length ? keyTools.map(tool => <label className="check" key={tool.slug}><input type="checkbox" name="allowedTool" value={tool.slug} defaultChecked />{tool.title} ({tool.toolkit})</label>) : <p>No enabled read tools. Connect an account and enable its tools first.</p>}</fieldset><label>Key label<input name="label" required maxLength={80} defaultValue="MCP client" /></label><label>Expires in days<input name="days" type="number" min={1} max={365} defaultValue={90} required /></label><p>This form creates a key restricted to the selected read tools.</p><button className="primary" disabled={busy || loading || authOnly || !keyTools.length}>Create key</button></form>
            {secret && <section className="notice"><h2>Save your key once</h2><label>New MCP key<textarea readOnly value={secret} rows={3} spellCheck={false} autoComplete="off" /></label><div className="actions"><button onClick={() => { void navigator.clipboard.writeText(secret).then(() => setNotice('Key copied. Store it securely.'), () => setError('Clipboard unavailable. Select and copy the key manually.')); }}>Copy key</button><button onClick={() => { setSecret(''); setRevision(value => value + 1); }}>I saved the key</button></div></section>}
            <h2>Client setup</h2>{authOnly && <p>MCP access is disabled during authentication testing. Configure the reviewed live-test environment to enable keys and provider connections.</p>}<p>The official TypeScript SDK 1.32.2 and MCP Inspector 2.18.0 have passed hosted GitHub read tests. <Link href="/docs">View client setup</Link>. Claude Code, Cursor and other client/version tests have not been performed; no compatibility claim is made.</p><section className="notice"><h2>OAuth connection</h2>{oauthClients?.enabled ? <><p>Add this endpoint to an approved OAuth-capable MCP client and follow Clerk sign-in and consent. Request scope <code>{oauthClients.scope}</code>. Access is read-only and uses your Default project.</p><p>Manage OAuth clients in Settings. Blocking a client denies all its tokens locally; remove its authorization at Clerk to stop upstream refresh.</p></> : <p>OAuth is disabled in this environment until the configured resource, scope and approved clients pass verification. Scoped API keys remain available.</p>}<p>Dashboard sessions and provider tokens cannot be used as MCP credentials.</p></section>
          </section>}
          {pathname === '/app/usage' && usage && <section><h1>Usage</h1><p>Last seven days. These are recorded admissions for this environment.</p><dl className="metrics"><div><dt>Admitted calls</dt><dd>{usage.admitted}</dd></div><div><dt>Successful</dt><dd>{usage.success}</dd></div><div><dt>Failed or unknown</dt><dd>{usage.errors + usage.unknown}</dd></div><div><dt>Monthly remaining</dt><dd>{Math.max(0, usage.quota - usage.monthlyAdmitted)}</dd></div></dl><h2>Duration</h2><p>p50: {usage.p50_ms === null ? 'No measured calls' : `${Math.round(usage.p50_ms)} ms`}. p95: {usage.p95_ms === null ? 'No measured calls' : `${Math.round(usage.p95_ms)} ms`}.</p><h2>Apps used</h2>{usage.topApps.length ? <ul>{usage.topApps.map(item => <li key={item.toolkit_slug}>{item.toolkit_slug}: {item.admitted} admitted calls</li>)}</ul> : <p>No calls in this period. Connect an MCP client to invoke an enabled tool.</p>}<p>Monthly quota uses the UTC calendar month. Provider failures and unknown outcomes after admission count once; rejected calls and discovery do not. No overage is charged.</p></section>}
          {pathname === '/app/billing' && <section className="settings"><h1>Billing</h1>
            <dl className="ledger"><dt>Monthly invocation cap</dt><dd>{me.limits.invocations.toLocaleString()}</dd><dt>Connected accounts</dt><dd>{me.limits.accounts}</dd><dt>Projects</dt><dd>{me.limits.projects}</dd><dt>Active MCP keys</dt><dd>{me.limits.keys}</dd></dl>
            <BillingPanel billing={billing} plan={me.plan} disabled={busy || loading}
              onCheckout={() => { void perform(async () => {
                const prepared = await request<CheckoutPreparation>('/v1/billing/checkout', 'POST', { confirmation: 'START CHECKOUT' });
                if (auth) { await openTestSubscriptionCheckout(prepared, input => request<{ verified: boolean }>('/v1/billing/verify', 'POST', input)); return 'Test payment verified by the server. Review the paid-through date below.'; }
              }, 'Local checkout prepared. No payment has been made.'); }}
              onSimulate={(subscriptionId, outcome) => { void perform(async () => { await request('/v1/local/billing/simulate', 'POST', { subscriptionId, outcome, confirmation: 'SIMULATE PAYMENT' }); }, outcome === 'captured' ? 'Simulated payment verified. Pro applies only through the verified paid period.' : 'Simulated payment failed. No new paid period granted.'); }}
              onCancel={subscriptionId => { if (window.confirm('Cancel this subscription at the end of its verified paid period? Paid access remains until then.')) void perform(async () => { await request('/v1/billing/cancel', 'POST', { subscriptionId, confirmation: 'CANCEL AT PERIOD END' }); }, 'Cycle-end cancellation recorded. Verified paid access remains until the paid-through date.'); }} />
          </section>}
          {pathname === '/app/settings' && <section className="settings"><h1>Settings</h1><h2>Workspace</h2><form onSubmit={event => { const values = form(event); void perform(async () => { await request('/v1/workspace', 'PATCH', { name: values.get('name') }); }, 'Workspace name saved.'); }}><label>Workspace name<input name="name" defaultValue={me.workspace_name} maxLength={80} required /></label><button className="primary" disabled={busy}>Save workspace name</button></form>
            <h2>Projects</h2><p>Default is created automatically. Free permits one active project; Pro permits five.</p><ul className="ledger">{projects.map(item => <li key={item.id}>{item.name} ({item.is_default ? 'default' : item.state})</li>)}</ul>
            <form onSubmit={event => { const values = form(event); void perform(async () => { await request('/v1/projects', 'POST', { name: values.get('name') }); }, 'Project created.'); }}><label>New project name<input name="name" maxLength={80} required disabled={me.limits.projects <= projects.filter(item => item.state === 'active').length} /></label><button disabled={busy || me.limits.projects <= projects.filter(item => item.state === 'active').length}>Create project</button>{me.limits.projects <= projects.filter(item => item.state === 'active').length && <p>Current plan project limit reached. No data is deleted.</p>}</form>
            <h2>OAuth clients</h2><p>Read-only access to the Default project. A local block also denies refreshed tokens and new consent for that client; reconnection needs operator review. Upstream Clerk authorization is separate.</p>{!oauthClients?.items.length ? <p>No OAuth clients have accessed this workspace.</p> : <ul className="ledger">{oauthClients.items.map(client => <li key={client.id}><strong>{client.client_id}</strong><p>{client.revoked_at ? 'Blocked locally' : `Access expires ${new Date(client.expires_at).toLocaleString()}`}. Scope: {client.scopes.join(', ')}. Last used: {client.last_used_at ? new Date(client.last_used_at).toLocaleString() : 'Not used yet'}.</p><button disabled={busy || !!client.revoked_at} onClick={() => { if (window.confirm('Block this OAuth client locally? Its current and future tokens will be denied. Remove its authorization at Clerk to stop upstream refresh; reconnection requires operator review.')) void perform(async () => { const result = await request<{ notice: string }>(`/v1/mcp-grants/${client.id}`, 'DELETE', { confirmation: 'REVOKE OAUTH CLIENT' }); return result.notice; }, 'OAuth client blocked.'); }}>Revoke OAuth client</button></li>)}</ul>}
            <h2>MCP keys</h2>{!keys.length ? <p>No keys created. <Link href="/app/connect">Create a scoped key</Link>.</p> : <ul className="ledger">{keys.map(key => <li key={key.id}><strong>{key.label}</strong><p><code>{key.public_prefix}…</code> {key.allow_write ? 'Write-capable' : 'Read-only'}. Allowed tools: {key.allowed_tool_ids === null ? 'All permitted project tools' : key.allowed_tool_ids.length ? key.allowed_tool_ids.join(', ') : 'None'}. {key.revoked_at ? 'Revoked' : `Expires ${new Date(key.expires_at).toLocaleDateString()}`}.</p><div className="actions"><button disabled={busy || !!key.revoked_at} onClick={() => { if (window.confirm(`Rotate ${key.label}? A new one-time key is issued and this key is revoked immediately.`)) void perform(async () => { const value = await request<{ key: string }>(`/v1/projects/${project}/mcp-keys/${key.id}/rotate`, 'POST', { confirmation: 'ROTATE KEY' }); setSecret(value.key); }, 'Key rotated. The previous key is revoked; save the new one now.'); }}>Rotate key</button><button disabled={busy || !!key.revoked_at} onClick={() => { if (window.confirm(`Revoke ${key.label}? Its next MCP request will be denied.`)) void perform(async () => { await request(`/v1/projects/${project}/mcp-keys/${key.id}`, 'DELETE', { confirmation: 'REVOKE KEY' }); }, 'MCP key revoked.'); }}>Revoke key</button></div></li>)}</ul>}
            {secret && <section className="notice"><h2>Save your rotated key once</h2><label>New MCP key<textarea readOnly value={secret} rows={3} spellCheck={false} autoComplete="off" /></label><div className="actions"><button onClick={() => { void navigator.clipboard.writeText(secret).then(() => setNotice('Key copied. Store it securely.'), () => setError('Clipboard unavailable. Select and copy the key manually.')); }}>Copy key</button><button onClick={() => { setSecret(''); setRevision(value => value + 1); }}>I saved the key</button></div></section>}
            <h2>OAuth grants</h2><p>MCP OAuth is not enabled. No OAuth client grants are issued by this build.</p><h2>Audit events</h2>{!audit.length ? <p>No recorded changes yet.</p> : <ul className="ledger">{audit.map((event, index) => <li key={`${event.timestamp}-${index}`}>{event.action}<p className="secondary">{new Date(event.timestamp).toLocaleString()}</p></li>)}</ul>}
            <h2>Delete workspace</h2><p>This immediately disables access and queues removal. Full removal processing and upstream revocation remain incomplete. Local deletion cannot undo a remote action or erase backups immediately.</p><form onSubmit={event => { const values = form(event); if (window.confirm('Disable this workspace and queue deletion? This cannot be undone in the dashboard.')) void perform(async () => { await request('/v1/workspace', 'DELETE', { confirmation: values.get('confirmation') }); sessionStorage.removeItem('connecthub.local-session'); router.replace('/sign-in'); }, 'Workspace access disabled; removal queued.'); }}><label>Type DELETE WORKSPACE<input name="confirmation" required pattern="DELETE WORKSPACE" autoComplete="off" /></label><button disabled={busy || !!auth}>Disable and queue deletion</button>{auth && <p>Live workspace deletion is unavailable until provider revocation, billing and retention handling are verified. You can revoke individual keys and connections.</p>}</form>
          </section>}
        </>}
      </main>
    </div>
  </div>;
}
