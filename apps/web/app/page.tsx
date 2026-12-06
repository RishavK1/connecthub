import Link from 'next/link';
export const dynamic = 'force-dynamic';
export default function Home() {
  const name = process.env.APP_NAME || 'ConnectHub';
  const local = process.env.APP_MODE === 'local';
  const authOnly = process.env.APP_MODE === 'auth-test';
  return <>
    <header className="public-header"><Link className="wordmark" href="/">{name}</Link><nav aria-label="Main"><Link href="/docs">Docs</Link><Link href="/sign-in">Sign in</Link></nav></header>
    <main id="main" className="public-main">
      <section className="intro"><h1>Review your tools before you connect an agent.</h1>
        <p>Find an integration, connect an authorized account and choose exactly what an MCP client may use. Reads are enabled after connection. Writes need your explicit approval.</p>
        <Link className="button primary" href="/sign-in">{local ? 'Open local demo' : 'Sign in'}</Link>
        <p className="notice">{authOnly ? 'Authentication test. Sign in with Clerk; your workspace is stored in the configured development database. Provider connections, MCP access and payments are disabled.' : local ? 'Development build. Available connections use local HTTP fixtures. Live OAuth and billing are not enabled in this profile.' : 'Private live-test build. Only configured account connections are available. Public launch and live charges remain gated.'}</p>
      </section>
      <section><h2>An inspectable tool catalog</h2><p>Browse provider permissions, read/write risk and bounded input schemas in one dashboard. Eight providers each have six implemented tool mappings.</p>
        <ul className="ledger"><li>Repositories: list and get metadata</li><li>Issues: list, get and explicitly create</li><li>Comments: explicitly add to an issue</li></ul>
      </section>
      <section><h2>Defined limits, no automatic overage</h2>
        <div className="table-wrap" role="region" aria-label="Plan limits comparison" tabIndex={0}><table><caption>Commercial defaults. Paid billing is not activated.</caption><thead><tr><th scope="col">Monthly plan</th><th scope="col">Price</th><th scope="col">Invocations</th><th scope="col">Connected accounts</th></tr></thead>
          <tbody><tr><th scope="row">Free</th><td>₹0</td><td>1,000</td><td>5</td></tr><tr><th scope="row">Pro</th><td>₹999</td><td>25,000</td><td>30</td></tr></tbody></table></div>
        <p>Quota resets on the first UTC day of each month. A provider failure after admission counts once. Rejected calls and discovery do not count. Pricing, taxes and merchant approval require owner review before paid launch.</p>
      </section>
    </main><footer className="public-footer"><Link href="/privacy">Privacy draft</Link><Link href="/terms">Terms draft</Link><Link href="/docs">Setup and limitations</Link></footer>
  </>;
}
