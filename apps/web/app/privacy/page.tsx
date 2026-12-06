import Link from 'next/link';
export const metadata = { title: 'Privacy draft' };
export default function Privacy() {
  return <main id="main" className="public-main prose"><Link href="/">Home</Link><h1>Privacy notice draft</h1><p className="notice">Owner and legal review required. This draft is not an approved public launch policy.</p>
    <h2>Data used by this build</h2><p>The local build stores test identity, workspace settings, encrypted fixture credentials, hashed MCP keys and sanitized invocation/audit metadata in your local database. Provider arguments and results are not retained by default.</p>
    <h2>Access and deletion</h2><p>Revoking a key denies its next request. Disconnecting removes the encrypted credential. A deletion request disables workspace access immediately and creates a removal job. Full removal processing and upstream revocation are not yet complete in this build. Do not interpret a queued job as completed erasure.</p>
    <h2>Retention and third parties</h2><p>The intended metadata retention is 90 days, subject to reviewed legal requirements. Production backup expiry, merchant payment retention, contact details and applicable rights must be finalized before launch. Local fixture traffic does not authorize any external provider request. No compliance certification is claimed.</p></main>;
}
