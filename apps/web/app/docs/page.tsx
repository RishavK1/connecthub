import Link from 'next/link';
const endpoint = `${process.env.NEXT_PUBLIC_API_ORIGIN || 'http://localhost:4000'}/mcp`;
export const metadata = { title: 'Documentation' };
export default function Docs() {
  return <main id="main" className="public-main prose"><Link href="/">Home</Link><h1>Setup and MCP access</h1>
    <h2>Run locally</h2><p>The root README and implementation status record the current verified commands. Use the pinned local pnpm launcher if pnpm is not installed.</p>
    <pre><code>{'./scripts/pnpm setup:local\n./scripts/pnpm dev\n./scripts/pnpm doctor'}</code></pre>
    <h2>Connect a fixture</h2><ol><li>Sign in as Alice or Bob.</li><li>Open Apps, select GitHub and connect a named local fixture.</li><li>Review the six tool schemas. Reads are enabled; writes remain disabled.</li><li>Open Connect agent and create a read-only project key. Save it once in secure client storage.</li></ol>
    <h2>Use the MCP SDK</h2><p>Streamable HTTP has passed hosted GitHub read tests using the official TypeScript SDK 1.32.2 and MCP Inspector 2.18.0, negotiating protocol 2025-11-25. Claude Code, Cursor and other client versions have not been tested. Supply a key from a process environment, not a URL or command-line literal.</p>
    <pre><code>{`import { Client } from '@modelcontextprotocol/sdk/client/index.js';\nimport { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';\nconst client = new Client({ name: 'my-client', version: '1.0.0' });\nawait client.connect(new StreamableHTTPClientTransport(\n  new URL('${endpoint}'),\n  { requestInit: { headers: {\n    Authorization: \`Bearer \${process.env.CONNECTHUB_MCP_KEY}\`\n  } } }\n));\nconsole.log(await client.listTools());\nawait client.close();`}</code></pre>
    <h2>Check with MCP Inspector</h2><p>Create a read-only project key with github_list_repositories enabled. Save it in an ignored file that only your OS user can read, such as .local/live-test.key. Never paste the key into a command or URL. The check suppresses credentials and repository results.</p>
    <pre><code>{'npm install --prefix .local/mcp-inspector --save-exact --ignore-scripts --no-audit --no-fund @modelcontextprotocol/inspector@2.18.0\n./scripts/pnpm test:client'}</code></pre>
    <p>Local checks use the root local environment. An explicitly authorized live-test check must load its configured environment and set CONFIRM_LIVE_READ to AUTHORIZED TEST ACCOUNT READ. The command performs one bounded repository read; revoke a temporary key in Settings afterward. Inspector has also passed unauthenticated and revoked-key denial checks. MCP OAuth and other client products remain unverified.</p>
    <h2>Permissions and metering</h2><p>Keys bind one owned project. Tool policies, account permissions and key write restrictions are checked on every invocation. Discovery cannot bypass these checks. Admitted calls, including provider failures, reserve one monthly usage unit. Internal read retries do not double-count. Local counts describe fixture activity only.</p>
    <h2>Current limitations</h2><p>The hosted environment is owner-only development with GitHub read access. Other providers require live verification and applicable provider approvals; writes and payments remain disabled there. Resource-specific MCP OAuth, public distribution, billing and remaining launch gates are incomplete. This is not a public production release. Restarting a local fixture server invalidates its tokens; use Reconnect fixture in Connections.</p>
    <Link href="/app">Open dashboard</Link>
  </main>;
}
