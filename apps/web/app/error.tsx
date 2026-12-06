'use client';
export default function ErrorPage({ reset }: { reset: () => void }) { return <main id="main" className="public-main"><h1>Page unavailable</h1><p>Reload the page. If the problem continues, check local service health with pnpm doctor.</p><button onClick={reset}>Retry page</button></main>; }
