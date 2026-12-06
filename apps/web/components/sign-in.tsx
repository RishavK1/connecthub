'use client';
import { useState } from 'react';
import { useRouter } from 'next/navigation';
const api = process.env.NEXT_PUBLIC_API_ORIGIN || 'http://localhost:4000';
export function SignIn({ local }: { local: boolean }) {
  const [pending, setPending] = useState(false);
  const [error, setError] = useState('');
  const router = useRouter();
  async function signIn(identity: string) {
    setPending(true); setError('');
    try {
      const response = await fetch(`${api}/v1/local/sign-in`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ identity }), signal: AbortSignal.timeout(10000) });
      const body = await response.json();
      if (!response.ok) throw new Error(body.error?.message || 'Sign in failed.');
      sessionStorage.setItem('connecthub.local-session', body.data.token);
      router.push('/app');
    } catch (error) { setError(error instanceof Error ? error.message : 'API unavailable. Start pnpm dev and retry.'); }
    finally { setPending(false); }
  }
  if (!local) return <p className="notice">Clerk login is not enabled in this build. Local test identities are never a live authentication fallback.</p>;
  return <><p>Choose an explicit local test identity. Accounts and connections are fixtures, not live provider accounts. Sessions expire after one hour.</p>
    <div className="actions"><button className="primary" disabled={pending} onClick={() => signIn('alice')}>{pending ? 'Signing in…' : 'Continue as Alice'}</button><button disabled={pending} onClick={() => signIn('bob')}>Continue as Bob</button></div>
    {error && <p className="error" role="alert">{error} If offline, start the API and retry.</p>}</>;
}
