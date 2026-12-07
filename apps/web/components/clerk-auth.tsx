'use client';
import { SignIn, SignUp, useAuth, useClerk } from '@clerk/nextjs';
import { useEffect, useMemo } from 'react';
import { useRouter } from 'next/navigation';
import { Dashboard } from './dashboard';

export function ClerkSignIn() { return <SignIn routing="hash" signUpUrl="/sign-up" forceRedirectUrl="/app" />; }
export function ClerkSignUp() { return <SignUp routing="hash" signInUrl="/sign-in" forceRedirectUrl="/app" />; }

export function ClerkDashboard({ name, authOnly = false, readOnlyDevelopment = false }: { name: string; authOnly?: boolean; readOnlyDevelopment?: boolean }) {
  const { isLoaded, isSignedIn, sessionId, getToken } = useAuth();
  const clerk = useClerk();
  const router = useRouter();
  useEffect(() => { if (isLoaded && !isSignedIn) router.replace('/sign-in'); }, [isLoaded, isSignedIn, router]);
  const auth = useMemo(() => ({ sessionId: sessionId ?? '', getToken,
    signOut: async () => { await clerk.signOut({ redirectUrl: '/sign-in' }); } }), [sessionId, getToken, clerk]);
  if (!isLoaded || !isSignedIn || !sessionId) return <main id="main" className="auth"><p role="status">Checking your session…</p></main>;
  return <Dashboard key={sessionId} name={name} auth={auth} authOnly={authOnly} readOnlyDevelopment={readOnlyDevelopment} />;
}
