import Link from 'next/link';
import { SignIn } from '../../components/sign-in';
import { ClerkSignIn } from '../../components/clerk-auth';
export const dynamic = 'force-dynamic';
export const metadata = { title: 'Sign in' };
export default function Page() {
  return <main id="main" className="auth"><Link className="wordmark" href="/">{process.env.APP_NAME || 'ConnectHub'}</Link><h1>Sign in</h1>{process.env.APP_MODE === 'local' ? <SignIn local /> : <ClerkSignIn />}</main>;
}
