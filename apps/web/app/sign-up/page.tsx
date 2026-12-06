import Link from 'next/link';
import { SignIn } from '../../components/sign-in';
import { ClerkSignUp } from '../../components/clerk-auth';
export const dynamic = 'force-dynamic';
export const metadata = { title: 'Create account' };
export default function Page() {
  return <main id="main" className="auth"><Link className="wordmark" href="/">{process.env.APP_NAME || 'ConnectHub'}</Link><h1>Create account</h1>{process.env.APP_MODE === 'local' ? <SignIn local /> : <ClerkSignUp />}</main>;
}
