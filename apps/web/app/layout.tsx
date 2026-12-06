import type { Metadata } from 'next';
import type { ReactNode } from 'react';
import { ClerkProvider } from '@clerk/nextjs';
import './globals.css';
const name = process.env.APP_NAME || 'ConnectHub';
export const metadata: Metadata = {
  title: { default: name, template: `%s | ${name}` },
  description: 'Discover bounded tools, review account permissions and connect scoped MCP clients. Local development build.',
  robots: { index: false, follow: false },
};
export default function RootLayout({ children }: { children: ReactNode }) {
  const content = <><a className="skip" href="#main">Skip to content</a>{children}</>;
  const live = process.env.APP_MODE !== 'local';
  if (live && !process.env.NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY) throw new Error('Clerk publishable key required outside local mode');
  return <html lang="en"><body>{live ? <ClerkProvider publishableKey={process.env.NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY!} signInUrl="/sign-in" signUpUrl="/sign-up" signInFallbackRedirectUrl="/app" signUpFallbackRedirectUrl="/app">{content}</ClerkProvider> : content}</body></html>;
}
