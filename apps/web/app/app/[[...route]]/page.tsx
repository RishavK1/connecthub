import { notFound } from 'next/navigation';
import { Dashboard } from '../../../components/dashboard';
import { ClerkDashboard } from '../../../components/clerk-auth';
import { auth } from '@clerk/nextjs/server';
export const dynamic = 'force-dynamic';
const pages: Record<string, string> = { '': 'Overview', apps: 'Apps', connections: 'Connections', connect: 'Connect agent', usage: 'Usage', billing: 'Billing', settings: 'Settings' };
export async function generateMetadata({ params }: { params: Promise<{ route?: string[] }> }) {
  const { route = [] } = await params;
  return { title: route[0] === 'apps' && route[1] ? 'App tools and permissions' : pages[route.join('/')] || 'Dashboard' };
}
export default async function Page({ params }: { params: Promise<{ route?: string[] }> }) {
  const { route = [] } = await params;
  if (!(route.join('/') in pages) && !(route.length === 2 && route[0] === 'apps' && /^[a-z]+$/.test(route[1]))) notFound();
  const name = process.env.APP_NAME || 'ConnectHub';
  if (process.env.APP_MODE === 'local') return <Dashboard name={name} />;
  await auth.protect();
  return <ClerkDashboard name={name} authOnly={process.env.APP_MODE === 'auth-test'} readOnlyDevelopment={process.env.DEVELOPMENT_ACCESS === 'github-read-only'} />;
}
