import { clerkMiddleware } from '@clerk/nextjs/server';
import { NextResponse, type NextRequest, type NextFetchEvent } from 'next/server';
const webOrigin = process.env.WEB_ORIGIN || 'http://localhost:3000';
const liveMiddleware = clerkMiddleware({ authorizedParties: [webOrigin],
  signInUrl: `${webOrigin}/sign-in`, signUpUrl: `${webOrigin}/sign-up` });
export default function proxy(request: NextRequest, event: NextFetchEvent) {
  if (process.env.APP_MODE === 'local') return NextResponse.next();
  // No SDK keyless auto-provisioning or demo fallback outside local mode.
  if (!process.env.NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY || !process.env.CLERK_SECRET_KEY) {
    return new NextResponse('Authentication configuration is incomplete. Contact the operator.', { status: 503 });
  }
  return liveMiddleware(request, event);
}
export const config = { matcher: ['/((?!_next|.*\\.(?:css|js|png|jpg|svg|ico|woff2?)).*)'] };
