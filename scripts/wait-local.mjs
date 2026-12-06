import { setTimeout } from 'node:timers/promises';
// Finite local service readiness, never polling an external provider.
const deadline = Date.now() + 30_000;
while (Date.now() < deadline) {
  try {
    const results = await Promise.all(['http://localhost:3000/', 'http://localhost:4000/health/ready'].map(url => fetch(url, { signal: AbortSignal.timeout(1000) })));
    if (results.every(response => response.ok)) process.exit(0);
  } catch { /* Keep waiting within this fixed local startup deadline. */ }
  await setTimeout(250);
}
console.error('Local web/API readiness deadline exceeded. Check sanitized service logs.');
process.exitCode = 1;
