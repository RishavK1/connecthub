import { createServer } from 'node:http';
import { createHmac, randomBytes } from 'node:crypto';
import { plans } from '../../config/src/index.ts';
const id = (prefix: string) => `${prefix}_${randomBytes(7).toString('hex')}`;
export async function startBillingFixture(mode: string, secrets: { secret: string; webhookSecret: string }) {
  if (mode !== 'local') throw new Error('Billing fixture forbidden outside local mode');
  const keyId = 'rzp_test_fixture';
  const planId = 'plan_00000000000001';
  const auth = `Basic ${Buffer.from(`${keyId}:${secrets.secret}`).toString('base64')}`;
  const subscriptions = new Map<string, Record<string, any>>();
  const payments = new Map<string, Record<string, any>>();
  const invoices = new Map<string, Record<string, any>>();
  const cancellations = new Set<string>();
  const calls: { method: string; path: string }[] = [];
  let failure = 0;
  let loseCreateResponse = false;
  let loseCancelResponse = false;
  const server = createServer(async (req, res) => {
    res.setHeader('Content-Type', 'application/json');
    if (req.headers.authorization !== auth) { res.writeHead(401).end('{}'); return; }
    const url = new URL(req.url || '/', 'http://fixture');
    calls.push({ method: req.method || '', path: url.pathname });
    if (failure) { res.writeHead(failure).end('{"error":"fixture billing unavailable"}'); return; }
    let body: Record<string, any> = {};
    if (req.method === 'POST') {
      if (req.headers['content-type'] !== 'application/json') { res.writeHead(400).end('{}'); return; }
      const chunks: Buffer[] = []; let size = 0;
      for await (const chunk of req) { size += chunk.length; if (size > 262144) { res.writeHead(413).end('{}'); return; } chunks.push(chunk); }
      try { body = JSON.parse(Buffer.concat(chunks).toString('utf8')); } catch { res.writeHead(400).end('{}'); return; }
    }
    if (req.method === 'POST' && url.pathname === '/v1/subscriptions') {
      if (body.plan_id !== planId || body.quantity !== 1 || body.total_count !== 120 || body.customer_notify !== true ||
          typeof body.notes?.workspace_id !== 'string' || typeof body.notes?.operation_id !== 'string' ||
          Object.keys(body).some(key => !['plan_id', 'quantity', 'total_count', 'customer_notify', 'notes'].includes(key))) { res.writeHead(400).end('{}'); return; }
      const subscription = { id: id('sub'), plan_id: planId, status: 'created', quantity: 1, notes: body.notes,
        current_start: null, current_end: null, email: 'must-not-return@example.test' };
      subscriptions.set(subscription.id, subscription);
      if (loseCreateResponse) { res.destroy(); return; }
      res.end(JSON.stringify(subscription)); return;
    }
    const match = url.pathname.match(/^\/v1\/(subscriptions|payments|invoices)\/([A-Za-z0-9_]+)(\/cancel)?$/);
    if (!match) { res.writeHead(404).end('{}'); return; }
    const entity = (match[1] === 'subscriptions' ? subscriptions : match[1] === 'payments' ? payments : invoices).get(match[2]!);
    if (!entity) { res.writeHead(404).end('{}'); return; }
    if (req.method === 'POST' && match[3] === '/cancel' && match[1] === 'subscriptions') {
      if (body.cancel_at_cycle_end !== true || !entity.current_end || cancellations.has(entity.id)) { res.writeHead(400).end('{}'); return; }
      cancellations.add(entity.id);
      if (loseCancelResponse) { res.destroy(); return; }
      res.end(JSON.stringify(entity)); return;
    }
    if (req.method !== 'GET' || match[3]) { res.writeHead(404).end('{}'); return; }
    res.end(JSON.stringify(entity));
  });
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve));
  const address = server.address();
  if (!address || typeof address === 'string') throw new Error('Fixture failed');
  const signature = (payment: string, subscription: string) => createHmac('sha256', secrets.secret).update(`${payment}|${subscription}`).digest('hex');
  return {
    origin: `http://127.0.0.1:${address.port}`, keyId, planId, calls,
    restore(snapshot: { subscriptions: Record<string, any>[]; payments: Record<string, any>[] }) {
      for (const row of snapshot.subscriptions) {
        if (row.source !== 'fixture' || !row.operation_id || row.provider_plan_id !== planId) continue;
        const related = snapshot.payments.filter(payment => payment.subscription_id === row.id && payment.workspace_id === row.workspace_id);
        const starts = related.filter(payment => payment.paid_from).map(payment => Math.floor(new Date(payment.paid_from).getTime() / 1000));
        subscriptions.set(row.provider_subscription_id, { id: row.provider_subscription_id, plan_id: planId, quantity: 1,
          status: row.state === 'pending' ? 'created' : row.state === 'canceled' ? 'cancelled' : row.state,
          notes: { workspace_id: row.workspace_id, operation_id: row.operation_id },
          current_start: starts.length ? Math.max(...starts) : null,
          current_end: row.paid_through ? Math.floor(new Date(row.paid_through).getTime() / 1000) : null });
        if (row.cancel_at_period_end) cancellations.add(row.provider_subscription_id);
        for (const payment of related) {
          if (!payment.provider_invoice_id || !payment.paid_from || !payment.paid_until || !payment.paid_at) continue;
          payments.set(payment.provider_payment_id, { id: payment.provider_payment_id, status: payment.state,
            amount: payment.amount_paise, currency: payment.currency, captured: payment.state === 'captured',
            amount_refunded: payment.state === 'refunded' ? payment.amount_paise : 0,
            invoice_id: payment.provider_invoice_id, created_at: Math.floor(new Date(payment.paid_at).getTime() / 1000) });
          invoices.set(payment.provider_invoice_id, { id: payment.provider_invoice_id, subscription_id: row.provider_subscription_id, payment_id: payment.provider_payment_id,
            status: 'paid', amount: payment.amount_paise, amount_paid: payment.amount_paise, amount_due: 0, currency: payment.currency,
            billing_start: Math.floor(new Date(payment.paid_from).getTime() / 1000), billing_end: Math.floor(new Date(payment.paid_until).getTime() / 1000),
            paid_at: Math.floor(new Date(payment.paid_at).getTime() / 1000) });
        }
      }
    },
    async simulate(subscriptionId: string, outcome: 'captured' | 'failed') {
      const subscription = subscriptions.get(subscriptionId);
      if (!subscription || cancellations.has(subscriptionId)) throw new Error('Fixture subscription unavailable or canceled');
      const now = Math.floor(Date.now() / 1000);
      const from = subscription.current_end && subscription.current_end <= now ? subscription.current_end : now;
      const until = from + 30 * 86400;
      const payment = { id: id('pay'), status: outcome, amount: plans.pro.amountPaise, currency: 'INR', captured: outcome === 'captured',
        amount_refunded: 0, invoice_id: id('inv'), created_at: now, card: { number: 'must-not-return' } };
      const invoice = { id: payment.invoice_id, subscription_id: subscriptionId, payment_id: payment.id, status: outcome === 'captured' ? 'paid' : 'issued',
        amount: plans.pro.amountPaise, amount_paid: outcome === 'captured' ? plans.pro.amountPaise : 0, amount_due: outcome === 'captured' ? 0 : plans.pro.amountPaise,
        currency: 'INR', billing_start: from, billing_end: until, paid_at: outcome === 'captured' ? now : null };
      payments.set(payment.id, payment); invoices.set(invoice.id, invoice);
      subscription.status = outcome === 'captured' ? 'active' : 'pending';
      if (outcome === 'captured') { subscription.current_start = from; subscription.current_end = until; }
      return { paymentId: payment.id, signature: signature(payment.id, subscriptionId) };
    },
    webhook(body: unknown) { const raw = Buffer.from(JSON.stringify(body)); return { raw, signature: createHmac('sha256', secrets.webhookSecret).update(raw).digest('hex') }; },
    setFailure(value: number) { failure = value; },
    setLoseCreateResponse(value: boolean) { loseCreateResponse = value; },
    setLoseCancelResponse(value: boolean) { loseCancelResponse = value; },
    alterSubscription(identifier: string, values: Record<string, unknown>) { Object.assign(subscriptions.get(identifier) ?? {}, values); },
    alterPayment(identifier: string, values: Record<string, unknown>) { Object.assign(payments.get(identifier) ?? {}, values); },
    alterInvoice(identifier: string, values: Record<string, unknown>) { Object.assign(invoices.get(identifier) ?? {}, values); },
    close: () => new Promise<void>((resolve, reject) => server.close(error => error ? reject(error) : resolve())),
  };
}
