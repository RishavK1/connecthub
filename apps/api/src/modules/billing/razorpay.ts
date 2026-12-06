import { createHmac, timingSafeEqual } from 'node:crypto';
import { z } from 'zod';
import { boundedHttp } from '../../../../../packages/integration-core/src/http.ts';
import type { ProviderHttp } from '../../../../../packages/integration-core/src/index.ts';
import { AppError } from '../../../../../packages/contracts/src/index.ts';
import { subscriptionSchema, paymentSchema, invoiceSchema, subscriptionId, paymentId, invoiceId, planId, type BillingAdapter } from './contracts.ts';
export function verifyHmac(raw: Buffer | string, signature: string, secret: string) {
  if (!/^[a-f0-9]{64}$/.test(signature)) return false;
  const expected = createHmac('sha256', secret).update(raw).digest();
  return timingSafeEqual(expected, Buffer.from(signature, 'hex'));
}
export function razorpayBillingAdapter(options: {
  keyId: string; secret: string; webhookSecret: string; planId: string;
  boundary?: { http: () => ProviderHttp };
}): BillingAdapter {
  if (!/^rzp_(test|live)_[A-Za-z0-9]{1,80}$/.test(options.keyId) || options.secret.length < 16 || options.webhookSecret.length < 16 || !planId.safeParse(options.planId).success) throw new Error('Invalid Razorpay billing configuration');
  const http = () => options.boundary?.http() ?? boundedHttp({ base: 'https://api.razorpay.com', allowedHosts: ['api.razorpay.com'], token: '',
    headers: { Authorization: `Basic ${Buffer.from(`${options.keyId}:${options.secret}`).toString('base64')}` } });
  async function checked<T>(schema: z.ZodType<T>, request: Parameters<ProviderHttp['request']>[0]) {
    const result = schema.safeParse((await http().request(request)).data);
    if (!result.success) throw new AppError('PROVIDER_ERROR', 'Billing provider returned an unsupported response. No entitlement change applied.', 502);
    return result.data;
  }
  return {
    source: 'live', planId: options.planId, keyId: options.keyId,
    async create(workspaceId, operationId) {
      if (!z.uuid().safeParse(workspaceId).success || !z.uuid().safeParse(operationId).success) throw new AppError('INVALID_INPUT', 'Invalid billing owner or operation.');
      return checked(subscriptionSchema, { method: 'POST', path: '/v1/subscriptions', safeRead: false,
        body: { plan_id: options.planId, total_count: 120, quantity: 1, customer_notify: true,
          notes: { workspace_id: workspaceId, operation_id: operationId } } });
    },
    async subscription(id) {
      if (!subscriptionId.safeParse(id).success) throw new AppError('INVALID_INPUT', 'Invalid subscription.');
      return checked(subscriptionSchema, { method: 'GET', path: `/v1/subscriptions/${id}`, safeRead: true });
    },
    async payment(id) {
      if (!paymentId.safeParse(id).success) throw new AppError('INVALID_INPUT', 'Invalid payment.');
      return checked(paymentSchema, { method: 'GET', path: `/v1/payments/${id}`, safeRead: true });
    },
    async invoice(id) {
      if (!invoiceId.safeParse(id).success) throw new AppError('INVALID_INPUT', 'Invalid invoice.');
      return checked(invoiceSchema, { method: 'GET', path: `/v1/invoices/${id}`, safeRead: true });
    },
    async cancel(id) {
      if (!subscriptionId.safeParse(id).success) throw new AppError('INVALID_INPUT', 'Invalid subscription.');
      return checked(subscriptionSchema, { method: 'POST', path: `/v1/subscriptions/${id}/cancel`, body: { cancel_at_cycle_end: true }, safeRead: false });
    },
    verifyCheckout: (payment, subscription, signature) => verifyHmac(`${payment}|${subscription}`, signature, options.secret),
    verifyWebhook: (raw, signature) => verifyHmac(raw, signature, options.webhookSecret),
  };
}
