import { z } from 'zod';
import { AppError } from '../../../../../packages/contracts/src/index.ts';
import { plans } from '../../../../../packages/config/src/index.ts';
export const subscriptionId = z.string().regex(/^sub_[A-Za-z0-9]{14}$/);
export const paymentId = z.string().regex(/^pay_[A-Za-z0-9]{14}$/);
export const invoiceId = z.string().regex(/^inv_[A-Za-z0-9]{14}$/);
export const planId = z.string().regex(/^plan_[A-Za-z0-9]{14}$/);
const timestamp = z.number().int().positive().max(4765046400);
export const subscriptionSchema = z.object({
  id: subscriptionId, plan_id: planId,
  status: z.enum(['created', 'authenticated', 'active', 'pending', 'halted', 'cancelled', 'completed', 'expired', 'paused']),
  quantity: z.literal(1), notes: z.object({ workspace_id: z.uuid(), operation_id: z.uuid() }),
  current_start: timestamp.nullable(), current_end: timestamp.nullable(),
});
export const paymentSchema = z.object({
  id: paymentId, status: z.enum(['created', 'authorized', 'captured', 'failed', 'refunded']),
  amount: z.number().int().nonnegative(), currency: z.string().max(10),
  captured: z.boolean(), amount_refunded: z.number().int().nonnegative(), invoice_id: invoiceId.nullable(),
  created_at: timestamp,
});
export const invoiceSchema = z.object({
  id: invoiceId, subscription_id: subscriptionId, payment_id: paymentId.nullable(),
  status: z.string().max(30), amount: z.number().int().nonnegative(),
  amount_paid: z.number().int().nonnegative(), amount_due: z.number().int().nonnegative(),
  currency: z.string().max(10), billing_start: timestamp.nullable(), billing_end: timestamp.nullable(),
  paid_at: timestamp.nullable(),
});
export type Subscription = z.infer<typeof subscriptionSchema>;
export type Payment = z.infer<typeof paymentSchema>;
export type Invoice = z.infer<typeof invoiceSchema>;
export interface BillingAdapter {
  readonly source: 'fixture' | 'live';
  readonly planId: string;
  readonly keyId: string;
  create(workspaceId: string, operationId: string): Promise<Subscription>;
  subscription(id: string): Promise<Subscription>;
  payment(id: string): Promise<Payment>;
  invoice(id: string): Promise<Invoice>;
  cancel(id: string): Promise<Subscription>;
  verifyCheckout(payment: string, serverSubscription: string, signature: string): boolean;
  verifyWebhook(raw: Buffer, signature: string): boolean;
  simulate?: (id: string, outcome: 'captured' | 'failed') => Promise<{ paymentId: string; signature: string }>;
}
export function validatePaidCoverage(subscription: Subscription, payment: Payment, invoice: Invoice, expected: {
  subscriptionId: string; workspaceId: string; operationId: string; planId: string;
}, now = Date.now()) {
  if (subscription.id !== expected.subscriptionId || subscription.plan_id !== expected.planId ||
      subscription.notes.workspace_id !== expected.workspaceId || subscription.notes.operation_id !== expected.operationId ||
      payment.invoice_id !== invoice.id || invoice.subscription_id !== subscription.id || invoice.payment_id !== payment.id ||
      payment.status !== 'captured' || !payment.captured || payment.amount_refunded !== 0 ||
      payment.amount !== plans.pro.amountPaise || payment.currency !== 'INR' ||
      invoice.status !== 'paid' || invoice.amount !== plans.pro.amountPaise || invoice.amount_paid !== plans.pro.amountPaise ||
      invoice.amount_due !== 0 || invoice.currency !== 'INR' || !invoice.paid_at || invoice.paid_at * 1000 > now + 300000 ||
      !invoice.billing_start || !invoice.billing_end || invoice.billing_start * 1000 > now + 300000 ||
      invoice.billing_end <= invoice.billing_start || invoice.billing_end - invoice.billing_start > 32 * 86400 ||
      invoice.billing_end * 1000 > now + 32 * 86400000) {
    throw new AppError('FORBIDDEN', 'Payment is not a verified full INR monthly charge for this subscription and workspace. No paid access granted.', 403);
  }
  return { from: new Date(invoice.billing_start * 1000), until: new Date(invoice.billing_end * 1000), paidAt: new Date(invoice.paid_at * 1000) };
}
