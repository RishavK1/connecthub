'use client';
export type BillingView = {
  available: boolean; mode: string; amountPaise: number; currency: string; notice: string;
  subscriptions: { id: string; state: string; paid_through: string | null; cancel_at_period_end: boolean; source: string }[];
  payments: { amount_paise: number; currency: string; state: string; paid_at: string | null; paid_until: string | null }[];
  unresolved: { kind: string; state: string }[];
};
export function BillingPanel({ billing, plan, disabled, onCheckout, onSimulate, onCancel }: {
  billing: BillingView | null; plan: string; disabled: boolean;
  onCheckout: () => void; onSimulate: (id: string, outcome: 'captured' | 'failed') => void; onCancel: (id: string) => void;
}) {
  const money = (paise: number) => new Intl.NumberFormat('en-IN', { style: 'currency', currency: 'INR' }).format(paise / 100);
  const date = (value: string | null) => value ? new Date(value).toLocaleString() : 'No verified paid period';
  const local = billing?.available && billing.mode === 'local-simulation';
  const canPrepare = billing?.available && !billing.unresolved.length && !billing.subscriptions.some(item =>
    item.state === 'pending' || item.state === 'halted' || Boolean(item.paid_through && new Date(item.paid_through).getTime() > Date.now()));
  return <>
    <p>Current plan: <strong>{plan === 'pro' ? 'Pro' : 'Free'}</strong>. {local ? 'Local simulation.' : 'Billing availability is shown below.'}</p>
    <p className="notice">{billing?.notice ?? 'Loading billing status. No payment action is available until the current state is loaded.'}</p>
    {local && <>
      <h2>Try local billing</h2>
      <p>Simulate Pro at {money(billing.amountPaise)} per month in INR. No card details, external checkout or real charge. A checkout alone does not change your plan.</p>
      <p>Real subscriptions will require consent for monthly recurring charges, for up to 120 monthly cycles. Merchant eligibility, taxes and payment verification remain launch gates.</p>
      <button className="primary" disabled={disabled || !canPrepare} onClick={onCheckout}>Prepare local checkout</button>
      {!!billing.unresolved.length && <p role="status">A billing operation has an unresolved outcome. Do not create or cancel another subscription until its provider state is reconciled. No duplicate request will be sent.</p>}
      <h2>Subscriptions</h2>
      {!billing.subscriptions.length ? <p>No subscription yet. Prepare a local checkout to test payment verification.</p> :
        <ul className="ledger">{billing.subscriptions.map((item, index) => <li key={item.id}>
          <h3>Local subscription {index + 1}</h3><p>Status: {item.state}. Source: {item.source}.</p>
          <p>Verified paid access through: {date(item.paid_through)}.</p>
          {item.cancel_at_period_end ? <p>Cancellation scheduled. No simulated renewal is allowed. Access ends at the last verified paid period.</p> :
            <div className="actions">
              {['pending', 'halted'].includes(item.state) && <><button className="primary" disabled={disabled} onClick={() => onSimulate(item.id, 'captured')}>Simulate successful payment</button>
                <button disabled={disabled} onClick={() => onSimulate(item.id, 'failed')}>Simulate failed payment</button></>}
              {item.paid_through && new Date(item.paid_through).getTime() > Date.now() && ['active', 'halted'].includes(item.state) &&
                <button disabled={disabled} onClick={() => onCancel(item.id)}>Cancel at period end</button>}
            </div>}
        </li>)}</ul>}
    </>}
    {billing?.available && !local && <>
      <h2>Razorpay test billing</h2><p>Test mode only: {money(billing.amountPaise)} per month, up to 120 recurring monthly cycles. Hosted Checkout collects payment details; this application does not. Provider authorization alone does not grant Pro.</p>
      <button className="primary" disabled={disabled || !canPrepare} onClick={onCheckout}>Open test Checkout</button>
      {!!billing.unresolved.length && <p role="status">A billing operation has an unresolved outcome. Ask the operator to reconcile provider state before another checkout.</p>}
      <h2>Subscriptions</h2>{!billing.subscriptions.length ? <p>No subscription yet.</p> : <ul className="ledger">{billing.subscriptions.map(item => <li key={item.id}>
        <p>Status: {item.state}. Verified paid access through: {date(item.paid_through)}.</p>
        {item.state === 'pending' && !billing.unresolved.length && <button disabled={disabled} onClick={onCheckout}>Resume test Checkout</button>}
        {item.cancel_at_period_end ? <p>Cancellation is scheduled for the end of the verified paid period.</p> : item.paid_through && ['active', 'halted'].includes(item.state) && <button disabled={disabled} onClick={() => onCancel(item.id)}>Cancel at period end</button>}
      </li>)}</ul>}
    </>}
    <h2>Payment history</h2>
    {!billing ? <p>Payment records are loading.</p> : !billing.payments.length ? <p>No verified payments recorded. Pending checkout is not payment evidence.</p> :
      <ul className="ledger">{billing.payments.map((payment, index) => <li key={`${payment.paid_at}-${index}`}>
        <strong>{money(payment.amount_paise)}</strong><p>{payment.state}. {local ? 'Simulated payment.' : 'Provider record.'}</p>
        <p>Paid at: {date(payment.paid_at)}. Paid period ends: {date(payment.paid_until)}.</p>
      </li>)}</ul>}
    <p>Invocation quota resets on the first UTC day of each month, not the payment date. There are no overage charges. Disabled excess resources are retained, not deleted or automatically re-enabled.</p>
  </>;
}
