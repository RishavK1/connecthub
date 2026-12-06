ALTER TABLE subscriptions ADD COLUMN version integer NOT NULL DEFAULT 1 CHECK(version>0);
ALTER TABLE payments ADD COLUMN paid_from timestamptz;
ALTER TABLE payments ADD COLUMN paid_until timestamptz;
ALTER TABLE payments ADD CONSTRAINT payment_coverage CHECK(
  (paid_from IS NULL AND paid_until IS NULL) OR
  (paid_from IS NOT NULL AND paid_until IS NOT NULL AND paid_until>paid_from)
);
ALTER TABLE billing_events ADD COLUMN provider_payment_id text;
ALTER TABLE billing_events ADD COLUMN last_error_code text;
ALTER TABLE billing_events ADD COLUMN processing_started_at timestamptz;
ALTER TABLE billing_events DROP CONSTRAINT billing_events_state_check;
ALTER TABLE billing_events ADD CONSTRAINT billing_events_state_check CHECK(state IN ('pending','processing','processed','error'));
ALTER TABLE billing_events ADD CONSTRAINT billing_event_digest CHECK(length(payload_digest)=64);
CREATE TABLE billing_operations (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id uuid NOT NULL REFERENCES workspaces(id),
  subscription_id uuid,
  kind text NOT NULL CHECK(kind IN ('checkout','cancel')),
  state text NOT NULL CHECK(state IN ('reserved','complete','unknown')),
  source text NOT NULL CHECK(source IN ('fixture','live')),
  created_at timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY(workspace_id,subscription_id) REFERENCES subscriptions(workspace_id,id),
  CHECK(kind='checkout' OR subscription_id IS NOT NULL)
);
CREATE UNIQUE INDEX billing_one_checkout ON billing_operations(workspace_id)
  WHERE kind='checkout' AND state IN ('reserved','unknown');
CREATE UNIQUE INDEX billing_one_cancel ON billing_operations(workspace_id,subscription_id)
  WHERE kind='cancel' AND state IN ('reserved','unknown');
CREATE INDEX billing_operations_subscription ON billing_operations(workspace_id,subscription_id);
CREATE INDEX billing_events_subscription ON billing_events(provider_subscription_id);
