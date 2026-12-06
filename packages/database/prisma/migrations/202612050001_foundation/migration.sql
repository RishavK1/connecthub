CREATE EXTENSION IF NOT EXISTS pg_trgm;

CREATE TABLE users (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  clerk_subject text NOT NULL UNIQUE CHECK (length(clerk_subject) BETWEEN 1 AND 200),
  display_name text NOT NULL CHECK (length(display_name) BETWEEN 1 AND 80),
  created_at timestamptz NOT NULL DEFAULT now(),
  deleted_at timestamptz
);
CREATE TABLE workspaces (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  owner_user_id uuid NOT NULL UNIQUE REFERENCES users(id),
  name text NOT NULL CHECK (length(name) BETWEEN 1 AND 80),
  state text NOT NULL DEFAULT 'active' CHECK (state IN ('active','deleting')),
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE(id,owner_user_id)
);
CREATE TABLE projects (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id uuid NOT NULL REFERENCES workspaces(id),
  name text NOT NULL CHECK (length(name) BETWEEN 1 AND 80),
  is_default boolean NOT NULL DEFAULT false,
  state text NOT NULL DEFAULT 'active' CHECK (state IN ('active','disabled','archived')),
  mode text NOT NULL DEFAULT 'direct' CHECK (mode IN ('direct','discovery')),
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE(workspace_id,id),
  CHECK (NOT is_default OR state='active')
);
CREATE UNIQUE INDEX projects_default ON projects(workspace_id) WHERE is_default;
CREATE INDEX projects_workspace ON projects(workspace_id,created_at,id);
CREATE TABLE toolkits (
  slug text PRIMARY KEY,
  name text NOT NULL,
  description text NOT NULL,
  category text NOT NULL,
  icon text NOT NULL,
  curated_rank integer NOT NULL CHECK (curated_rank>=0),
  auth_types jsonb NOT NULL,
  availability text NOT NULL CHECK (availability IN ('available','unavailable','approval_required')),
  version text NOT NULL,
  search_document tsvector GENERATED ALWAYS AS (to_tsvector('simple', name || ' ' || description || ' ' || slug)) STORED
);
CREATE INDEX toolkits_search ON toolkits USING gin(search_document);
CREATE INDEX toolkits_name_trgm ON toolkits USING gin(name gin_trgm_ops);
CREATE TABLE tools (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  toolkit_slug text NOT NULL REFERENCES toolkits(slug),
  slug text NOT NULL UNIQUE,
  title text NOT NULL,
  description text NOT NULL,
  risk text NOT NULL CHECK (risk IN ('read','write')),
  required_permissions jsonb NOT NULL,
  current_version text NOT NULL,
  status text NOT NULL CHECK (status IN ('active','unavailable')),
  UNIQUE(id,toolkit_slug)
);
CREATE INDEX tools_toolkit ON tools(toolkit_slug);
CREATE INDEX tools_slug_trgm ON tools USING gin(slug gin_trgm_ops);
CREATE TABLE tool_versions (
  tool_id uuid NOT NULL REFERENCES tools(id),
  version text NOT NULL,
  schema jsonb NOT NULL,
  output_schema jsonb,
  adapter_ref text NOT NULL,
  published_at timestamptz NOT NULL DEFAULT now(),
  deprecated_at timestamptz,
  PRIMARY KEY(tool_id,version)
);
CREATE TABLE credentials (
  id uuid PRIMARY KEY,
  workspace_id uuid NOT NULL,
  project_id uuid NOT NULL,
  provider text NOT NULL,
  ciphertext bytea NOT NULL,
  nonce bytea NOT NULL CHECK (octet_length(nonce)=12),
  tag bytea NOT NULL CHECK (octet_length(tag)=16),
  wrapped_dek bytea NOT NULL,
  key_id text NOT NULL,
  version integer NOT NULL DEFAULT 1 CHECK (version>0),
  schema_version integer NOT NULL DEFAULT 1 CHECK (schema_version>0),
  created_at timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY(workspace_id,project_id) REFERENCES projects(workspace_id,id),
  UNIQUE(workspace_id,project_id,id)
);
CREATE INDEX credentials_project ON credentials(workspace_id,project_id);
CREATE TABLE auth_configs (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id uuid NOT NULL,
  project_id uuid NOT NULL,
  toolkit_slug text NOT NULL REFERENCES toolkits(slug),
  type text NOT NULL CHECK(type IN ('platform','custom')),
  client_id text,
  encrypted_secret_id uuid,
  scopes jsonb NOT NULL DEFAULT '[]',
  status text NOT NULL CHECK(status IN ('active','disabled')),
  FOREIGN KEY(workspace_id,project_id) REFERENCES projects(workspace_id,id),
  FOREIGN KEY(workspace_id,project_id,encrypted_secret_id) REFERENCES credentials(workspace_id,project_id,id),
  UNIQUE(workspace_id,project_id,id,toolkit_slug)
);
CREATE UNIQUE INDEX auth_config_active ON auth_configs(project_id,toolkit_slug,type) WHERE status='active';
CREATE INDEX auth_config_credential ON auth_configs(encrypted_secret_id);
CREATE TABLE connected_accounts (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id uuid NOT NULL,
  project_id uuid NOT NULL,
  owner_user_id uuid NOT NULL,
  auth_config_id uuid,
  toolkit_slug text NOT NULL REFERENCES toolkits(slug),
  provider_account_ref text NOT NULL,
  label text NOT NULL CHECK(length(label) BETWEEN 1 AND 80),
  status text NOT NULL CHECK(status IN ('active','needs_reauth','revoked','disabled','error')),
  scopes jsonb NOT NULL,
  expires_at timestamptz,
  last_used_at timestamptz,
  credential_id uuid,
  source text NOT NULL CHECK(source IN ('fixture','live')),
  created_at timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY(workspace_id,project_id) REFERENCES projects(workspace_id,id),
  FOREIGN KEY(workspace_id,owner_user_id) REFERENCES workspaces(id,owner_user_id),
  FOREIGN KEY(workspace_id,project_id,auth_config_id,toolkit_slug) REFERENCES auth_configs(workspace_id,project_id,id,toolkit_slug),
  FOREIGN KEY(workspace_id,project_id,credential_id) REFERENCES credentials(workspace_id,project_id,id),
  UNIQUE(workspace_id,project_id,id,toolkit_slug),
  UNIQUE(workspace_id,project_id,id)
);
CREATE INDEX accounts_project ON connected_accounts(workspace_id,project_id,toolkit_slug,status);
CREATE INDEX accounts_owner ON connected_accounts(owner_user_id);
CREATE INDEX accounts_auth ON connected_accounts(auth_config_id);
CREATE INDEX accounts_credential ON connected_accounts(credential_id);
CREATE TABLE oauth_transactions (
  state_hash text PRIMARY KEY CHECK(length(state_hash)=64),
  workspace_id uuid NOT NULL,
  project_id uuid NOT NULL,
  user_id uuid NOT NULL,
  provider text NOT NULL REFERENCES toolkits(slug),
  verifier_credential_id uuid,
  callback_uri text NOT NULL,
  return_path text NOT NULL CHECK(return_path='/app/connections'),
  expires_at timestamptz NOT NULL,
  consumed_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY(workspace_id,project_id) REFERENCES projects(workspace_id,id),
  FOREIGN KEY(workspace_id,user_id) REFERENCES workspaces(id,owner_user_id),
  FOREIGN KEY(workspace_id,project_id,verifier_credential_id) REFERENCES credentials(workspace_id,project_id,id)
);
CREATE INDEX oauth_expiry ON oauth_transactions(expires_at);
CREATE INDEX oauth_project ON oauth_transactions(workspace_id,project_id);
CREATE INDEX oauth_user ON oauth_transactions(user_id);
CREATE INDEX oauth_verifier ON oauth_transactions(verifier_credential_id);
CREATE TABLE project_tool_policies (
  workspace_id uuid NOT NULL,
  project_id uuid NOT NULL,
  tool_id uuid NOT NULL REFERENCES tools(id),
  enabled boolean NOT NULL DEFAULT false,
  write_enabled boolean NOT NULL DEFAULT false,
  version integer NOT NULL DEFAULT 1 CHECK(version>0),
  PRIMARY KEY(project_id,tool_id),
  FOREIGN KEY(workspace_id,project_id) REFERENCES projects(workspace_id,id),
  CHECK(NOT write_enabled OR enabled)
);
CREATE INDEX policies_workspace ON project_tool_policies(workspace_id,project_id);
CREATE INDEX policies_tool ON project_tool_policies(tool_id);
CREATE TABLE project_defaults (
  workspace_id uuid NOT NULL,
  project_id uuid NOT NULL,
  toolkit_slug text NOT NULL REFERENCES toolkits(slug),
  connected_account_id uuid NOT NULL,
  PRIMARY KEY(project_id,toolkit_slug),
  FOREIGN KEY(workspace_id,project_id) REFERENCES projects(workspace_id,id),
  FOREIGN KEY(workspace_id,project_id,connected_account_id,toolkit_slug) REFERENCES connected_accounts(workspace_id,project_id,id,toolkit_slug)
);
CREATE INDEX defaults_account ON project_defaults(connected_account_id);
CREATE TABLE mcp_api_keys (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id uuid NOT NULL,
  project_id uuid NOT NULL,
  user_id uuid NOT NULL,
  public_prefix text NOT NULL,
  hash text NOT NULL UNIQUE CHECK(length(hash)=64),
  label text NOT NULL CHECK(length(label) BETWEEN 1 AND 80),
  allowed_tool_ids jsonb,
  allow_write boolean NOT NULL DEFAULT false,
  expires_at timestamptz NOT NULL,
  revoked_at timestamptz,
  disabled_at timestamptz,
  last_used_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY(workspace_id,project_id) REFERENCES projects(workspace_id,id),
  FOREIGN KEY(workspace_id,user_id) REFERENCES workspaces(id,owner_user_id),
  CHECK(expires_at>created_at AND expires_at<=created_at+interval '366 days')
);
CREATE INDEX keys_project ON mcp_api_keys(workspace_id,project_id,created_at,id);
CREATE INDEX keys_user ON mcp_api_keys(user_id);
CREATE TABLE mcp_grants (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id uuid NOT NULL,
  project_id uuid NOT NULL,
  user_id uuid NOT NULL,
  issuer text NOT NULL,
  client_id text NOT NULL,
  upstream_grant_ref text,
  token_reference_hash text,
  scopes jsonb NOT NULL,
  expires_at timestamptz NOT NULL,
  revoked_at timestamptz,
  FOREIGN KEY(workspace_id,project_id) REFERENCES projects(workspace_id,id),
  FOREIGN KEY(workspace_id,user_id) REFERENCES workspaces(id,owner_user_id)
);
CREATE INDEX grants_project ON mcp_grants(workspace_id,project_id);
CREATE INDEX grants_user ON mcp_grants(user_id);
CREATE TABLE subscriptions (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id uuid NOT NULL REFERENCES workspaces(id),
  provider_subscription_id text NOT NULL UNIQUE,
  provider_plan_id text NOT NULL,
  state text NOT NULL CHECK(state IN ('pending','active','canceled','halted','expired')),
  paid_through timestamptz,
  cancel_at_period_end boolean NOT NULL DEFAULT false,
  verified_at timestamptz,
  source text NOT NULL CHECK(source IN ('fixture','live')),
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE(workspace_id,id)
);
CREATE INDEX subscription_workspace ON subscriptions(workspace_id,paid_through);
CREATE TABLE payments (
  provider_payment_id text PRIMARY KEY,
  workspace_id uuid NOT NULL REFERENCES workspaces(id),
  subscription_id uuid NOT NULL,
  amount_paise integer NOT NULL CHECK(amount_paise>=0),
  currency text NOT NULL CHECK(currency='INR'),
  state text NOT NULL CHECK(state IN ('pending','captured','failed','refunded')),
  paid_at timestamptz,
  provider_invoice_id text,
  FOREIGN KEY(workspace_id,subscription_id) REFERENCES subscriptions(workspace_id,id)
);
CREATE INDEX payments_subscription ON payments(workspace_id,subscription_id);
CREATE TABLE billing_events (
  provider_event_id text PRIMARY KEY,
  event_type text NOT NULL,
  payload_digest text NOT NULL,
  state text NOT NULL CHECK(state IN ('pending','processed','error')),
  received_at timestamptz NOT NULL DEFAULT now(),
  processed_at timestamptz,
  attempt_count integer NOT NULL DEFAULT 0 CHECK(attempt_count>=0),
  provider_subscription_id text
);
CREATE INDEX billing_events_pending ON billing_events(state,received_at);
CREATE TABLE usage_months (
  workspace_id uuid NOT NULL REFERENCES workspaces(id),
  month_start date NOT NULL CHECK(extract(day FROM month_start)=1),
  admitted_count integer NOT NULL DEFAULT 0 CHECK(admitted_count>=0),
  PRIMARY KEY(workspace_id,month_start)
);
CREATE TABLE tool_calls (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id uuid NOT NULL,
  project_id uuid NOT NULL,
  user_id uuid NOT NULL,
  toolkit_slug text NOT NULL REFERENCES toolkits(slug),
  tool_id uuid NOT NULL,
  version text NOT NULL,
  request_id uuid NOT NULL UNIQUE,
  status text NOT NULL CHECK(status IN ('reserved','success','error','unknown')),
  error_code text,
  started_at timestamptz NOT NULL DEFAULT now(),
  duration_ms integer CHECK(duration_ms>=0),
  FOREIGN KEY(workspace_id,project_id) REFERENCES projects(workspace_id,id),
  FOREIGN KEY(workspace_id,user_id) REFERENCES workspaces(id,owner_user_id),
  FOREIGN KEY(tool_id,version) REFERENCES tool_versions(tool_id,version),
  FOREIGN KEY(tool_id,toolkit_slug) REFERENCES tools(id,toolkit_slug)
);
CREATE INDEX calls_workspace ON tool_calls(workspace_id,started_at);
CREATE INDEX calls_project ON tool_calls(project_id,started_at);
CREATE INDEX calls_user ON tool_calls(user_id);
CREATE INDEX calls_tool ON tool_calls(tool_id,version);
CREATE INDEX calls_toolkit ON tool_calls(toolkit_slug);
CREATE TABLE audit_events (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id uuid NOT NULL REFERENCES workspaces(id),
  actor_id uuid REFERENCES users(id),
  action text NOT NULL,
  target_type text NOT NULL,
  target_id text,
  metadata jsonb NOT NULL DEFAULT '{}',
  timestamp timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX audit_workspace ON audit_events(workspace_id,timestamp);
CREATE INDEX audit_actor ON audit_events(actor_id);
CREATE TABLE deletion_jobs (
  workspace_id uuid PRIMARY KEY REFERENCES workspaces(id),
  state text NOT NULL CHECK(state IN ('pending','running','blocked','complete')),
  attempts integer NOT NULL DEFAULT 0 CHECK(attempts>=0),
  next_attempt_at timestamptz NOT NULL DEFAULT now(),
  last_error_code text
);
