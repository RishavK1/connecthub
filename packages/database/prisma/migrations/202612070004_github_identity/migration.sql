-- Legacy installation IDs are in encrypted credentials. The bounded server-side
-- reconciliation fills this column after grouping by authenticated identity.
ALTER TABLE connected_accounts ADD COLUMN provider_installation_id integer
  CHECK(provider_installation_id IS NULL OR (toolkit_slug='github' AND provider_installation_id>0));
CREATE UNIQUE INDEX github_account_identity ON connected_accounts
  (workspace_id,project_id,owner_user_id,source,provider_account_ref,provider_installation_id)
  WHERE toolkit_slug='github' AND provider_installation_id IS NOT NULL AND status IN ('active','needs_reauth','error');
