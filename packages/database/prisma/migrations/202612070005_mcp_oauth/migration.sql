ALTER TABLE mcp_grants ADD COLUMN last_used_at timestamptz;
-- One local access decision per owner/client. Revocation is a durable client
-- deny, not a token-specific flag that refresh or repeat consent can reset.
CREATE UNIQUE INDEX mcp_grant_client ON mcp_grants(workspace_id,project_id,user_id,issuer,client_id);
