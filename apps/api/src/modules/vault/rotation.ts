import type { KeyWrapper, CredentialContext } from './vault.ts';
import type { Database } from '../../../../../packages/database/src/index.ts';

export async function rewrapCredentialBatch(db: Database, oldWrapper: KeyWrapper, newWrapper: KeyWrapper, options: { workspaceId: string; oldKeyId: string; limit: number }) {
  if (!Number.isInteger(options.limit) || options.limit < 1 || options.limit > 100) throw new Error('Rotation batch must be 1–100 credentials.');
  const records = await db.query<{ id: string; workspace_id: string; project_id: string; provider: string; schema_version: number; wrapped_dek: Buffer; version: number; key_id: string }>(
    'SELECT id,workspace_id,project_id,provider,schema_version,wrapped_dek,version,key_id FROM credentials WHERE workspace_id=$1 AND key_id=$2 ORDER BY created_at,id LIMIT $3',
    [options.workspaceId, options.oldKeyId, options.limit],
  );
  let rotated = 0; let conflicts = 0;
  for (const row of records.rows) {
    const context: CredentialContext = { credentialId: row.id, workspaceId: row.workspace_id, projectId: row.project_id, provider: row.provider, schemaVersion: row.schema_version };
    const dek = await oldWrapper.unwrap(row.wrapped_dek, row.key_id, context);
    let check: Buffer | undefined;
    try {
      const next = await newWrapper.wrap(dek, context);
      check = await newWrapper.unwrap(next.wrapped, next.keyId, context);
      if (!check.equals(dek)) throw new Error('Rotation verification failed. Old key retained.');
      // No plaintext payload write; concurrent refresh/disconnect cannot be overwritten.
      const updated = await db.query(
        `UPDATE credentials SET wrapped_dek=$1,key_id=$2,version=version+1
         WHERE workspace_id=$3 AND project_id=$4 AND id=$5 AND version=$6 AND key_id=$7`,
        [next.wrapped, next.keyId, row.workspace_id, row.project_id, row.id, row.version, row.key_id],
      );
      if (updated.rowCount) rotated++; else conflicts++;
    } finally { dek.fill(0); check?.fill(0); }
  }
  return { examined: records.rows.length, rotated, conflicts };
}
