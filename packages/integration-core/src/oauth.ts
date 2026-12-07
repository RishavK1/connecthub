export type ProviderTokens = {
  accessToken: string; refreshToken: string; expiresAt: number | null;
  // null means the provider did not report an expiry, not "never expires".
  refreshExpiresAt: number | null; grantedScopes?: string[] | undefined;
  providerReference?: string | undefined;
};
export type ProviderIdentity = { reference: string; label: string; permissions: string[]; senderEmail?: string; installationId?: number };
export class InstallationChoiceRequired extends Error {
  readonly choices: { id: number; label: string }[];
  constructor(choices: { id: number; label: string }[]) { super('Choose a provider account.'); this.choices = choices; }
}
export interface OAuthAdapter {
  readonly provider: string;
  readonly source: 'fixture' | 'live';
  readonly installationRequired?: boolean;
  readonly revocationScope?: 'token' | 'grant' | 'unsupported';
  authorizationUrl(input: { state: string; challenge: string; callbackUri: string }): string;
  exchange(input: { code: string; verifier: string; callbackUri: string }): Promise<ProviderTokens>;
  identify(tokens: ProviderTokens, installationId: number): Promise<ProviderIdentity>;
  refresh(tokens: ProviderTokens): Promise<ProviderTokens>;
  revoke(tokens: ProviderTokens): Promise<'revoked' | 'unsupported'>;
}
