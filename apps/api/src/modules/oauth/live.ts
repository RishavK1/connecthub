import type { Config } from '../../../../../packages/config/src/index.ts';
import { boundedHttp, type HttpOptions } from '../../../../../packages/integration-core/src/http.ts';
import type { ProviderHttp } from '../../../../../packages/integration-core/src/index.ts';
import type { OAuthBinding } from './service.ts';
import { githubOAuthAdapter } from '../../../../../packages/integrations/src/github-oauth.ts';
import { notionOAuthAdapter } from '../../../../../packages/integrations/src/notion-oauth.ts';
import { linearOAuthAdapter } from '../../../../../packages/integrations/src/linear-oauth.ts';
import { slackOAuthAdapter } from '../../../../../packages/integrations/src/slack-oauth.ts';
import { googleOAuthAdapter } from '../../../../../packages/integrations/src/google-oauth.ts';
import { hubspotOAuthAdapter } from '../../../../../packages/integrations/src/hubspot-oauth.ts';
import { notionManifest } from '../../../../../packages/integrations/src/notion.ts';
import { githubManifest } from '../../../../../packages/integrations/src/github.ts';

type LiveConfig = Pick<Config,
  'APP_MODE' | 'API_ORIGIN' | 'GITHUB_APP_CLIENT_ID' | 'GITHUB_APP_CLIENT_SECRET' |
  'NOTION_CLIENT_ID' | 'NOTION_CLIENT_SECRET' | 'NOTION_VERIFIED_CAPABILITIES' |
  'LINEAR_CLIENT_ID' | 'LINEAR_CLIENT_SECRET' | 'SLACK_CLIENT_ID' | 'SLACK_CLIENT_SECRET' |
  'GOOGLE_CLIENT_ID' | 'GOOGLE_CLIENT_SECRET' | 'HUBSPOT_CLIENT_ID' | 'HUBSPOT_CLIENT_SECRET'>;

const providerHosts = {
  github: 'api.github.com', notion: 'api.notion.com', linear: 'api.linear.app', slack: 'slack.com',
  calendar: 'www.googleapis.com', sheets: 'sheets.googleapis.com', gmail: 'gmail.googleapis.com', hubspot: 'api.hubapi.com',
} as const;
type Provider = keyof typeof providerHosts;

function pair(id: string, secret: string, name: string): [string, string] | undefined {
  if (!id && !secret) return undefined;
  if (!id || !secret) throw new Error(`${name} OAuth client ID and secret must be configured together.`);
  return [id, secret];
}

export function providerHttpFor(provider: Provider, token: string, deadline: number,
  httpFor: (options: HttpOptions) => ProviderHttp = boundedHttp): ProviderHttp {
  const host = providerHosts[provider];
  return httpFor({
    base: `https://${host}`, allowedHosts: [host], token, deadline,
    ...(provider === 'notion' ? { headers: { 'Notion-Version': notionManifest.apiVersion } } : {}),
    ...(provider === 'github' ? { headers: { Accept: 'application/vnd.github+json', 'X-GitHub-Api-Version': githubManifest.apiVersion } } : {}),
  });
}

// Trusted server-side factory. It never accepts HTTP input, never derives
// origins from a request and constructs nothing from partial credentials.
// Missing providers stay disabled; invalid partial configuration fails closed.
export function buildLiveOAuthBindings(config: LiveConfig,
  httpFor: (options: HttpOptions) => ProviderHttp = boundedHttp): OAuthBinding[] {
  if (config.APP_MODE === 'local' || config.APP_MODE === 'auth-test') throw new Error('Live OAuth bindings are forbidden in this profile');
  const callback = (provider: Provider) => `${config.API_ORIGIN}/v1/oauth/callback/${provider}`;
  const bindings: OAuthBinding[] = [];
  const add = (provider: Provider, adapter: OAuthBinding['adapter']) => bindings.push({
    adapter, providerHttp: (token, deadline) => providerHttpFor(provider, token, deadline, httpFor),
  });
  const github = pair(config.GITHUB_APP_CLIENT_ID, config.GITHUB_APP_CLIENT_SECRET, 'GitHub');
  if (github) add('github', githubOAuthAdapter({ clientId: github[0], clientSecret: github[1], callbackUri: callback('github') }));
  const notion = pair(config.NOTION_CLIENT_ID, config.NOTION_CLIENT_SECRET, 'Notion');
  if (notion) {
    const capabilities = config.NOTION_VERIFIED_CAPABILITIES.split(',').map(value => value.trim()).filter(Boolean);
    if (!capabilities.length) throw new Error('Notion requires explicitly attested NOTION_VERIFIED_CAPABILITIES.');
    add('notion', notionOAuthAdapter({ clientId: notion[0], clientSecret: notion[1], callbackUri: callback('notion'), verifiedCapabilities: capabilities as ('content:read' | 'content:insert')[] }));
  }
  const linear = pair(config.LINEAR_CLIENT_ID, config.LINEAR_CLIENT_SECRET, 'Linear');
  if (linear) add('linear', linearOAuthAdapter({ clientId: linear[0], clientSecret: linear[1], callbackUri: callback('linear') }));
  const slack = pair(config.SLACK_CLIENT_ID, config.SLACK_CLIENT_SECRET, 'Slack');
  if (slack) add('slack', slackOAuthAdapter({ clientId: slack[0], clientSecret: slack[1], callbackUri: callback('slack') }));
  const google = pair(config.GOOGLE_CLIENT_ID, config.GOOGLE_CLIENT_SECRET, 'Google');
  if (google) for (const provider of ['calendar', 'sheets', 'gmail'] as const) {
    add(provider, googleOAuthAdapter({ provider, clientId: google[0], clientSecret: google[1], callbackUri: callback(provider) }));
  }
  const hubspot = pair(config.HUBSPOT_CLIENT_ID, config.HUBSPOT_CLIENT_SECRET, 'HubSpot');
  if (hubspot) add('hubspot', hubspotOAuthAdapter({ clientId: hubspot[0], clientSecret: hubspot[1], callbackUri: callback('hubspot') }));
  return bindings;
}
