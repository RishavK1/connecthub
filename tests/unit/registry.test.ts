import { test } from 'node:test';
import assert from 'node:assert/strict';
import { implementedTools, implementedToolkitSlugs } from '../../packages/integrations/src/registry.ts';
test('runtime registry matches all 48 canonical PRD IDs, six per provider and exactly four reads/two writes', () => {
  const expected: Record<string, string[]> = {
    github: ['list_repositories', 'get_repository', 'list_issues', 'get_issue', 'create_issue', 'add_issue_comment'],
    notion: ['search', 'get_page', 'list_blocks', 'get_block', 'create_page', 'append_text_blocks'],
    linear: ['list_teams', 'list_issues', 'get_issue', 'list_projects', 'create_issue', 'create_comment'],
    slack: ['list_channels', 'get_channel', 'get_channel_history', 'get_thread', 'send_message', 'reply_thread'],
    calendar: ['list_calendars', 'list_events', 'get_event', 'get_freebusy', 'create_event', 'update_event'],
    sheets: ['get_spreadsheet', 'get_values', 'batch_get_values', 'get_sheet_metadata', 'update_values', 'append_values'],
    gmail: ['list_messages', 'get_message', 'list_threads', 'get_thread', 'create_draft', 'send_message'],
    hubspot: ['list_contacts', 'get_contact', 'list_companies', 'get_company', 'create_contact', 'update_contact'],
  };
  assert.equal(implementedTools.length, 48);
  assert.equal(new Set(implementedTools.map(tool => tool.slug)).size, 48);
  assert.deepEqual([...implementedToolkitSlugs].sort(), Object.keys(expected).sort());
  for (const [provider, suffixes] of Object.entries(expected)) {
    const tools = implementedTools.filter(tool => tool.toolkit === provider);
    assert.deepEqual(tools.map(tool => tool.slug).sort(), suffixes.map(suffix => `${provider}_${suffix}`).sort());
    assert.equal(tools.filter(tool => tool.risk === 'read').length, 4);
    assert.equal(tools.filter(tool => tool.risk === 'write').length, 2);
    for (const tool of tools) {
      assert.equal(tool.inputSchema.additionalProperties, false);
      assert.ok(tool.requiredPermissions.length);
    }
  }
});
