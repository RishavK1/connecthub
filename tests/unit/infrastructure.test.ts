import { test } from 'node:test';
import assert from 'node:assert/strict';
import { App } from 'aws-cdk-lib';
import { Template, Match } from 'aws-cdk-lib/assertions';
import { connectHubStack } from '../../infra/aws/stack.ts';

test('offline AWS template keeps data private/encrypted, tasks off, credentials external and production disabled', () => {
  const app = new App({ context: { '@aws-cdk/core:checkSecretUsage': true } });
  const stack = connectHubStack(app, 'InfrastructureRegression');
  const template = Template.fromStack(stack);
  template.hasResourceProperties('AWS::RDS::DBInstance', { Engine: 'postgres', EngineVersion: '17', PubliclyAccessible: false,
    StorageEncrypted: true, DeletionProtection: true, MultiAZ: true });
  template.hasResourceProperties('AWS::KMS::Key', { EnableKeyRotation: true });
  template.hasResourceProperties('AWS::ECS::Service', { AssignPublicIp: Match.absent(),
    DesiredCount: { 'Fn::If': ['CacheReady', { Ref: 'DesiredTasks' }, 0] },
    NetworkConfiguration: { AwsvpcConfiguration: Match.objectLike({ AssignPublicIp: 'DISABLED' }) } });
  template.hasResourceProperties('AWS::ECS::TaskDefinition', { ContainerDefinitions: Match.arrayWith([Match.objectLike({
    ReadonlyRootFilesystem: true, User: '1000', Environment: Match.arrayWith([{ Name: 'APP_MODE', Value: 'live-test' }, { Name: 'RAZORPAY_MODE', Value: 'test' }]),
  })]) });
  const json = template.toJSON();
  assert.equal(json.Parameters.DesiredTasks.Default, 0);
  assert.equal(json.Parameters.CacheCompatibilityVerified.Default, 'not_verified');
  assert.equal(json.Parameters.TestBillingEnabled.Default, 'false');
  assert.equal(json.Parameters.RuntimeConfigSecretArn.NoEcho, true);
  assert.equal(Object.values(json.Resources).some((resource: unknown) => (resource as { Type: string }).Type === 'AWS::ElastiCache::ReplicationGroup'), false,
    'Do not synthesize an unsupported Redis7.4 ElastiCache engine or silently substitute another engine');
  const text = JSON.stringify(json);
  for (const forbidden of ['LOCAL_SESSION_SECRET', 'LOCAL_VAULT_MASTER_KEY', 'AdministratorAccess', 'sk_test_', 'rzp_live_']) assert.equal(text.includes(forbidden), false);
});
