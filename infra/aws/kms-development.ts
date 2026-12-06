import { Stack, BootstraplessSynthesizer, CfnOutput, RemovalPolicy, Duration, aws_kms as kms } from 'aws-cdk-lib';
import type { Construct } from 'constructs';
import type { IStackSynthesizer } from 'aws-cdk-lib';

// Standalone approval artifact: no database, network, compute, IAM users or keys.
// The default account-admin key policy does not grant a workload identity use.
// Runtime IAM access must be separately reviewed before the app can use the key.
export function developmentKmsStack(scope: Construct, id = 'ConnectHubDevelopmentEncryption') {
  // CDK's class exposes optional properties as undefined; narrow that vendor
  // interface edge under exactOptionalPropertyTypes (covered by synth tests).
  const stack = new Stack(scope, id, { terminationProtection: true, synthesizer: new BootstraplessSynthesizer() as IStackSynthesizer });
  const key = new kms.Key(stack, 'ProviderCredentials', {
    description: 'ConnectHub development provider credential envelope encryption; no production grants',
    keySpec: kms.KeySpec.SYMMETRIC_DEFAULT, keyUsage: kms.KeyUsage.ENCRYPT_DECRYPT,
    enableKeyRotation: true, rotationPeriod: Duration.days(365),
    removalPolicy: RemovalPolicy.RETAIN, pendingWindow: Duration.days(30),
  });
  new kms.Alias(stack, 'ProviderCredentialsAlias', { aliasName: 'alias/connecthub/development/provider-credentials', targetKey: key });
  new CfnOutput(stack, 'CredentialKeyArn', { value: key.keyArn });
  new CfnOutput(stack, 'Gate', { value: 'Development key only. Separate non-root runtime identity, reviewed permissions and live adapter tests required before provider credentials are enabled.' });
  return stack;
}
