import { App } from 'aws-cdk-lib';
import { developmentKmsStack } from '../infra/aws/kms-development.ts';
const app = new App({ outdir: '.local/kms.out', context: { '@aws-cdk/core:checkSecretUsage': true } });
developmentKmsStack(app);
app.synth();
console.log('Standalone development KMS template synthesized offline. No AWS resources created; deployment and recurring charges require explicit owner approval.');
