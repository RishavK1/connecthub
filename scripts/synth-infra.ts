import { App } from 'aws-cdk-lib';
import { connectHubStack } from '../infra/aws/stack.ts';
const app = new App({ outdir: '.local/cdk.out', context: { '@aws-cdk/core:checkSecretUsage': true } });
connectHubStack(app);
app.synth();
console.log('Synthesized private-test AWS template into .local/cdk.out. No AWS resources created. Cache compatibility, costs, secrets, migrations, TLS/DNS and deployment require review before activation.');
