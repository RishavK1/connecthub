import { Stack, CfnParameter, CfnCondition, CfnOutput, Fn, Token, Duration, RemovalPolicy,
  aws_ec2 as ec2, aws_ecs as ecs, aws_ecr as ecr, aws_iam as iam, aws_kms as kms,
  aws_rds as rds, aws_logs as logs, aws_secretsmanager as secrets,
  aws_elasticloadbalancingv2 as elbv2, aws_certificatemanager as acm } from 'aws-cdk-lib';
import type { Construct } from 'constructs';

// Synthesizes offline. No lookup, bootstrap, deploy, secret creation request or
// paid AWS API call is made by this module. Review the generated template first.
export function connectHubStack(scope: Construct, id = 'ConnectHubPrivateTest') {
  const stack = new Stack(scope, id, { terminationProtection: true });
  const certificate = new CfnParameter(stack, 'CertificateArn', { type: 'String', allowedPattern: '^arn:[^:]+:acm:.*:certificate/.*$' });
  const configSecretArn = new CfnParameter(stack, 'RuntimeConfigSecretArn', { type: 'String', noEcho: true, allowedPattern: '^arn:[^:]+:secretsmanager:.*:secret:.*$' });
  const webOrigin = new CfnParameter(stack, 'WebOrigin', { type: 'String', allowedPattern: '^https://[A-Za-z0-9.-]+$' });
  const apiOrigin = new CfnParameter(stack, 'ApiOrigin', { type: 'String', allowedPattern: '^https://[A-Za-z0-9.-]+$' });
  const clerkKey = new CfnParameter(stack, 'ClerkPublishableKey', { type: 'String', allowedPattern: '^pk_test_[A-Za-z0-9]+$' });
  const imageDigest = new CfnParameter(stack, 'ApiImageDigest', { type: 'String', allowedPattern: '^sha256:[a-f0-9]{64}$' });
  const tasks = new CfnParameter(stack, 'DesiredTasks', { type: 'Number', default: 0, minValue: 0, maxValue: 2 });
  const billingEnabled = new CfnParameter(stack, 'TestBillingEnabled', { type: 'String', default: 'false', allowedValues: ['false', 'true'] });
  const cacheVerified = new CfnParameter(stack, 'CacheCompatibilityVerified', { type: 'String', default: 'not_verified', allowedValues: ['not_verified', 'verified'],
    description: 'Keep not_verified until a private TLS/auth cache in this VPC passes this application’s actual Redis command/Lua tests. ElastiCache Redis OSS does not offer Redis7.4.' });
  const canStart = new CfnCondition(stack, 'CacheReady', { expression: Fn.conditionEquals(cacheVerified.valueAsString, 'verified') });
  // CDK's concrete Vpc/Cluster declarations use optional unions that conflict
  // with exactOptionalPropertyTypes. Narrow only these vendor interface edges;
  // keep strict application checks enabled. Synth assertions cover the result.
  const vpc = new ec2.Vpc(stack, 'Network', { maxAzs: 2, natGateways: 1, subnetConfiguration: [
    { name: 'ingress', subnetType: ec2.SubnetType.PUBLIC },
    { name: 'application', subnetType: ec2.SubnetType.PRIVATE_WITH_EGRESS },
    { name: 'data', subnetType: ec2.SubnetType.PRIVATE_ISOLATED },
  ] }) as ec2.IVpc;
  const apiGroup = new ec2.SecurityGroup(stack, 'ApiSecurityGroup', { vpc, allowAllOutbound: true });
  const dataGroup = new ec2.SecurityGroup(stack, 'DatabaseSecurityGroup', { vpc, allowAllOutbound: false });
  dataGroup.addIngressRule(apiGroup, ec2.Port.tcp(5432), 'Only API/migration tasks');
  const cacheGroup = new ec2.SecurityGroup(stack, 'CacheSecurityGroup', { vpc, allowAllOutbound: false });
  cacheGroup.addIngressRule(apiGroup, ec2.Port.tcp(6379), 'Only API tasks; TLS/auth required');
  const key = new kms.Key(stack, 'CredentialKey', { enableKeyRotation: true, removalPolicy: RemovalPolicy.RETAIN });
  const parameters = new rds.ParameterGroup(stack, 'DatabaseParameters', {
    engine: rds.DatabaseInstanceEngine.postgres({ version: rds.PostgresEngineVersion.VER_17 }), parameters: { 'rds.force_ssl': '1' },
  });
  const database = new rds.DatabaseInstance(stack, 'Database', {
    vpc, vpcSubnets: { subnetType: ec2.SubnetType.PRIVATE_ISOLATED }, securityGroups: [dataGroup],
    engine: rds.DatabaseInstanceEngine.postgres({ version: rds.PostgresEngineVersion.VER_17 }),
    instanceType: ec2.InstanceType.of(ec2.InstanceClass.T4G, ec2.InstanceSize.SMALL),
    databaseName: 'connecthub', credentials: rds.Credentials.fromGeneratedSecret('connecthub_admin'),
    storageEncrypted: true, allocatedStorage: 20, storageType: rds.StorageType.GP3,
    multiAz: true, deletionProtection: true, backupRetention: Duration.days(7),
    removalPolicy: RemovalPolicy.SNAPSHOT, parameterGroup: parameters, publiclyAccessible: false,
  });
  const repository = new ecr.Repository(stack, 'ApiRepository', { imageScanOnPush: true, imageTagMutability: ecr.TagMutability.IMMUTABLE,
    removalPolicy: RemovalPolicy.RETAIN });
  const logGroup = new logs.LogGroup(stack, 'ApiLogs', { retention: logs.RetentionDays.THREE_MONTHS, removalPolicy: RemovalPolicy.RETAIN });
  const executionRole = new iam.Role(stack, 'ExecutionRole', { assumedBy: new iam.ServicePrincipal('ecs-tasks.amazonaws.com') });
  const taskRole = new iam.Role(stack, 'TaskRole', { assumedBy: new iam.ServicePrincipal('ecs-tasks.amazonaws.com') });
  key.grant(taskRole, 'kms:Encrypt', 'kms:Decrypt');
  const secret = secrets.Secret.fromSecretCompleteArn(stack, 'RuntimeConfiguration', configSecretArn.valueAsString);
  const task = new ecs.FargateTaskDefinition(stack, 'ApiTask', { cpu: 512, memoryLimitMiB: 1024, executionRole, taskRole });
  const names = ['DATABASE_URL', 'REDIS_URL', 'CLERK_SECRET_KEY', 'CLERK_ISSUER',
    'GITHUB_APP_CLIENT_ID', 'GITHUB_APP_CLIENT_SECRET', 'NOTION_CLIENT_ID', 'NOTION_CLIENT_SECRET', 'NOTION_VERIFIED_CAPABILITIES',
    'LINEAR_CLIENT_ID', 'LINEAR_CLIENT_SECRET', 'SLACK_CLIENT_ID', 'SLACK_CLIENT_SECRET', 'GOOGLE_CLIENT_ID', 'GOOGLE_CLIENT_SECRET',
    'HUBSPOT_CLIENT_ID', 'HUBSPOT_CLIENT_SECRET', 'RAZORPAY_KEY_ID', 'RAZORPAY_KEY_SECRET', 'RAZORPAY_WEBHOOK_SECRET', 'RAZORPAY_PRO_PLAN_ID'];
  const container = task.addContainer('Api', { image: ecs.ContainerImage.fromRegistry(Fn.join('', [repository.repositoryUri, '@', imageDigest.valueAsString])),
    readonlyRootFilesystem: true, user: '1000', logging: ecs.LogDrivers.awsLogs({ logGroup, streamPrefix: 'api' }),
    environment: { APP_MODE: 'live-test', NODE_ENV: 'production', API_BIND_HOST: '0.0.0.0', WEB_ORIGIN: webOrigin.valueAsString,
      API_ORIGIN: apiOrigin.valueAsString, NEXT_PUBLIC_API_ORIGIN: apiOrigin.valueAsString,
      NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY: clerkKey.valueAsString, CLERK_MCP_RESOURCE_URL: Fn.join('', [apiOrigin.valueAsString, '/mcp']),
      AWS_REGION: stack.region, AWS_KMS_KEY_ID: key.keyArn, RAZORPAY_MODE: 'test', BILLING_ENABLED: billingEnabled.valueAsString },
    secrets: Object.fromEntries(names.map(name => [name, ecs.Secret.fromSecretsManager(secret, name)])),
    portMappings: [{ containerPort: 4000 }],
    healthCheck: { command: ['CMD', 'node', '-e', "fetch('http://127.0.0.1:4000/health/ready').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"], interval: Duration.seconds(30), timeout: Duration.seconds(5), retries: 3 },
  });
  repository.grantPull(executionRole);
  const cluster = new ecs.Cluster(stack, 'Cluster', { vpc }) as ecs.ICluster;
  const service = new ecs.FargateService(stack, 'ApiService', { cluster, taskDefinition: task, securityGroups: [apiGroup],
    vpcSubnets: { subnetType: ec2.SubnetType.PRIVATE_WITH_EGRESS }, assignPublicIp: false,
    desiredCount: Token.asNumber(Fn.conditionIf(canStart.logicalId, tasks.valueAsNumber, 0)),
    circuitBreaker: { rollback: true }, enableExecuteCommand: false,
  });
  const alb = new elbv2.ApplicationLoadBalancer(stack, 'Ingress', { vpc, internetFacing: true, dropInvalidHeaderFields: true });
  const listener = alb.addListener('Https', { port: 443, certificates: [acm.Certificate.fromCertificateArn(stack, 'Certificate', certificate.valueAsString)],
    sslPolicy: elbv2.SslPolicy.RECOMMENDED_TLS });
  alb.addRedirect({ sourcePort: 80, targetPort: 443 });
  listener.addTargets('Api', { port: 4000, protocol: elbv2.ApplicationProtocol.HTTP, targets: [service.loadBalancerTarget({ containerName: container.containerName, containerPort: 4000 })],
    healthCheck: { path: '/health/ready', healthyHttpCodes: '200' } });
  // HTTP access logs are intentionally off: OAuth callback query codes/state
  // must not enter unsanitized ALB log objects. No payload logging is enabled.
  new CfnOutput(stack, 'DatabaseHost', { value: database.dbInstanceEndpointAddress });
  new CfnOutput(stack, 'DatabaseAdminSecretArn', { value: database.secret!.secretArn });
  new CfnOutput(stack, 'CredentialKeyArn', { value: key.keyArn });
  new CfnOutput(stack, 'ApiImageRepository', { value: repository.repositoryUri });
  new CfnOutput(stack, 'IngressHostname', { value: alb.loadBalancerDnsName });
  new CfnOutput(stack, 'CacheSecurityGroupId', { value: cacheGroup.securityGroupId });
  new CfnOutput(stack, 'CachePrivateSubnetIds', { value: vpc.isolatedSubnets.map(subnet => subnet.subnetId).join(',') });
  new CfnOutput(stack, 'VpcId', { value: vpc.vpcId });
  new CfnOutput(stack, 'LaunchGate', { value: 'Private live-test only. Desired tasks default0 and stay0 until cache compatibility is verified. Production is gated in the application. No cache engine substitution is implied.' });
  return stack;
}
