import { existsSync } from "node:fs";
import { join } from "node:path";
import { CfnOutput, Duration, RemovalPolicy, Stack, TimeZone, type StackProps } from "aws-cdk-lib";
import * as apigateway from "aws-cdk-lib/aws-apigatewayv2";
import { HttpUserPoolAuthorizer } from "aws-cdk-lib/aws-apigatewayv2-authorizers";
import { HttpLambdaIntegration } from "aws-cdk-lib/aws-apigatewayv2-integrations";
import * as acm from "aws-cdk-lib/aws-certificatemanager";
import * as cloudfront from "aws-cdk-lib/aws-cloudfront";
import { S3BucketOrigin } from "aws-cdk-lib/aws-cloudfront-origins";
import * as cognito from "aws-cdk-lib/aws-cognito";
import * as dynamodb from "aws-cdk-lib/aws-dynamodb";
import * as iam from "aws-cdk-lib/aws-iam";
import * as lambda from "aws-cdk-lib/aws-lambda";
import { SqsEventSource } from "aws-cdk-lib/aws-lambda-event-sources";
import { NodejsFunction, OutputFormat } from "aws-cdk-lib/aws-lambda-nodejs";
import * as logs from "aws-cdk-lib/aws-logs";
import * as route53 from "aws-cdk-lib/aws-route53";
import { ApiGatewayv2DomainProperties, CloudFrontTarget } from "aws-cdk-lib/aws-route53-targets";
import * as s3 from "aws-cdk-lib/aws-s3";
import { BucketDeployment, Source } from "aws-cdk-lib/aws-s3-deployment";
import { SqsDestination } from "aws-cdk-lib/aws-s3-notifications";
import { Schedule, ScheduleExpression } from "aws-cdk-lib/aws-scheduler";
import { LambdaInvoke } from "aws-cdk-lib/aws-scheduler-targets";
import { Topic } from "aws-cdk-lib/aws-sns";
import { EmailSubscription } from "aws-cdk-lib/aws-sns-subscriptions";
import * as sqs from "aws-cdk-lib/aws-sqs";
import * as cloudwatch from "aws-cdk-lib/aws-cloudwatch";
import { SnsAction } from "aws-cdk-lib/aws-cloudwatch-actions";
import type { Construct } from "constructs";

const repoRoot = join(import.meta.dirname, "../../..");
const sbomPrefix = "sboms/";
const ingestTimeout = Duration.seconds(120);
const analyzeTimeout = Duration.seconds(300);
const localhostOrigin = "http://localhost:5173";

export class TrackerStack extends Stack {
  constructor(scope: Construct, id: string, props?: StackProps) {
    super(scope, id, props);

    const domainPrefix: unknown = this.node.tryGetContext("cognitoDomainPrefix");
    if (typeof domainPrefix !== "string" || !domainPrefix.trim()) {
      throw new Error("Missing required CDK context 'cognitoDomainPrefix'. Set it with -c cognitoDomainPrefix=<prefix>.");
    }
    const customDomain = this.readCustomDomain();

    const table = new dynamodb.Table(this, "Tracker", {
      partitionKey: { name: "PK", type: dynamodb.AttributeType.STRING },
      sortKey: { name: "SK", type: dynamodb.AttributeType.STRING },
      billingMode: dynamodb.BillingMode.PAY_PER_REQUEST,
      pointInTimeRecoverySpecification: { pointInTimeRecoveryEnabled: false },
      encryption: dynamodb.TableEncryption.DEFAULT,
      removalPolicy: RemovalPolicy.DESTROY,
    });
    table.addGlobalSecondaryIndex({
      indexName: "GSI1",
      partitionKey: { name: "GSI1PK", type: dynamodb.AttributeType.STRING },
      sortKey: { name: "GSI1SK", type: dynamodb.AttributeType.STRING },
      projectionType: dynamodb.ProjectionType.ALL,
    });

    const sbomBucket = new s3.Bucket(this, "SbomBucket", {
      blockPublicAccess: s3.BlockPublicAccess.BLOCK_ALL,
      enforceSSL: true,
      encryption: s3.BucketEncryption.S3_MANAGED,
      lifecycleRules: [{ prefix: sbomPrefix, expiration: Duration.days(30) }],
      removalPolicy: RemovalPolicy.DESTROY,
      autoDeleteObjects: true,
    });

    const githubOidcProviderArn: unknown = this.node.tryGetContext("githubOidcProviderArn");
    const githubSubjectPattern: unknown = this.node.tryGetContext("githubSubjectPattern");
    let ciRoleArn: string | undefined;
    if ([githubOidcProviderArn, githubSubjectPattern].some((value) => value !== undefined && value !== "")) {
      // One pattern or a list. New GitHub repositories send an immutable subject
      // (repo:owner@ownerId/name@repoId:...), older ones repo:owner/name:..., so a
      // deployment usually lists both forms.
      const subjectPatterns = (Array.isArray(githubSubjectPattern) ? githubSubjectPattern : [githubSubjectPattern])
        .map((pattern: unknown) => (typeof pattern === "string" ? pattern.trim() : ""));
      if (typeof githubOidcProviderArn !== "string" || !githubOidcProviderArn.trim() ||
          subjectPatterns.length === 0 || subjectPatterns.some((pattern) => !pattern)) {
        throw new Error("GitHub CI role needs both CDK context values: githubOidcProviderArn, githubSubjectPattern.");
      }
      const provider = iam.OpenIdConnectProvider.fromOpenIdConnectProviderArn(this, "GitHubOidcProvider", githubOidcProviderArn.trim());
      const role = new iam.Role(this, "CiRole", {
        assumedBy: new iam.WebIdentityPrincipal(provider.openIdConnectProviderArn, {
          StringEquals: { "token.actions.githubusercontent.com:aud": "sts.amazonaws.com" },
          StringLike: { "token.actions.githubusercontent.com:sub": subjectPatterns.length === 1 ? subjectPatterns[0] : subjectPatterns },
        }),
        maxSessionDuration: Duration.hours(1),
        description: "Allows GitHub Actions to upload SBOMs to S3.",
      });
      sbomBucket.grantPut(role, `${sbomPrefix}*`);
      ciRoleArn = role.roleArn;
    }

    const ingest = this.createQueue("Ingest", ingestTimeout);
    const analyze = this.createQueue("Analyze", analyzeTimeout);
    sbomBucket.addEventNotification(s3.EventType.OBJECT_CREATED, new SqsDestination(ingest.queue), {
      prefix: sbomPrefix,
      suffix: ".json",
    });

    const notifyTopic = new Topic(this, "NotifyTopic");
    const notifyEmail: unknown = this.node.tryGetContext("notifyEmail");
    if (typeof notifyEmail === "string" && notifyEmail.trim()) {
      notifyTopic.addSubscription(new EmailSubscription(notifyEmail.trim()));
    }

    // Messages land in a DLQ only after five failed attempts, so any message there needs a look.
    // Each alarm costs $0.10 a month; set the context value dlqAlarms to false to leave them out.
    const dlqAlarms = String(this.node.tryGetContext("dlqAlarms") ?? true) !== "false";
    for (const [id, { dlq }] of dlqAlarms ? [["Ingest", ingest], ["Analyze", analyze]] as const : []) {
      const alarm = dlq.metricApproximateNumberOfMessagesVisible({ period: Duration.minutes(5), statistic: "Maximum" })
        .createAlarm(this, `${id}DLQAlarm`, {
          alarmDescription: `Messages in the ${id} dead-letter queue. Check the ${id} Lambda logs.`,
          threshold: 1,
          evaluationPeriods: 1,
          comparisonOperator: cloudwatch.ComparisonOperator.GREATER_THAN_OR_EQUAL_TO_THRESHOLD,
          treatMissingData: cloudwatch.TreatMissingData.NOT_BREACHING,
        });
      alarm.addAlarmAction(new SnsAction(notifyTopic));
      alarm.addOkAction(new SnsAction(notifyTopic));
    }

    const tableEnv = { TABLE_NAME: table.tableName };
    const bucketEnv = { BUCKET_NAME: sbomBucket.bucketName };
    const queueEnv = { ANALYZE_QUEUE_URL: analyze.queue.queueUrl };

    const apiHandler = this.createHandler("Api", Duration.seconds(10), 512, tableEnv);
    table.grantReadWriteData(apiHandler);

    const ingestHandler = this.createHandler("Ingest", ingestTimeout, 1024, {
      ...tableEnv,
      ...bucketEnv,
      ...queueEnv,
    });
    table.grantReadWriteData(ingestHandler);
    sbomBucket.grantRead(ingestHandler, `${sbomPrefix}*`);
    analyze.queue.grantSendMessages(ingestHandler);
    ingestHandler.addEventSource(new SqsEventSource(ingest.queue, {
      batchSize: 1,
      reportBatchItemFailures: true,
    }));

    const analyzeHandler = this.createHandler("Analyze", analyzeTimeout, 512, {
      ...tableEnv,
      NOTIFY_TOPIC_ARN: notifyTopic.topicArn,
    });
    table.grantReadWriteData(analyzeHandler);
    notifyTopic.grantPublish(analyzeHandler);
    analyzeHandler.addEventSource(new SqsEventSource(analyze.queue, {
      batchSize: 1,
      reportBatchItemFailures: true,
      maxConcurrency: 2,
    }));

    const rescanHandler = this.createHandler("Rescan", Duration.seconds(300), 256, { ...tableEnv, ...queueEnv });
    table.grantReadData(rescanHandler);
    analyze.queue.grantSendMessages(rescanHandler);
    new Schedule(this, "DailyRescan", {
      schedule: ScheduleExpression.expression("cron(0 18 * * ? *)", TimeZone.ETC_UTC),
      target: new LambdaInvoke(rescanHandler, { retryAttempts: 2 }),
    });

    const webBucket = new s3.Bucket(this, "WebBucket", {
      blockPublicAccess: s3.BlockPublicAccess.BLOCK_ALL,
      enforceSSL: true,
      encryption: s3.BucketEncryption.S3_MANAGED,
      removalPolicy: RemovalPolicy.DESTROY,
      autoDeleteObjects: true,
    });
    const distribution = new cloudfront.Distribution(this, "WebDistribution", {
      defaultBehavior: {
        origin: S3BucketOrigin.withOriginAccessControl(webBucket),
        viewerProtocolPolicy: cloudfront.ViewerProtocolPolicy.REDIRECT_TO_HTTPS,
      },
      defaultRootObject: "index.html",
      errorResponses: [403, 404].map((httpStatus) => ({
        httpStatus,
        responseHttpStatus: 200,
        responsePagePath: "/index.html",
      })),
      priceClass: cloudfront.PriceClass.PRICE_CLASS_100,
      ...(customDomain && {
        domainNames: [customDomain.domainName],
        certificate: acm.Certificate.fromCertificateArn(this, "WebCertificate", customDomain.webCertificateArn),
      }),
    });
    const webUrl = `https://${customDomain?.domainName ?? distribution.distributionDomainName}`;
    analyzeHandler.addEnvironment("WEB_URL", webUrl);

    const userPool = new cognito.UserPool(this, "UserPool", {
      selfSignUpEnabled: false,
      accountRecovery: cognito.AccountRecovery.EMAIL_ONLY,
      signInAliases: { email: true },
      standardAttributes: { email: { required: true } },
      removalPolicy: RemovalPolicy.DESTROY,
    });
    const spaOrigins = [webUrl, localhostOrigin];
    const userPoolClient = userPool.addClient("WebClient", {
      generateSecret: false,
      oAuth: {
        // The SPA sends the PKCE challenge and verifier with the authorization code flow.
        flows: { authorizationCodeGrant: true },
        scopes: [cognito.OAuthScope.OPENID, cognito.OAuthScope.EMAIL, cognito.OAuthScope.PROFILE],
        callbackUrls: spaOrigins.map((origin) => `${origin}/auth/callback/`),
        logoutUrls: spaOrigins.map((origin) => `${origin}/`),
      },
    });
    const userPoolDomain = userPool.addDomain("Domain", {
      cognitoDomain: { domainPrefix },
    });
    const cognitoDomain = userPoolDomain.baseUrl();

    const httpApi = new apigateway.HttpApi(this, "HttpApi", {
      createDefaultStage: false,
      corsPreflight: {
        allowOrigins: spaOrigins,
        allowHeaders: ["authorization", "content-type"],
        allowMethods: [
          apigateway.CorsHttpMethod.GET,
          apigateway.CorsHttpMethod.POST,
          apigateway.CorsHttpMethod.PUT,
          apigateway.CorsHttpMethod.PATCH,
          apigateway.CorsHttpMethod.DELETE,
          apigateway.CorsHttpMethod.OPTIONS,
        ],
      },
    });
    const stage = new apigateway.HttpStage(this, "DefaultStage", {
      httpApi,
      autoDeploy: true,
      throttle: { rateLimit: 20, burstLimit: 40 },
    });
    const apiIntegration = new HttpLambdaIntegration("ApiIntegration", apiHandler);
    // Explicit methods instead of ANY: an ANY route also matches OPTIONS, so the authorizer would
    // reject CORS preflight requests. Without an OPTIONS route, API Gateway answers preflight itself.
    const apiMethods = [
      apigateway.HttpMethod.GET,
      apigateway.HttpMethod.POST,
      apigateway.HttpMethod.PUT,
      apigateway.HttpMethod.PATCH,
      apigateway.HttpMethod.DELETE,
    ];
    httpApi.addRoutes({
      path: "/ui/{proxy+}",
      methods: apiMethods,
      integration: apiIntegration,
      authorizer: new HttpUserPoolAuthorizer("UserPoolAuthorizer", userPool, {
        userPoolClients: [userPoolClient],
      }),
    });

    let apiUrl = httpApi.apiEndpoint;
    if (customDomain) {
      const zone = route53.HostedZone.fromHostedZoneAttributes(this, "HostedZone", {
        hostedZoneId: customDomain.hostedZoneId,
        zoneName: customDomain.hostedZoneName,
      });
      const apiDomainName = `api.${customDomain.domainName}`;
      const apiDomain = new apigateway.DomainName(this, "ApiDomain", {
        domainName: apiDomainName,
        certificate: new acm.Certificate(this, "ApiCertificate", {
          domainName: apiDomainName,
          validation: acm.CertificateValidation.fromDns(zone),
        }),
      });
      new apigateway.ApiMapping(this, "ApiMapping", { api: httpApi, domainName: apiDomain, stage });
      new route53.ARecord(this, "ApiAlias", {
        zone,
        recordName: apiDomainName,
        target: route53.RecordTarget.fromAlias(
          new ApiGatewayv2DomainProperties(apiDomain.regionalDomainName, apiDomain.regionalHostedZoneId),
        ),
      });
      for (const [id, Record] of [["WebAlias", route53.ARecord], ["WebAliasIpv6", route53.AaaaRecord]] as const) {
        new Record(this, id, {
          zone,
          recordName: customDomain.domainName,
          target: route53.RecordTarget.fromAlias(new CloudFrontTarget(distribution)),
        });
      }
      apiUrl = `https://${apiDomainName}`;
    }
    const { userPoolId } = userPool;
    const { userPoolClientId } = userPoolClient;
    const webDist = join(repoRoot, "packages/web/dist");
    if (existsSync(webDist)) {
      new BucketDeployment(this, "WebDeployment", {
        destinationBucket: webBucket,
        sources: [
          Source.asset(webDist),
          Source.jsonData("config.json", {
            apiUrl, region: this.region, userPoolId, userPoolClientId, cognitoDomain,
            sbomBucket: sbomBucket.bucketName,
            ...(ciRoleArn && { ciRoleArn }),
          }),
        ],
        distribution,
        distributionPaths: ["/*"],
      });
    }

    const outputs = {
      ApiUrl: apiUrl,
      WebUrl: webUrl,
      UserPoolId: userPoolId,
      UserPoolClientId: userPoolClientId,
      CognitoDomain: cognitoDomain,
      SbomBucketName: sbomBucket.bucketName,
      ...(ciRoleArn && { CiRoleArn: ciRoleArn }),
      NotifyTopicArn: notifyTopic.topicArn,
      IngestDLQUrl: ingest.dlq.queueUrl,
      AnalyzeDLQUrl: analyze.dlq.queueUrl,
    };
    for (const [name, value] of Object.entries(outputs)) {
      new CfnOutput(this, name, { value });
    }
  }

  /** Optional custom domain: all four context values must be set together. */
  private readCustomDomain() {
    const keys = ["domainName", "hostedZoneId", "hostedZoneName", "webCertificateArn"] as const;
    const entries = keys.map((key) => [key, this.node.tryGetContext(key) as unknown] as const);
    if (entries.every(([, value]) => value === undefined || value === "")) return undefined;
    const config = {} as Record<(typeof keys)[number], string>;
    for (const [key, value] of entries) {
      if (typeof value !== "string" || !value.trim()) {
        throw new Error(`Custom domain needs all of the CDK context values: ${keys.join(", ")}.`);
      }
      config[key] = value.trim();
    }
    return config;
  }

  private createQueue(id: string, consumerTimeout: Duration) {
    const dlq = new sqs.Queue(this, `${id}DLQ`, {
      encryption: sqs.QueueEncryption.SQS_MANAGED,
      retentionPeriod: Duration.days(14),
    });
    const queue = new sqs.Queue(this, `${id}Queue`, {
      encryption: sqs.QueueEncryption.SQS_MANAGED,
      visibilityTimeout: Duration.seconds(consumerTimeout.toSeconds() * 6),
      deadLetterQueue: { queue: dlq, maxReceiveCount: 5 },
    });
    return { queue, dlq };
  }

  private createHandler(id: string, timeout: Duration, memorySize: number, environment: Record<string, string>) {
    return new NodejsFunction(this, id, {
      entry: join(repoRoot, "packages/functions/src/handlers", `${id.toLowerCase()}.ts`),
      handler: "handler",
      runtime: lambda.Runtime.NODEJS_22_X,
      architecture: lambda.Architecture.ARM_64,
      projectRoot: repoRoot,
      depsLockFilePath: join(repoRoot, "package-lock.json"),
      timeout,
      memorySize,
      environment: { NODE_OPTIONS: "--enable-source-maps", ...environment },
      logGroup: new logs.LogGroup(this, `${id}LogGroup`, {
        retention: logs.RetentionDays.TWO_WEEKS,
        removalPolicy: RemovalPolicy.DESTROY,
      }),
      bundling: {
        format: OutputFormat.ESM,
        target: "node22",
        minify: true,
        sourceMap: true,
        banner: "import { createRequire } from 'module'; const require = createRequire(import.meta.url);",
      },
    });
  }
}
