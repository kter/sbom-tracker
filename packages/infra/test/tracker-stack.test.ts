import { existsSync } from "node:fs";
import { App } from "aws-cdk-lib";
import { Match, Template } from "aws-cdk-lib/assertions";
import { beforeAll, describe, expect, it } from "vitest";
import { TrackerStack } from "../lib/tracker-stack.js";

const testContext = {
  "aws:cdk:bundling-stacks": [],
  cognitoDomainPrefix: "example-dev",
};

const ref = (id: string) => ({ Ref: id });
const getAtt = (id: string, attribute: string) => ({ "Fn::GetAtt": [id, attribute] });

describe("TrackerStack", () => {
  let template: Template;

  beforeAll(() => {
    const app = new App({ context: testContext });
    template = Template.fromStack(new TrackerStack(app, "TrackerTest"));
  });

  function queueId(visibilityTimeout: number) {
    return template.getResourceId("AWS::SQS::Queue", { Properties: { VisibilityTimeout: visibilityTimeout } });
  }

  function functionId(timeout: number, memorySize: number) {
    return template.getResourceId("AWS::Lambda::Function", {
      Properties: { Runtime: "nodejs22.x", Timeout: timeout, MemorySize: memorySize },
    });
  }

  it("uses an on-demand table with the application key schema and GSI", () => {
    template.hasResource("AWS::DynamoDB::Table", {
      DeletionPolicy: "Delete",
      Properties: {
        BillingMode: "PAY_PER_REQUEST",
        AttributeDefinitions: ["PK", "SK", "GSI1PK", "GSI1SK"].map((name) => ({
          AttributeName: name,
          AttributeType: "S",
        })),
        KeySchema: [
          { AttributeName: "PK", KeyType: "HASH" },
          { AttributeName: "SK", KeyType: "RANGE" },
        ],
        GlobalSecondaryIndexes: [{
          IndexName: "GSI1",
          KeySchema: [
            { AttributeName: "GSI1PK", KeyType: "HASH" },
            { AttributeName: "GSI1SK", KeyType: "RANGE" },
          ],
          Projection: { ProjectionType: "ALL" },
        }],
        PointInTimeRecoverySpecification: { PointInTimeRecoveryEnabled: false },
      },
    });
  });

  it("creates no EC2 resources or customer-managed KMS keys", () => {
    const resources: Record<string, { Type: string }> = template.toJSON().Resources;
    expect(Object.values(resources).map((resource) => resource.Type))
      .not.toEqual(expect.arrayContaining([expect.stringMatching(/^AWS::EC2::/)]));
    template.resourceCountIs("AWS::KMS::Key", 0);
  });

  it("pairs each input queue with a separate 14-day DLQ and sets its visibility timeout", () => {
    template.resourceCountIs("AWS::SQS::Queue", 4);
    const dlqIds = Object.keys(template.findResources("AWS::SQS::Queue", {
      Properties: {
        MessageRetentionPeriod: 14 * 24 * 60 * 60,
        SqsManagedSseEnabled: true,
        RedrivePolicy: Match.absent(),
      },
    }));
    expect(dlqIds).toHaveLength(2);
    const queues = template.findResources("AWS::SQS::Queue");
    const redriveTargets = [720, 1800].map((timeout) => {
      const props = queues[queueId(timeout)]?.Properties;
      expect(props).toMatchObject({ SqsManagedSseEnabled: true, RedrivePolicy: { maxReceiveCount: 5 } });
      return props.RedrivePolicy.deadLetterTargetArn;
    });
    expect(redriveTargets).toEqual(expect.arrayContaining(dlqIds.map((id) => getAtt(id, "Arn"))));
  });

  it("maps each queue to its consumer with partial batch failures and caps Analyze concurrency", () => {
    template.resourceCountIs("AWS::Lambda::EventSourceMapping", 2);
    const batchSettings = { BatchSize: 1, FunctionResponseTypes: ["ReportBatchItemFailures"] };
    template.hasResourceProperties("AWS::Lambda::EventSourceMapping", {
      ...batchSettings,
      EventSourceArn: getAtt(queueId(720), "Arn"),
      FunctionName: ref(functionId(120, 1024)),
      ScalingConfig: Match.absent(),
    });
    template.hasResourceProperties("AWS::Lambda::EventSourceMapping", {
      ...batchSettings,
      EventSourceArn: getAtt(queueId(1800), "Arn"),
      FunctionName: ref(functionId(300, 512)),
      ScalingConfig: { MaximumConcurrency: 2 },
    });
  });

  it("expires SBOMs after 30 days and sends creations of SBOM JSON objects to Ingest", () => {
    const sbomBucketId = template.getResourceId("AWS::S3::Bucket", {
      Properties: {
        LifecycleConfiguration: { Rules: [{ Prefix: "sboms/", Status: "Enabled", ExpirationInDays: 30 }] },
      },
    });
    template.hasResourceProperties("Custom::S3BucketNotifications", {
      BucketName: ref(sbomBucketId),
      NotificationConfiguration: {
        QueueConfigurations: [{
          Events: ["s3:ObjectCreated:*"],
          QueueArn: getAtt(queueId(720), "Arn"),
          Filter: {
            Key: {
              FilterRules: Match.arrayWith([
                { Name: "suffix", Value: ".json" },
                { Name: "prefix", Value: "sboms/" },
              ]),
            },
          },
        }],
      },
    });
  });

  it("runs all five handlers on Node.js 22 arm64 with distinct, explicit 14-day log groups", () => {
    const functions = template.findResources("AWS::Lambda::Function", { Properties: { Runtime: "nodejs22.x" } });
    expect(Object.keys(functions)).toHaveLength(5);
    const logGroups = template.findResources("AWS::Logs::LogGroup", {
      DeletionPolicy: "Delete",
      Properties: { RetentionInDays: 14 },
    });
    const logGroupRefs = [];
    for (const [timeout, memorySize] of [[10, 512], [5, 256], [120, 1024], [300, 512], [300, 256]] as const) {
      const props = functions[functionId(timeout, memorySize)]?.Properties;
      expect(props).toMatchObject({
        Architectures: ["arm64"],
        Handler: "index.handler",
        Environment: { Variables: { NODE_OPTIONS: "--enable-source-maps" } },
      });
      logGroupRefs.push(props.LoggingConfig.LogGroup.Ref);
    }
    expect(new Set(logGroupRefs).size).toBe(5);
    expect(Object.keys(logGroups)).toEqual(expect.arrayContaining(logGroupRefs));
    template.resourceCountIs("Custom::LogRetention", 0);
  });

  it("routes CI and UI requests to Api with the Lambda and Cognito authorizers respectively", () => {
    const apiKeyAuthId = template.getResourceId("AWS::ApiGatewayV2::Authorizer", {
      Properties: {
        AuthorizerType: "REQUEST",
        AuthorizerPayloadFormatVersion: "2.0",
        EnableSimpleResponses: true,
        IdentitySource: ["$request.header.x-api-key"],
        AuthorizerResultTtlInSeconds: 300,
      },
    });
    const userPoolClientId = template.getResourceId("AWS::Cognito::UserPoolClient");
    const jwtAuthId = template.getResourceId("AWS::ApiGatewayV2::Authorizer", {
      Properties: { AuthorizerType: "JWT", JwtConfiguration: { Audience: [ref(userPoolClientId)] } },
    });
    const integrationId = template.getResourceId("AWS::ApiGatewayV2::Integration", {
      Properties: { IntegrationUri: getAtt(functionId(10, 512), "Arn") },
    });
    const target = { "Fn::Join": ["", ["integrations/", ref(integrationId)]] };
    const methods = ["GET", "POST", "PUT", "PATCH", "DELETE"];
    template.resourceCountIs("AWS::ApiGatewayV2::Route", methods.length * 2);
    for (const method of methods) {
      template.hasResourceProperties("AWS::ApiGatewayV2::Route", {
        RouteKey: `${method} /v1/{proxy+}`,
        AuthorizationType: "CUSTOM",
        AuthorizerId: ref(apiKeyAuthId),
        Target: target,
      });
      template.hasResourceProperties("AWS::ApiGatewayV2::Route", {
        RouteKey: `${method} /ui/{proxy+}`,
        AuthorizationType: "JWT",
        AuthorizerId: ref(jwtAuthId),
        Target: target,
      });
    }
    // OPTIONS must stay unrouted so API Gateway answers CORS preflight without an authorizer.
    const routeKeys = Object.values(template.findResources("AWS::ApiGatewayV2::Route"))
      .map((route) => (route as { Properties: { RouteKey: string } }).Properties.RouteKey);
    expect(routeKeys.some((key) => key.startsWith("ANY ") || key.startsWith("OPTIONS "))).toBe(false);
    template.hasResourceProperties("AWS::ApiGatewayV2::Stage", {
      StageName: "$default",
      AutoDeploy: true,
      DefaultRouteSettings: { ThrottlingRateLimit: 20, ThrottlingBurstLimit: 40 },
    });
  });

  it("schedules Rescan for 18:00 UTC every day", () => {
    template.hasResourceProperties("AWS::Scheduler::Schedule", {
      ScheduleExpression: "cron(0 18 * * ? *)",
      ScheduleExpressionTimezone: "Etc/UTC",
      FlexibleTimeWindow: { Mode: "OFF" },
      Target: { Arn: getAtt(functionId(300, 256), "Arn") },
    });
  });

  it("requires the Cognito domain prefix at synth time", () => {
    const app = new App({ context: { "aws:cdk:bundling-stacks": [] } });
    expect(() => Template.fromStack(new TrackerStack(app, "MissingPrefix")))
      .toThrow("Missing required CDK context 'cognitoDomainPrefix'");
  });

  it("uses the private CloudFront site for OAuth redirects and API CORS", () => {
    const distributionId = template.getResourceId("AWS::CloudFront::Distribution", {
      Properties: {
        DistributionConfig: {
          DefaultRootObject: "index.html",
          PriceClass: "PriceClass_100",
          DefaultCacheBehavior: { ViewerProtocolPolicy: "redirect-to-https" },
          Origins: [{
            OriginAccessControlId: getAtt(template.getResourceId("AWS::CloudFront::OriginAccessControl"), "Id"),
          }],
          CustomErrorResponses: [403, 404].map((status) => ({
            ErrorCode: status,
            ResponseCode: 200,
            ResponsePagePath: "/index.html",
          })),
        },
      },
    });
    const webDomain = getAtt(distributionId, "DomainName");
    const callbackUrls = [{ "Fn::Join": ["", ["https://", webDomain, "/auth/callback/"]] }, "http://localhost:5173/auth/callback/"];
    const logoutUrls = [{ "Fn::Join": ["", ["https://", webDomain, "/"]] }, "http://localhost:5173/"];
    const userPoolId = template.getResourceId("AWS::Cognito::UserPool", {
      DeletionPolicy: "Delete",
      Properties: {
        AdminCreateUserConfig: { AllowAdminCreateUserOnly: true },
        UsernameAttributes: ["email"],
        Schema: [{ Name: "email", Required: true }],
      },
    });
    template.hasResourceProperties("AWS::Cognito::UserPoolDomain", {
      Domain: "example-dev",
      UserPoolId: ref(userPoolId),
    });
    template.hasResourceProperties("AWS::Cognito::UserPoolClient", {
      UserPoolId: ref(userPoolId),
      GenerateSecret: false,
      AllowedOAuthFlows: ["code"],
      AllowedOAuthScopes: ["openid", "email", "profile"],
      CallbackURLs: callbackUrls,
      LogoutURLs: logoutUrls,
    });
    template.hasResourceProperties("AWS::ApiGatewayV2::Api", {
      CorsConfiguration: {
        AllowOrigins: [{ "Fn::Join": ["", ["https://", webDomain]] }, "http://localhost:5173"],
        AllowHeaders: ["authorization", "content-type"],
        AllowMethods: ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
      },
    });
  });

  it("adds an SNS email subscription only when configured", () => {
    template.resourceCountIs("AWS::SNS::Subscription", 0);
    const app = new App({ context: { ...testContext, notifyEmail: "notify@example.com" } });
    const withEmail = Template.fromStack(new TrackerStack(app, "WithEmail"));
    withEmail.hasResourceProperties("AWS::SNS::Subscription", {
      Protocol: "email",
      Endpoint: "notify@example.com",
      TopicArn: ref(withEmail.getResourceId("AWS::SNS::Topic")),
    });
  });

  it("deploys the SPA and runtime configuration only when web/dist exists", () => {
    const webDist = new URL("../../web/dist", import.meta.url);
    if (!existsSync(webDist)) {
      template.resourceCountIs("Custom::CDKBucketDeployment", 0);
      return;
    }

    template.resourceCountIs("Custom::CDKBucketDeployment", 1);
    template.hasResourceProperties("Custom::CDKBucketDeployment", {
      DistributionId: ref(template.getResourceId("AWS::CloudFront::Distribution")),
      DistributionPaths: ["/*"],
      SourceObjectKeys: [Match.anyValue(), Match.anyValue()],
    });
  });

  it("serves the SPA and API on the custom domain when configured", () => {
    const app = new App({
      context: {
        ...testContext,
        domainName: "app.dev.example.com",
        hostedZoneId: "Z123",
        hostedZoneName: "dev.example.com",
        webCertificateArn: "arn:aws:acm:us-east-1:111111111111:certificate/abc",
      },
    });
    const domainTemplate = Template.fromStack(new TrackerStack(app, "DomainTest", {
      env: { account: "111111111111", region: "ap-northeast-1" },
    }));
    domainTemplate.hasResourceProperties("AWS::CloudFront::Distribution", {
      DistributionConfig: {
        Aliases: ["app.dev.example.com"],
        ViewerCertificate: Match.objectLike({ AcmCertificateArn: "arn:aws:acm:us-east-1:111111111111:certificate/abc" }),
      },
    });
    domainTemplate.hasResourceProperties("AWS::CertificateManager::Certificate", {
      DomainName: "api.app.dev.example.com",
      ValidationMethod: "DNS",
    });
    domainTemplate.hasResourceProperties("AWS::ApiGatewayV2::DomainName", { DomainName: "api.app.dev.example.com" });
    domainTemplate.resourceCountIs("AWS::ApiGatewayV2::ApiMapping", 1);
    domainTemplate.resourceCountIs("AWS::Route53::RecordSet", 3);
    domainTemplate.hasResourceProperties("AWS::Cognito::UserPoolClient", {
      CallbackURLs: ["https://app.dev.example.com/auth/callback/", "http://localhost:5173/auth/callback/"],
      LogoutURLs: ["https://app.dev.example.com/", "http://localhost:5173/"],
    });
    domainTemplate.hasResourceProperties("AWS::ApiGatewayV2::Api", {
      CorsConfiguration: Match.objectLike({ AllowOrigins: ["https://app.dev.example.com", "http://localhost:5173"] }),
    });
  });

  it("rejects a partially configured custom domain", () => {
    const app = new App({ context: { ...testContext, domainName: "app.dev.example.com" } });
    expect(() => new TrackerStack(app, "PartialDomainTest")).toThrow("Custom domain needs all of the CDK context values");
  });
});
