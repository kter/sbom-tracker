import { GetObjectCommand, PutObjectCommand, S3Client } from "@aws-sdk/client-s3";
import { getSignedUrl } from "@aws-sdk/s3-request-presigner";
import { SendMessageCommand, SQSClient } from "@aws-sdk/client-sqs";
import { PublishCommand, SNSClient } from "@aws-sdk/client-sns";

export function createSbomReader(bucket: string) {
  const client = new S3Client({});
  return async (key: string, versionId?: string): Promise<string> => {
    const { Body } = await client.send(new GetObjectCommand({
      Bucket: bucket, Key: key, VersionId: versionId,
    }));
    if (!Body) throw new Error("Missing S3 object body");
    return Body.transformToString();
  };
}

export function createUploadPresigner(bucket: string) {
  const client = new S3Client({ requestChecksumCalculation: "WHEN_REQUIRED" });
  return (key: string, expiresIn: number): Promise<string> => getSignedUrl(
    client,
    new PutObjectCommand({ Bucket: bucket, Key: key, ContentType: "application/json" }),
    { expiresIn, signableHeaders: new Set(["content-type"]) },
  );
}

export function createQueueSender(queueUrl: string) {
  const client = new SQSClient({});
  return async (purls: string[]): Promise<void> => {
    await client.send(new SendMessageCommand({
      QueueUrl: queueUrl,
      MessageBody: JSON.stringify({ purls }),
    }));
  };
}

export function createNotifier(topicArn: string) {
  const client = new SNSClient({});
  return async (subject: string, body: string): Promise<void> => {
    await client.send(new PublishCommand({ TopicArn: topicArn, Subject: subject, Message: body }));
  };
}
