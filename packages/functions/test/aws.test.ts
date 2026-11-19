import { GetObjectCommand, S3Client } from "@aws-sdk/client-s3";
import { PublishCommand, SNSClient } from "@aws-sdk/client-sns";
import { SendMessageCommand, SQSClient } from "@aws-sdk/client-sqs";
import { afterEach, expect, it, vi } from "vitest";
import { createNotifier, createQueueSender, createSbomReader, createUploadPresigner } from "../src/adapters/aws.js";
import { osvBaseUrl, requiredEnv, uploadUrlTtlSeconds } from "../src/config.js";

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllEnvs();
});

it("presigns a PUT with signed JSON content type and the configured TTL", async () => {
  vi.stubEnv("AWS_REGION", "us-east-1");
  vi.stubEnv("AWS_ACCESS_KEY_ID", "TESTACCESSKEY");
  vi.stubEnv("AWS_SECRET_ACCESS_KEY", "test-secret-key");
  vi.stubEnv("AWS_SESSION_TOKEN", undefined);
  vi.stubEnv("AWS_PROFILE", undefined);
  const presign = createUploadPresigner("test-bucket");
  const url = new URL(await presign("sboms/p1/upload.json", 123));

  expect(url.hostname).toBe("test-bucket.s3.us-east-1.amazonaws.com");
  expect(url.pathname).toBe("/sboms/p1/upload.json");
  expect(url.searchParams.get("X-Amz-Expires")).toBe("123");
  expect(url.searchParams.get("X-Amz-SignedHeaders")).toBe("content-type;host");
  expect(url.searchParams.has("x-amz-checksum-crc32")).toBe(false);
});

it("reads object contents and sends the SQS and SNS payloads with the expected commands", async () => {
  const transformToString = vi.fn(async () => "SBOM");
  const get = vi.spyOn(S3Client.prototype, "send").mockImplementation(async () => ({ Body: { transformToString } }));
  const send = vi.spyOn(SQSClient.prototype, "send").mockImplementation(async () => ({}));
  const publish = vi.spyOn(SNSClient.prototype, "send").mockImplementation(async () => ({}));

  expect(await createSbomReader("bucket")("sboms/project/a.json", "ver")).toBe("SBOM");
  expect(get).toHaveBeenCalledWith(expect.any(GetObjectCommand));
  expect(get.mock.calls[0]?.[0].input).toEqual({ Bucket: "bucket", Key: "sboms/project/a.json", VersionId: "ver" });
  expect(transformToString).toHaveBeenCalledTimes(1);
  await createQueueSender("queue")(["pkg:npm/lib@1"]);
  expect(send).toHaveBeenCalledWith(expect.any(SendMessageCommand));
  expect(send.mock.calls[0]?.[0].input).toEqual({ QueueUrl: "queue", MessageBody: '{"purls":["pkg:npm/lib@1"]}' });
  await createNotifier("topic")("subject", "message");
  expect(publish).toHaveBeenCalledWith(expect.any(PublishCommand));
  expect(publish.mock.calls[0]?.[0].input).toEqual({ TopicArn: "topic", Subject: "subject", Message: "message" });
});

it("validates only the configuration requested by a handler", () => {
  vi.stubEnv("TABLE_NAME", "Tracker");
  vi.stubEnv("BUCKET_NAME", undefined);
  vi.stubEnv("UPLOAD_URL_TTL_SECONDS", undefined);
  vi.stubEnv("OSV_BASE_URL", undefined);
  expect(requiredEnv("TABLE_NAME")).toBe("Tracker");
  expect(() => requiredEnv("BUCKET_NAME")).toThrow("BUCKET_NAME");
  expect(uploadUrlTtlSeconds()).toBe(900);
  expect(osvBaseUrl()).toBeUndefined();

  vi.stubEnv("UPLOAD_URL_TTL_SECONDS", "0.5");
  vi.stubEnv("OSV_BASE_URL", "invalid");
  expect(uploadUrlTtlSeconds).toThrow("UPLOAD_URL_TTL_SECONDS");
  expect(osvBaseUrl).toThrow("OSV_BASE_URL");
  vi.stubEnv("OSV_BASE_URL", "http://localhost:3000");
  expect(osvBaseUrl()).toBe("http://localhost:3000/");
});
