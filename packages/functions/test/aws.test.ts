import { GetObjectCommand, S3Client } from "@aws-sdk/client-s3";
import { PublishCommand, SNSClient } from "@aws-sdk/client-sns";
import { SendMessageCommand, SQSClient } from "@aws-sdk/client-sqs";
import { afterEach, expect, it, vi } from "vitest";
import { createNotifier, createQueueSender, createSbomReader } from "../src/adapters/aws.js";
import { osvBaseUrl, requiredEnv } from "../src/config.js";

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllEnvs();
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
  vi.stubEnv("OSV_BASE_URL", undefined);
  expect(requiredEnv("TABLE_NAME")).toBe("Tracker");
  expect(() => requiredEnv("BUCKET_NAME")).toThrow("BUCKET_NAME");
  expect(osvBaseUrl()).toBeUndefined();

  vi.stubEnv("OSV_BASE_URL", "invalid");
  expect(osvBaseUrl).toThrow("OSV_BASE_URL");
  vi.stubEnv("OSV_BASE_URL", "http://localhost:3000");
  expect(osvBaseUrl()).toBe("http://localhost:3000/");
});
