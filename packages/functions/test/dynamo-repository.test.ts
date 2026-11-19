import { createHash } from "node:crypto";
import { BatchWriteCommand, DeleteCommand, GetCommand, PutCommand, QueryCommand, TransactWriteCommand, UpdateCommand } from "@aws-sdk/lib-dynamodb";
import { describe, expect, it, vi } from "vitest";
import { createDynamoRepository } from "../src/adapters/dynamo-repository.js";
import type { DynamoSend } from "../src/adapters/dynamo-repository.js";
import { InvalidPageToken } from "../src/repository.js";
import type { Finding } from "../src/repository.js";
import { project, timestamp } from "./fakes.js";

const purl = "pkg:npm/%40scope/lib@1";
const finding: Finding = {
  projectId: "p1", purl, vulnId: "OSV-1", state: "open", severity: "HIGH", firstSeenAt: timestamp,
  updatedAt: timestamp, pendingNotification: "pending-1",
};
const findingKey = { PK: "PROJECT#p1", SK: `FINDING#${purl}#OSV-1` };
const conditional = Object.assign(new Error("Condition failed"), { name: "ConditionalCheckFailedException" });
const canceled = Object.assign(new Error("Transaction canceled"), {
  name: "TransactionCanceledException", CancellationReasons: [{ Code: "ConditionalCheckFailed" }, { Code: "None" }],
});

function setup() {
  const send = vi.fn<DynamoSend>().mockResolvedValue({});
  const sleep = vi.fn(async (_ms: number) => {});
  return { send, sleep, repository: createDynamoRepository("Tracker", send, sleep) };
}

describe("DynamoRepository", () => {
  it("uses a conditional transaction to enforce unique project names and versions", async () => {
    const { send, repository } = setup();
    const value = { ...project(), name: "my-project", version: "1" };
    const hash = createHash("sha256").update(JSON.stringify([value.name, value.version])).digest("hex");
    expect(await repository.createProject(value)).toBe(true);
    expect(send.mock.calls[0]?.[0]).toBeInstanceOf(TransactWriteCommand);
    expect(send.mock.calls[0]?.[0].input).toEqual({ TransactItems: [
      { Put: {
        TableName: "Tracker", Item: { PK: `PROJECTNAME#${hash}`, SK: "META" },
        ConditionExpression: "attribute_not_exists(PK)",
      } },
      { Put: {
        TableName: "Tracker", Item: { PK: "PROJECT#p1", SK: "META", GSI1PK: "PROJECTS", GSI1SK: "my-project#1", ...value },
        ConditionExpression: "attribute_not_exists(PK)",
      } },
    ] });
    send.mockRejectedValueOnce(canceled);
    expect(await repository.createProject({ ...value, id: "another" })).toBe(false);
    send.mockResolvedValueOnce({ Item: { ...value, PK: "PROJECT#p1", SK: "META", ingestLeaseToken: "internal" } });
    expect(await repository.getProject("p1")).toEqual(value);
    expect(send.mock.calls[2]?.[0]).toBeInstanceOf(GetCommand);
    expect(send.mock.calls[2]?.[0].input).toEqual({
      TableName: "Tracker", Key: { PK: "PROJECT#p1", SK: "META" }, ConsistentRead: true,
    });
    send.mockRejectedValueOnce(conditional);
    const expiresAt = "2026-11-19T00:01:00.000Z";
    expect(await repository.acquireIngestLease("p1", timestamp, "token", timestamp, expiresAt)).toBe(false);
    expect(send.mock.calls[3]?.[0].input).toMatchObject({
      ConditionExpression: expect.stringContaining("ingestLeaseUntil <= :now"),
      ExpressionAttributeValues: { ":uploaded": timestamp, ":token": "token", ":now": timestamp, ":until": expiresAt },
    });
    expect(await repository.updateProjectBom("p1", timestamp, 3, "token")).toBe(true);
    expect(send.mock.calls[4]?.[0].input).toMatchObject({
      ConditionExpression: "ingestLeaseToken = :token",
      ExpressionAttributeValues: { ":at": timestamp, ":count": 3, ":token": "token" },
    });
    await repository.releaseIngestLease("p1", "token");
    expect(send.mock.calls[5]?.[0].input).toMatchObject({
      ConditionExpression: "ingestLeaseToken = :token",
      UpdateExpression: "REMOVE ingestLeaseToken, ingestLeaseUntil",
    });
  });

  it("queries GSI1 and round-trips the DynamoDB pagination key while rejecting malformed or foreign tokens", async () => {
    const { send, repository } = setup();
    const key = { PK: "PROJECT#p1", SK: "META", GSI1PK: "PROJECTS", GSI1SK: "p1#" };
    send.mockResolvedValueOnce({ Items: [{ ...project(), ...key }], LastEvaluatedKey: key });
    const page = await repository.listProjects({ limit: 1 });
    expect(page).toEqual({ items: [project()], nextToken: Buffer.from(JSON.stringify(key)).toString("base64url") });
    expect(send.mock.calls[0]?.[0]).toBeInstanceOf(QueryCommand);
    expect(send.mock.calls[0]?.[0].input).toMatchObject({
      TableName: "Tracker", IndexName: "GSI1", KeyConditionExpression: "GSI1PK = :partition",
      ExpressionAttributeValues: { ":partition": "PROJECTS" }, Limit: 1,
    });
    send.mockResolvedValueOnce({ LastEvaluatedKey: {} });
    expect(await repository.listProjects({ nextToken: page.nextToken })).toEqual({ items: [] });
    expect(send.mock.calls[1]?.[0].input).toMatchObject({ ExclusiveStartKey: key, Limit: 50 });

    await expect(repository.listProjects({ nextToken: "!" })).rejects.toBeInstanceOf(InvalidPageToken);
    await expect(repository.listComponents("p1", { nextToken: page.nextToken })).rejects.toBeInstanceOf(InvalidPageToken);
    await expect(repository.listApiKeys({ nextToken: page.nextToken })).rejects.toBeInstanceOf(InvalidPageToken);
    expect(send).toHaveBeenCalledTimes(2);
  });

  it("retries a conflicting transaction and recognizes a duplicate after the other write commits", async () => {
    const { send, sleep, repository } = setup();
    send.mockRejectedValueOnce(Object.assign(new Error("Transaction canceled"), {
      name: "TransactionCanceledException", CancellationReasons: [{ Code: "TransactionConflict" }, { Code: "None" }],
    })).mockRejectedValueOnce(canceled);

    expect(await repository.createProject(project())).toBe(false);
    expect(send).toHaveBeenCalledTimes(2);
    expect(sleep).toHaveBeenCalledExactlyOnceWith(25);
  });

  it("queries project components and fills finding pages past filtered DynamoDB results", async () => {
    const { send, repository } = setup();
    send.mockResolvedValueOnce({ Items: [{ PK: "PROJECT#p1", SK: `COMP#${purl}`, name: "lib", licenses: [], purl }] });
    expect(await repository.listComponents("p1", {})).toEqual({ items: [{ key: purl, name: "lib", licenses: [], purl }] });
    expect(send.mock.calls[0]?.[0].input).toMatchObject({
      ConsistentRead: true, KeyConditionExpression: "PK = :partition AND begins_with(SK, :prefix)",
      ExpressionAttributeValues: { ":partition": "PROJECT#p1", ":prefix": "COMP#" },
    });

    const { projectId, ...attributes } = finding;
    const lastKey = { PK: "PROJECT#p1", SK: `FINDING#${purl}#OSV-0` };
    send.mockResolvedValueOnce({ LastEvaluatedKey: lastKey })
      .mockResolvedValueOnce({ Items: [{ ...findingKey, ...attributes }], LastEvaluatedKey: findingKey });
    expect(await repository.listFindings("p1", "open", { limit: 1 })).toEqual({
      items: [finding], nextToken: Buffer.from(JSON.stringify(findingKey)).toString("base64url"),
    });
    expect(send.mock.calls[1]?.[0].input).toMatchObject({
      ConsistentRead: true, Limit: 1, FilterExpression: "#state = :state",
      ExpressionAttributeValues: { ":partition": "PROJECT#p1", ":prefix": "FINDING#", ":state": "open" },
    });
    expect(send.mock.calls[2]?.[0].input).toMatchObject({ ExclusiveStartKey: lastKey, Limit: 1 });

    await repository.findingsForPurl("p1", purl);
    expect(send.mock.calls[3]?.[0].input).toMatchObject({
      ExpressionAttributeValues: { ":partition": "PROJECT#p1", ":prefix": `FINDING#${purl}#` },
    });
  });

  it("writes components in batches of 25 and retries only unprocessed writes with backoff", async () => {
    const { send, sleep, repository } = setup();
    const noPurl = "NOPURL#tools/local@";
    const names = Array.from({ length: 24 }, (_, index) => `NOPURL#/old-${index}@`);
    const leftover = { DeleteRequest: { Key: { PK: "PROJECT#p1", SK: `COMP#${names[0]}` } } };
    send.mockResolvedValueOnce({ UnprocessedItems: { Tracker: [leftover] } })
      .mockResolvedValueOnce({ UnprocessedItems: { Tracker: [leftover] } });

    await repository.writeComponents("p1", [
      { key: purl, purl, name: "lib", licenses: ["MIT"] },
      { key: noPurl, group: "tools", name: "local", licenses: [] },
    ], names);
    const batches = send.mock.calls.map(([command]) => {
      expect(command).toBeInstanceOf(BatchWriteCommand);
      if (!(command instanceof BatchWriteCommand)) throw new Error("Expected a batch write");
      return command.input.RequestItems?.Tracker;
    });
    expect(batches.map((batch) => batch?.length)).toEqual([25, 1, 1, 1]);
    expect(batches[0]?.[0]?.PutRequest?.Item).toEqual({
      PK: "PROJECT#p1", SK: `COMP#${purl}`, GSI1PK: `PURL#${purl}`, GSI1SK: "PROJECT#p1",
      purl, name: "lib", licenses: ["MIT"],
    });
    expect(batches[0]?.[1]?.PutRequest?.Item).toEqual({
      PK: "PROJECT#p1", SK: `COMP#${noPurl}`, group: "tools", name: "local", licenses: [],
    });
    expect(batches[1]).toEqual([leftover]);
    expect(batches[2]).toEqual([leftover]);
    expect(sleep.mock.calls).toEqual([[25], [50]]);
  });

  it("uses reverse indexes for purls and vulnerabilities and guards finding transitions", async () => {
    const { send, repository } = setup();
    send.mockResolvedValueOnce({ Items: [{ PK: "PROJECT#p1" }, { PK: "PROJECT#p2" }] })
      .mockResolvedValueOnce({ Items: [
        { PK: "PROJECT#p1", state: "open" }, { PK: "PROJECT#p2", state: "resolved" }, { PK: "PROJECT#p3", state: "suppressed" },
      ] });
    expect(await repository.projectsForPurl(purl)).toEqual(["p1", "p2"]);
    expect(await repository.projectsForVulnerability("OSV-1")).toEqual(["p1", "p3"]);
    expect(send.mock.calls[0]?.[0].input).toMatchObject({
      IndexName: "GSI1", ExpressionAttributeValues: { ":partition": `PURL#${purl}` },
    });
    expect(send.mock.calls[1]?.[0].input).toMatchObject({
      IndexName: "GSI1", ExpressionAttributeValues: { ":partition": "VULN#OSV-1" },
    });
    expect(await repository.openFinding(finding, undefined)).toBe(true);
    expect(send.mock.calls[2]?.[0]).toBeInstanceOf(TransactWriteCommand);
    expect(send.mock.calls[2]?.[0].input).toMatchObject({ TransactItems: [
      { ConditionCheck: { Key: { PK: "PROJECT#p1", SK: `COMP#${purl}` }, ConditionExpression: "attribute_exists(PK)" } },
      { Put: {
        Item: { ...findingKey, GSI1PK: "VULN#OSV-1", GSI1SK: "PROJECT#p1", pendingNotification: "pending-1" },
        ConditionExpression: "attribute_not_exists(PK)",
      } },
      { Update: { Key: { PK: "PROJECT#p1", SK: "META" }, ExpressionAttributeValues: { ":delta": 1 } } },
    ] });
    expect(await repository.openFinding(finding, { ...finding, state: "resolved" })).toBe(true);
    const reopened = send.mock.calls[3]?.[0];
    if (!(reopened instanceof TransactWriteCommand)) throw new Error("Expected a transaction");
    expect(reopened.input.TransactItems?.[1]?.Put).toMatchObject({
      ConditionExpression: "#state = :resolved", ExpressionAttributeValues: { ":resolved": "resolved" },
    });
    expect(await repository.setFindingState(finding, "resolved", timestamp)).toBe(true);
    expect(send.mock.calls[4]?.[0].input).toMatchObject({ TransactItems: [
      { Update: {
        Key: findingKey, ConditionExpression: "#state = :previous",
        ExpressionAttributeValues: { ":previous": "open", ":state": "resolved", ":at": timestamp },
      } },
      { Update: { ExpressionAttributeValues: { ":delta": -1 } } },
    ] });
    await repository.clearFindingNotification(finding, "pending-1");
    expect(send.mock.calls[5]?.[0].input).toMatchObject({
      Key: findingKey, ConditionExpression: "pendingNotification = :pending", UpdateExpression: "REMOVE pendingNotification",
    });
  });

  it("keeps package timestamps on ingest and uses the checked time in the rescan index", async () => {
    const { send, repository } = setup();
    send.mockRejectedValueOnce(conditional);
    await repository.ensurePackage(purl);
    expect(send.mock.calls[0]?.[0]).toBeInstanceOf(PutCommand);
    expect(send.mock.calls[0]?.[0].input).toEqual({
      TableName: "Tracker", Item: { PK: `PURL#${purl}`, SK: "META", GSI1PK: "PURLS", GSI1SK: "0", purl },
      ConditionExpression: "attribute_not_exists(PK)",
    });
    await repository.markPackageChecked(purl, timestamp);
    expect(send.mock.calls[1]?.[0]).toBeInstanceOf(UpdateCommand);
    expect(send.mock.calls[1]?.[0].input).toMatchObject({
      Key: { PK: `PURL#${purl}`, SK: "META" },
      ConditionExpression: "attribute_not_exists(lastCheckedAt) OR lastCheckedAt < :at",
      UpdateExpression: expect.stringContaining("lastCheckedAt = :at, GSI1SK = :at"),
      ExpressionAttributeValues: { ":purl": purl, ":packages": "PURLS", ":at": timestamp },
    });
    await repository.listPackages(timestamp, {});
    expect(send.mock.calls[2]?.[0].input).toMatchObject({
      IndexName: "GSI1", KeyConditionExpression: "GSI1PK = :partition AND GSI1SK < :before",
      ExpressionAttributeValues: { ":partition": "PURLS", ":before": timestamp },
    });
  });

  it("caches OSV data and persists API keys by hash without returning it from lists", async () => {
    const { send, repository } = setup();
    const vulnerability = {
      id: "OSV-1", modified: timestamp, aliases: [], severity: "HIGH", cvssVectors: [], references: [], fetchedAt: timestamp,
    } as const;
    await repository.cacheVulnerability({ ...vulnerability, aliases: [], cvssVectors: [], references: [] });
    expect(send.mock.calls[0]?.[0].input).toMatchObject({
      Item: { PK: "VULN#OSV-1", SK: "META", ...vulnerability },
      ConditionExpression: "attribute_not_exists(PK) OR #modified < :modified",
    });
    const key = { keyId: "key-id", name: "ci", createdAt: timestamp, prefix: "sbt_test" };
    const dbKey = { PK: "APIKEY#hash", SK: "META", GSI1PK: "APIKEYS", GSI1SK: timestamp };
    await repository.createApiKey("hash", key);
    expect(send.mock.calls[1]?.[0].input).toEqual({
      TableName: "Tracker", Item: { ...key, ...dbKey }, ConditionExpression: "attribute_not_exists(PK)",
    });
    send.mockResolvedValueOnce({ Items: [{ ...dbKey, ...key }] });
    expect(await repository.listApiKeys({})).toEqual({ items: [key] });
    expect(send.mock.calls[2]?.[0].input).toMatchObject({
      IndexName: "GSI1", ExpressionAttributeValues: { ":partition": "APIKEYS" },
    });
    send.mockResolvedValueOnce({ Items: [{ ...dbKey, ...key }] });
    expect(await repository.deleteApiKey(key.keyId)).toBe(true);
    expect(send.mock.calls[4]?.[0]).toBeInstanceOf(DeleteCommand);
    expect(send.mock.calls[4]?.[0].input).toMatchObject({
      Key: { PK: dbKey.PK, SK: "META" }, ConditionExpression: "keyId = :keyId",
      ExpressionAttributeValues: { ":keyId": key.keyId },
    });
  });
});
