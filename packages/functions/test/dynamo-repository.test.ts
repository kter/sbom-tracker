import { createHash } from "node:crypto";
import { BatchWriteCommand, DeleteCommand, GetCommand, PutCommand, QueryCommand, TransactWriteCommand, UpdateCommand } from "@aws-sdk/lib-dynamodb";
import { DEFAULT_ANALYSIS, SCORING_VERSION } from "@sbom-tracker/core";
import { describe, expect, it, vi } from "vitest";
import { createDynamoRepository } from "../src/adapters/dynamo-repository.js";
import type { DynamoSend } from "../src/adapters/dynamo-repository.js";
import { BadRequest, Conflict, NotFound } from "../src/errors.js";
import { InvalidPageToken } from "../src/repository.js";
import type { Finding, Vulnerability } from "../src/repository.js";
import { project, timestamp } from "./fakes.js";

const purl = "pkg:npm/%40scope/lib@1";
const finding: Finding = {
  projectId: "p1", purl, vulnId: "OSV-1", state: "open", severity: "HIGH", firstSeenAt: timestamp,
  aliases: [], updatedAt: timestamp, pendingNotification: "pending-1", analysis: DEFAULT_ANALYSIS,
};
const findingKey = { PK: "PROJECT#p1", SK: `FINDING#${purl}#OSV-1` };
const conditional = Object.assign(new Error("Condition failed"), { name: "ConditionalCheckFailedException" });
const canceled = Object.assign(new Error("Transaction canceled"), {
  name: "TransactionCanceledException", CancellationReasons: [{ Code: "ConditionalCheckFailed" }, { Code: "None" }],
});
const projectKey = { PK: "PROJECT#p1", SK: "META" };
const projectItem = { ...project(), ...projectKey };
const guardKey = (name: string, version: string) => ({
  PK: `PROJECTNAME#${createHash("sha256").update(JSON.stringify([name, version])).digest("hex")}`, SK: "META",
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

  it("updates project metadata and moves the name guard atomically, recognizing the conflicting action", async () => {
    const { send, repository } = setup();
    const update = { name: "another", version: "2" };
    expect(await repository.updateProject(project(), update)).toBe(true);
    const [command] = send.mock.calls[0]!;
    expect(command).toBeInstanceOf(TransactWriteCommand);
    expect(command.input).toEqual({ TransactItems: [
      { Update: {
        TableName: "Tracker", Key: projectKey,
        ConditionExpression: "attribute_exists(PK) AND #name = :oldName AND #version = :oldVersion",
        UpdateExpression: "SET #name = :name, #version = :version, GSI1SK = :sortKey",
        ExpressionAttributeNames: { "#name": "name", "#version": "version" },
        ExpressionAttributeValues: {
          ":oldName": "p1", ":oldVersion": "", ":name": "another", ":version": "2", ":sortKey": "another#2",
        },
      } },
      { Delete: { TableName: "Tracker", Key: guardKey("p1", "") } },
      { Put: {
        TableName: "Tracker", Item: guardKey("another", "2"), ConditionExpression: "attribute_not_exists(PK)",
      } },
    ] });

    send.mockRejectedValueOnce(Object.assign(new Error("Transaction canceled"), {
      name: "TransactionCanceledException",
      CancellationReasons: [{ Code: "None" }, { Code: "None" }, { Code: "ConditionalCheckFailed" }],
    })).mockRejectedValueOnce(canceled);
    await expect(repository.updateProject(project(), update)).rejects.toBeInstanceOf(Conflict);
    expect(await repository.updateProject(project(), update)).toBe(false);
    expect(send).toHaveBeenCalledTimes(3);
  });

  it("deletes META and the name guard before cleaning all partition pages in batches with retries", async () => {
    const { send, sleep, repository } = setup();
    const componentKeys = Array.from({ length: 26 }, (_, index) => ({ PK: projectKey.PK, SK: `COMP#lib${index}` }));
    const auditKey = { PK: projectKey.PK, SK: `AUDIT#${purl}#OSV-1#${timestamp}#suffix` };
    const remainingKeys = [findingKey, auditKey];
    const toDelete = (Key: typeof projectKey) => ({ DeleteRequest: { Key } });
    const unprocessed = toDelete(componentKeys[2]!);
    const lastKey = componentKeys.at(-1)!;
    send.mockResolvedValueOnce({ Item: { ...projectItem, ingestLeaseUntil: timestamp } })
      .mockResolvedValueOnce({})
      .mockResolvedValueOnce({ Items: componentKeys, LastEvaluatedKey: lastKey })
      .mockResolvedValueOnce({ UnprocessedItems: { Tracker: [unprocessed] } })
      .mockResolvedValueOnce({})
      .mockResolvedValueOnce({})
      .mockResolvedValueOnce({ Items: remainingKeys });

    await expect(repository.deleteProject("p1", timestamp)).resolves.toBeUndefined();
    expect(send.mock.calls.map(([command]) => command.constructor)).toEqual([
      GetCommand, TransactWriteCommand, QueryCommand, BatchWriteCommand, BatchWriteCommand,
      BatchWriteCommand, QueryCommand, BatchWriteCommand,
    ]);
    expect(send.mock.calls[0]?.[0].input).toEqual({ TableName: "Tracker", Key: projectKey, ConsistentRead: true });
    expect(send.mock.calls[1]?.[0].input).toEqual({ TransactItems: [
      { Delete: {
        TableName: "Tracker", Key: projectKey,
        ConditionExpression: "attribute_exists(PK) AND #name = :oldName AND #version = :oldVersion AND " +
          "(attribute_not_exists(ingestLeaseUntil) OR ingestLeaseUntil <= :now)",
        ExpressionAttributeNames: { "#name": "name", "#version": "version" },
        ExpressionAttributeValues: { ":oldName": "p1", ":oldVersion": "", ":now": timestamp },
      } },
      { Delete: { TableName: "Tracker", Key: guardKey("p1", "") } },
    ] });
    expect(send.mock.calls[2]?.[0].input).toMatchObject({
      ConsistentRead: true, KeyConditionExpression: "PK = :partition", ProjectionExpression: "PK, SK",
      ExpressionAttributeValues: { ":partition": "PROJECT#p1" },
    });
    expect(send.mock.calls[6]?.[0].input).toMatchObject({ ExclusiveStartKey: lastKey });
    for (const [index, writes] of [
      [3, componentKeys.slice(0, 25).map(toDelete)], [4, [unprocessed]],
      [5, [toDelete(lastKey)]], [7, remainingKeys.map(toDelete)],
    ] as const) {
      expect(send.mock.calls[index]?.[0].input).toEqual({ RequestItems: { Tracker: writes } });
    }
    expect(sleep).toHaveBeenCalledExactlyOnceWith(25);
  });

  it("rejects deletion if ingest already holds the lease or acquires it before the write", async () => {
    const { send, repository } = setup();
    const leased = { Item: { ...projectItem, ingestLeaseUntil: "2026-11-19T00:01:00.000Z" } };
    send.mockResolvedValueOnce(leased);
    await expect(repository.deleteProject("p1", timestamp)).rejects.toThrow("retry shortly");
    expect(send).toHaveBeenCalledTimes(1);

    send.mockClear().mockResolvedValueOnce({ Item: projectItem }).mockRejectedValueOnce(canceled).mockResolvedValueOnce(leased);
    await expect(repository.deleteProject("p1", timestamp)).rejects.toBeInstanceOf(Conflict);
    expect(send.mock.calls.map(([command]) => command.constructor)).toEqual([GetCommand, TransactWriteCommand, GetCommand]);
  });

  it("re-reads the name guard when a rename wins the race with deletion", async () => {
    const { send, repository } = setup();
    send.mockResolvedValueOnce({ Item: projectItem }).mockRejectedValueOnce(canceled)
      .mockResolvedValueOnce({ Item: { ...projectItem, name: "renamed" } });

    await repository.deleteProject("p1", timestamp);
    expect(send.mock.calls[3]?.[0].input).toMatchObject({ TransactItems: [
      { Delete: { ExpressionAttributeValues: { ":oldName": "renamed" } } },
      { Delete: { Key: guardKey("renamed", "") } },
    ] });
  });

  it("propagates a batch cleanup failure and removes the remaining items on retry without META", async () => {
    const { send, repository } = setup();
    const keys = Array.from({ length: 25 }, (_, index) => ({ PK: projectKey.PK, SK: `COMP#lib${index}` }));
    const error = new Error("Batch write failed");
    send.mockResolvedValueOnce({ Item: projectItem }).mockResolvedValueOnce({})
      .mockResolvedValueOnce({ Items: [...keys, findingKey] }).mockResolvedValueOnce({}).mockRejectedValueOnce(error);
    await expect(repository.deleteProject("p1", timestamp)).rejects.toBe(error);

    send.mockClear().mockResolvedValueOnce({}).mockResolvedValueOnce({ Items: [findingKey] });
    await expect(repository.deleteProject("p1", timestamp)).resolves.toBeUndefined();
    expect(send.mock.calls.map(([command]) => command.constructor)).toEqual([GetCommand, QueryCommand, BatchWriteCommand]);
    expect(send.mock.calls[2]?.[0].input).toEqual({ RequestItems: { Tracker: [{ DeleteRequest: { Key: findingKey } }] } });
    await expect(repository.deleteProject("p1", timestamp)).rejects.toBeInstanceOf(NotFound);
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

    const { projectId, analysis, ...attributes } = finding;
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

    send.mockResolvedValueOnce({ Items: [{
      ...findingKey, ...attributes, analysisState: "IN_TRIAGE", analysisJustification: "REQUIRES_CONFIGURATION",
      analysisResponse: "UPDATE", analysisDetails: "details", suppressed: true,
    }] });
    expect(await repository.listFindings("p1", "all", {}, "true")).toEqual({
      items: [{ ...finding, analysis: {
        state: "IN_TRIAGE", justification: "REQUIRES_CONFIGURATION", response: "UPDATE", details: "details", suppressed: true,
      } }],
    });
    expect(send.mock.calls[4]?.[0].input).toMatchObject({
      FilterExpression: "suppressed = :suppressed",
      ExpressionAttributeValues: { ":partition": "PROJECT#p1", ":prefix": "FINDING#", ":suppressed": true },
    });
    await repository.listFindings("p1", "resolved", {}, "false");
    expect(send.mock.calls[5]?.[0].input).toMatchObject({
      FilterExpression: "#state = :state AND (attribute_not_exists(suppressed) OR suppressed = :suppressed)",
      ExpressionAttributeValues: { ":state": "resolved", ":suppressed": false },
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
        { PK: "PROJECT#p1", state: "open" }, { PK: "PROJECT#p2", state: "resolved" },
        { PK: "PROJECT#p3", state: "open", suppressed: true },
      ] });
    expect(await repository.projectsForPurl(purl)).toEqual(["p1", "p2"]);
    expect(await repository.projectsForVulnerability("OSV-1")).toEqual(["p1", "p3"]);
    expect(send.mock.calls[0]?.[0].input).toMatchObject({
      IndexName: "GSI1", ExpressionAttributeValues: { ":partition": `PURL#${purl}` },
    });
    expect(send.mock.calls[1]?.[0].input).toMatchObject({
      IndexName: "GSI1", ExpressionAttributeValues: { ":partition": "VULN#OSV-1" },
    });
    expect(await repository.openFinding({ ...finding, fixedVersion: "1.2.6" }, undefined)).toBe(true);
    expect(send.mock.calls[2]?.[0]).toBeInstanceOf(TransactWriteCommand);
    expect(send.mock.calls[2]?.[0].input).toMatchObject({ TransactItems: [
      { ConditionCheck: { Key: { PK: "PROJECT#p1", SK: `COMP#${purl}` }, ConditionExpression: "attribute_exists(PK)" } },
      { Put: {
        Item: { ...findingKey, GSI1PK: "VULN#OSV-1", GSI1SK: "PROJECT#p1", pendingNotification: "pending-1", fixedVersion: "1.2.6" },
        ConditionExpression: "attribute_not_exists(PK)",
      } },
      { Update: { Key: { PK: "PROJECT#p1", SK: "META" }, ExpressionAttributeValues: { ":delta": 1 } } },
      { ConditionCheck: { Key: { PK: "PROJECT#p1", SK: `MERGE#${purl}` }, ConditionExpression: "attribute_not_exists(PK)" } },
    ] });
    const open = { ...finding, summary: "New summary", cvssScore: 7.8, fixedVersion: "1.3.0" };
    expect(await repository.openFinding(open, { ...finding, state: "resolved" })).toBe(true);
    const reopened = send.mock.calls[3]?.[0];
    if (!(reopened instanceof TransactWriteCommand)) throw new Error("Expected a transaction");
    expect(reopened.input.TransactItems?.[1]).toEqual({ Update: {
      TableName: "Tracker", Key: findingKey,
      ConditionExpression: "#state = :resolved AND (attribute_not_exists(suppressed) OR suppressed = :suppressed)",
      UpdateExpression: "SET #state = :open, updatedAt = :at, severity = :severity, #aliases = :aliases, summary = :summary, cvssScore = :cvssScore, fixedVersion = :fixedVersion, pendingNotification = :pendingNotification",
      ExpressionAttributeNames: { "#state": "state", "#aliases": "aliases" },
      ExpressionAttributeValues: {
        ":resolved": "resolved", ":open": "open", ":suppressed": false, ":at": timestamp, ":severity": "HIGH",
        ":summary": "New summary", ":cvssScore": 7.8, ":fixedVersion": "1.3.0", ":pendingNotification": "pending-1", ":aliases": [],
      },
    } });
    expect(reopened.input.TransactItems?.[2]?.Update?.ExpressionAttributeValues).toEqual({ ":delta": 1 });
    expect(await repository.setFindingState(finding, "resolved", timestamp)).toBe(true);
    expect(send.mock.calls[4]?.[0].input).toMatchObject({ TransactItems: [
      { Update: {
        Key: findingKey,
        ConditionExpression: "#state = :previous AND (attribute_not_exists(suppressed) OR suppressed = :suppressed)",
        UpdateExpression: "SET #state = :state, updatedAt = :at",
        ExpressionAttributeValues: { ":previous": "open", ":state": "resolved", ":at": timestamp, ":suppressed": false },
      } },
      { Update: { ExpressionAttributeValues: { ":delta": -1 } } },
    ] });
    await repository.clearFindingNotification(finding, "pending-1");
    expect(send.mock.calls[5]?.[0].input).toMatchObject({
      Key: findingKey, ConditionExpression: "pendingNotification = :pending", UpdateExpression: "REMOVE pendingNotification",
    });
    const suppressed = { ...finding, analysis: { ...finding.analysis, suppressed: true }, pendingNotification: undefined };
    expect(await repository.openFinding(suppressed, { ...suppressed, state: "resolved" })).toBe(true);
    expect(send.mock.calls[6]?.[0].input).toMatchObject({
      TransactItems: [
        { ConditionCheck: { Key: { PK: "PROJECT#p1", SK: `COMP#${purl}` } } },
        { Update: {
          Key: findingKey, ConditionExpression: "#state = :resolved AND suppressed = :suppressed",
          UpdateExpression: "SET #state = :open, updatedAt = :at, severity = :severity, #aliases = :aliases REMOVE summary, cvssScore, fixedVersion, pendingNotification",
        } },
        { ConditionCheck: { Key: { PK: "PROJECT#p1", SK: `MERGE#${purl}` } } },
      ],
    });
    expect(await repository.setFindingState(suppressed, "resolved", timestamp)).toBe(true);
    expect(send.mock.calls[7]?.[0]).toBeInstanceOf(UpdateCommand);
    expect(send.mock.calls[7]?.[0].input).toMatchObject({
      Key: findingKey, ConditionExpression: "#state = :previous AND suppressed = :suppressed",
      UpdateExpression: "SET #state = :state, updatedAt = :at",
    });
  });

  it("writes analysis, ordered audit entries and suppression counts in one guarded transaction", async () => {
    const { send, repository } = setup();
    const analysis = { ...DEFAULT_ANALYSIS, state: "IN_TRIAGE", suppressed: true } as const;
    const audit = { timestamp, commenter: "reviewer@example.test", comments: ["Analysis: NOT_SET → IN_TRIAGE", "Suppressed", "Reviewing"] };
    expect(await repository.writeAnalysis(finding, analysis, audit)).toBe(true);
    const command = send.mock.calls[0]?.[0];
    if (!(command instanceof TransactWriteCommand)) throw new Error("Expected a transaction");
    const actions = command.input.TransactItems!;
    expect(actions).toHaveLength(5);
    expect(actions[0]).toEqual({ Update: {
      TableName: "Tracker", Key: findingKey,
      ConditionExpression: "#state = :state AND updatedAt = :previousAt AND attribute_not_exists(analysisRevision)",
      UpdateExpression: "SET analysisState = :analysisState, analysisJustification = :justification, " +
        "analysisResponse = :response, suppressed = :suppressed, analysisRevision = :at, updatedAt = :at " +
        "REMOVE analysisDetails, pendingNotification",
      ExpressionAttributeNames: { "#state": "state" },
      ExpressionAttributeValues: {
        ":state": "open", ":previousAt": timestamp, ":at": timestamp, ":analysisState": "IN_TRIAGE",
        ":justification": "NOT_SET", ":response": "NOT_SET", ":suppressed": true,
      },
    } });
    const prefix = `AUDIT#${purl}#OSV-1#`;
    const trailItems = actions.slice(1, 4).map(({ Put }, index) => {
      expect(Put?.ConditionExpression).toBe("attribute_not_exists(PK)");
      expect(Put?.Item).toEqual({
        PK: "PROJECT#p1", SK: expect.stringMatching(/#[0-9a-f]{8}$/),
        timestamp, commenter: audit.commenter, comment: audit.comments[index],
      });
      expect(Put?.Item?.SK.slice(0, -8)).toBe(`${prefix}${timestamp}#`);
      return Put!.Item!;
    });
    const sortKeys = trailItems.map(({ SK }) => SK);
    expect(sortKeys).toEqual([...new Set(sortKeys)].sort());
    expect(actions[4]).toMatchObject({ Update: {
      Key: { PK: "PROJECT#p1", SK: "META" }, UpdateExpression: "ADD openFindingCount :delta",
      ExpressionAttributeValues: { ":delta": -1 },
    } });

    const recorded = { ...finding, analysisRevision: timestamp, analysis };
    const next = { ...audit, timestamp: "2026-11-19T00:00:00.001Z", comments: ["Unsuppressed"] };
    expect(await repository.writeAnalysis(recorded, { ...analysis, suppressed: false, details: "Done" }, next)).toBe(true);
    expect(send.mock.calls[1]?.[0].input).toMatchObject({ TransactItems: [
      { Update: {
        ConditionExpression: expect.stringContaining("analysisRevision = :revision"),
        UpdateExpression: expect.stringContaining("analysisDetails = :details"),
        ExpressionAttributeValues: { ":revision": timestamp, ":details": "Done" },
      } },
      { Put: { Item: { comment: "Unsuppressed" } } },
      { Update: { ExpressionAttributeValues: { ":delta": 1 } } },
    ] });
    send.mockRejectedValueOnce(canceled);
    expect(await repository.writeAnalysis({ ...recorded, state: "resolved" }, DEFAULT_ANALYSIS, next)).toBe(false);
    expect(send.mock.calls[2]?.[0].input).toMatchObject({ TransactItems: [
      { Update: { ExpressionAttributeValues: { ":state": "resolved" } } }, { Put: { Item: { comment: "Unsuppressed" } } },
      { ConditionCheck: { Key: projectKey, ConditionExpression: "attribute_exists(PK)" } },
    ] });

    send.mockResolvedValueOnce({ Items: trailItems.slice(0, 1), LastEvaluatedKey: { PK: "PROJECT#p1", SK: sortKeys[0] } })
      .mockResolvedValueOnce({ Items: trailItems.slice(1) });
    expect(await repository.listAuditTrail("p1", finding)).toEqual(audit.comments.map((comment) =>
      ({ timestamp, commenter: audit.commenter, comment })));
    expect(send.mock.calls[3]?.[0].input).toMatchObject({
      ConsistentRead: true, KeyConditionExpression: "PK = :partition AND begins_with(SK, :prefix)",
      ExpressionAttributeValues: { ":partition": "PROJECT#p1", ":prefix": prefix },
    });
  });

  it("deletes a default alias and decrements the count only for an open unsuppressed finding", async () => {
    const { send, repository } = setup();
    const canonical = { ...finding, vulnId: "GHSA-1" };
    expect(await repository.supersedeFinding(finding, canonical, timestamp)).toBe(true);
    expect(send.mock.calls[1]?.[0].input).toMatchObject({ TransactItems: [
      { Delete: {
        Key: findingKey,
        ConditionExpression: "#state = :state AND updatedAt = :previousAt AND attribute_not_exists(analysisRevision)",
      } },
      { ConditionCheck: { Key: { ...findingKey, SK: `FINDING#${purl}#GHSA-1` } } },
      { Update: { Key: projectKey, ExpressionAttributeValues: { ":delta": -1 } } },
      { ConditionCheck: { Key: { ...findingKey, SK: `MERGE#${purl}` } } },
    ] });
    expect(await repository.supersedeFinding({ ...finding, state: "resolved" }, canonical, timestamp)).toBe(true);
    expect(send.mock.calls[3]?.[0].input).toHaveProperty("TransactItems.2.ConditionCheck.Key", projectKey);
    expect(send.mock.calls.every(([command]) => !(command instanceof BatchWriteCommand))).toBe(true);
  });

  it("resumes a committed audit merge with stable copy keys and 25-item batches", async () => {
    const { send, repository } = setup();
    const oldAt = "2026-10-01T00:00:00.000Z";
    const analysis = {
      state: "NOT_AFFECTED", justification: "CODE_NOT_PRESENT", response: "UPDATE", details: "Reviewed", suppressed: true,
    } as const;
    const old = { ...finding, analysis, analysisRevision: oldAt, updatedAt: oldAt };
    const canonical = { ...finding, vulnId: "GHSA-1" };
    const sourceItems = Array.from({ length: 26 }, (_, index) => ({
      PK: findingKey.PK, SK: `AUDIT#${purl}#${old.vulnId}#${oldAt}#${index.toString(16).padStart(8, "0")}`,
      timestamp: oldAt, commenter: "reviewer", comment: `Note ${index}`,
    }));

    let marker: Record<string, unknown> | undefined;
    let batches = 0;
    send.mockImplementation(async (command) => {
      if (command instanceof QueryCommand) return { Items: sourceItems };
      if (command instanceof GetCommand) return { Item: marker };
      if (command instanceof TransactWriteCommand) marker = command.input.TransactItems?.[4]?.Put?.Item;
      if (command instanceof BatchWriteCommand && ++batches === 2) throw new Error("Interrupted");
      return {};
    });

    await expect(repository.supersedeFinding(old, canonical, timestamp)).rejects.toThrow("Interrupted");
    expect(send.mock.calls[1]?.[0].input).toMatchObject({ TransactItems: [
      { Delete: { Key: findingKey, ExpressionAttributeValues: { ":revision": oldAt } } },
      { Update: {
        Key: { ...findingKey, SK: `FINDING#${purl}#GHSA-1` },
        UpdateExpression: expect.stringContaining("REMOVE pendingNotification"),
        ExpressionAttributeValues: {
          ":analysisState": analysis.state, ":justification": analysis.justification, ":response": analysis.response,
          ":details": analysis.details, ":suppressed": true, ":at": timestamp,
        },
      } },
      { Put: { Item: { commenter: "system", comment: "Merged from OSV-1 (alias of GHSA-1)" } } },
      { Update: { Key: projectKey, ExpressionAttributeValues: { ":delta": -1 } } },
      { Put: { Item: { SK: `MERGE#${purl}`, purl, vulnId: old.vulnId, canonicalId: canonical.vulnId } } },
    ] });
    await repository.finishAliasMerges("p1", purl);
    const batchInputs = send.mock.calls.flatMap(([command]) =>
      command instanceof BatchWriteCommand ? [command.input.RequestItems!.Tracker!] : []);
    expect(batchInputs.map((batch) => batch.length)).toEqual([25, 1, 25, 1, 25, 1]);
    expect(batchInputs[2]).toEqual(batchInputs[0]);
    expect(batchInputs[3]).toEqual(batchInputs[1]);
    expect(batchInputs[2]?.[0]?.PutRequest?.Item).toMatchObject({
      SK: expect.stringContaining(`AUDIT#${purl}#GHSA-1#${oldAt}#`),
      timestamp: oldAt, commenter: "reviewer", comment: "Note 0",
    });
    expect(batchInputs.slice(-2).flat()).toEqual(sourceItems.map(({ PK, SK }) => ({ DeleteRequest: { Key: { PK, SK } } })));
    expect(send.mock.calls.at(-1)?.[0]).toBeInstanceOf(DeleteCommand);
    expect(send.mock.calls.at(-1)?.[0].input).toMatchObject({ Key: { ...findingKey, SK: `MERGE#${purl}` } });
    expect(send.mock.calls.filter(([command]) => command instanceof TransactWriteCommand)).toHaveLength(1);
  });

  it("rejects writes whose required audit sort key exceeds DynamoDB's size limit", async () => {
    const { repository, send } = setup();
    const audit = { timestamp, commenter: "reviewer", comments: ["Reviewed"] };
    const auditOverhead = Buffer.byteLength(`AUDIT#${finding.purl}##${timestamp}#00000000`);
    const vulnId = "A".repeat(1024 - auditOverhead);
    expect(await repository.writeAnalysis({ ...finding, vulnId }, DEFAULT_ANALYSIS, audit)).toBe(true);
    expect(() => repository.writeAnalysis({ ...finding, vulnId: vulnId + "A" }, DEFAULT_ANALYSIS, audit))
      .toThrow(BadRequest);
    expect(send).toHaveBeenCalledTimes(1);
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
    const item = { purl, lastCheckedAt: timestamp };
    const key = { PK: `PURL#${purl}`, SK: "META", GSI1PK: "PURLS", GSI1SK: timestamp };
    send.mockResolvedValueOnce({ Items: [{ ...item, ...key }] }).mockResolvedValueOnce({ Item: { ...item, ...key } });
    expect(await repository.listPackages(undefined, {})).toEqual({ items: [item] });
    expect(send.mock.calls[3]?.[0].input).toMatchObject({
      IndexName: "GSI1", KeyConditionExpression: "GSI1PK = :partition", ExpressionAttributeValues: { ":partition": "PURLS" },
    });
    expect(await repository.getPackage(purl)).toEqual(item);
    expect(send.mock.calls[4]?.[0].input).toMatchObject({
      ConsistentRead: true, Key: { PK: key.PK, SK: key.SK },
    });
  });

  it("updates finding details only while the finding is open", async () => {
    const { send, repository } = setup();
    await repository.updateFindingDetails(finding, {
      severity: "MEDIUM", cvssScore: 0, summary: "Example", aliases: ["CVE-1"], fixedVersion: "1.2.6",
    });
    expect(send.mock.calls[0]?.[0]).toBeInstanceOf(UpdateCommand);
    expect(send.mock.calls[0]?.[0].input).toEqual({
      TableName: "Tracker", Key: findingKey, ConditionExpression: "#state = :open",
      UpdateExpression: "SET severity = :severity, #aliases = :aliases, cvssScore = :cvssScore, summary = :summary, fixedVersion = :fixedVersion",
      ExpressionAttributeNames: { "#state": "state", "#aliases": "aliases" },
      ExpressionAttributeValues: {
        ":open": "open", ":severity": "MEDIUM", ":cvssScore": 0, ":summary": "Example", ":aliases": ["CVE-1"], ":fixedVersion": "1.2.6",
      },
    });

    send.mockRejectedValueOnce(conditional);
    await repository.updateFindingDetails(finding, { severity: "UNKNOWN", aliases: [] });
    expect(send.mock.calls[1]?.[0]).toBeInstanceOf(UpdateCommand);
    expect(send.mock.calls[1]?.[0].input).toEqual({
      TableName: "Tracker", Key: findingKey, ConditionExpression: "#state = :open",
      UpdateExpression: "SET severity = :severity, #aliases = :aliases REMOVE cvssScore, summary, fixedVersion",
      ExpressionAttributeNames: { "#state": "state", "#aliases": "aliases" },
      ExpressionAttributeValues: { ":open": "open", ":severity": "UNKNOWN", ":aliases": [] },
    });
    expect(send).toHaveBeenCalledTimes(2);
  });

  it("allows a scoring-version upgrade at the same OSV revision and reads unversioned entries as v1", async () => {
    const { send, repository } = setup();
    const legacy = {
      id: "OSV-1", modified: timestamp, aliases: [], severity: "HIGH", cvssVectors: [], references: [], fetchedAt: timestamp,
    } satisfies Omit<Vulnerability, "scoringVersion">;
    const key = { PK: "VULN#OSV-1", SK: "META", GSI1PK: "VULNS", GSI1SK: `${timestamp}#OSV-1` };
    send.mockResolvedValueOnce({ Item: { ...key, ...legacy } });
    expect(await repository.getVulnerability(legacy.id)).toEqual({ ...legacy, scoringVersion: 1 });

    const affectedRanges: Vulnerability["affectedRanges"] = [
      { purl: "pkg:npm/%40scope/lib", type: "SEMVER", events: [{ introduced: "0" }, { fixed: "1.2.6" }] },
    ];
    const upgraded = {
      ...legacy, cvssScore: 7.9, cvssV3Score: 9.8, cvssV4Score: 7.9, scoringVersion: SCORING_VERSION, affectedRanges,
    };
    expect(await repository.cacheVulnerability(upgraded)).toBe(true);
    expect(send.mock.calls[1]?.[0]).toBeInstanceOf(UpdateCommand);
    expect(send.mock.calls[1]?.[0].input).toMatchObject({
      TableName: "Tracker", Key: { PK: key.PK, SK: key.SK },
      ConditionExpression: "attribute_not_exists(PK) OR #modified < :modified OR " +
        "(#modified = :modified AND (attribute_not_exists(#scoringVersion) OR #scoringVersion < :scoringVersion))",
      ExpressionAttributeNames: { "#modified": "modified", "#scoringVersion": "scoringVersion", "#affectedRanges": "affectedRanges" },
      ExpressionAttributeValues: { ":modified": timestamp, ":scoringVersion": SCORING_VERSION, ":affectedRanges": affectedRanges },
    });
    expect(send.mock.calls[1]?.[0].input).not.toHaveProperty("ExpressionAttributeNames.#canonicalId");
    expect(send.mock.calls[1]?.[0].input).toHaveProperty("UpdateExpression", expect.stringContaining("#affectedRanges = :affectedRanges"));
    await repository.cacheVulnerability({ ...legacy, scoringVersion: 1 });
    expect(send.mock.calls[2]?.[0].input).toMatchObject({
      ConditionExpression: "attribute_not_exists(PK) OR #modified < :modified OR " +
        "(#modified = :modified AND (#scoringVersion < :scoringVersion))",
    });
    send.mockResolvedValueOnce({ Item: { ...key, ...upgraded } });
    expect(await repository.getVulnerability(legacy.id)).toEqual(upgraded);
  });

  it("lists cached vulnerabilities by published time on GSI1 in descending order", async () => {
    const { send, repository } = setup();
    const published = "2026-10-01T00:00:00.000Z";
    const vulnerability = {
      id: "OSV-1", modified: timestamp, published, aliases: [], severity: "HIGH", cvssVectors: [],
      cvssScore: 7.8, references: [], fetchedAt: timestamp, scoringVersion: SCORING_VERSION,
    } as const;
    const value = { ...vulnerability, aliases: [], cvssVectors: [], references: [] };
    const key = { PK: "VULN#OSV-1", SK: "META", GSI1PK: "VULNS", GSI1SK: `${published}#OSV-1` };
    await repository.cacheVulnerability(value);
    expect(send.mock.calls[0]?.[0].input).toMatchObject({
      Key: { PK: key.PK, SK: key.SK },
      ExpressionAttributeValues: { ":GSI1PK": "VULNS", ":GSI1SK": key.GSI1SK, ":published": published },
    });
    send.mockResolvedValueOnce({ Items: [{ ...value, ...key }], LastEvaluatedKey: key });
    const first = await repository.listVulnerabilities({ limit: 1 });
    expect(first.items).toEqual([value]);
    expect(send.mock.calls[1]?.[0].input).toMatchObject({
      IndexName: "GSI1", KeyConditionExpression: "GSI1PK = :partition", ScanIndexForward: false,
      FilterExpression: "attribute_not_exists(canonicalId)",
      ExpressionAttributeValues: { ":partition": "VULNS" }, Limit: 1,
    });
    await repository.listVulnerabilities({ nextToken: first.nextToken });
    expect(send.mock.calls[2]?.[0].input).toMatchObject({ ExclusiveStartKey: key });
    await expect(repository.listPackages(undefined, { nextToken: first.nextToken })).rejects.toBeInstanceOf(InvalidPageToken);
  });

  it("marks a cache item as an alias and continues listing past a filtered alias", async () => {
    const { send, repository } = setup();
    const aliasKey = { PK: "VULN#PYSEC-1", SK: "META" };
    const alias = { id: "PYSEC-1", modified: timestamp, canonicalId: "GHSA-1", aliases: [], scoringVersion: SCORING_VERSION };
    await repository.markVulnerabilityAlias("PYSEC-1", "GHSA-1");
    expect(send.mock.calls[0]?.[0].input).toMatchObject({
      Key: aliasKey, ConditionExpression: "attribute_exists(PK)",
      UpdateExpression: "SET canonicalId = :canonicalId", ExpressionAttributeValues: { ":canonicalId": "GHSA-1" },
    });
    const cursor = { ...aliasKey, GSI1PK: "VULNS", GSI1SK: `${timestamp}#PYSEC-1` };
    send.mockResolvedValueOnce({ Item: { ...aliasKey, ...alias } })
      .mockResolvedValueOnce({ LastEvaluatedKey: cursor })
      .mockResolvedValueOnce({ Items: [{ id: "GHSA-1", aliases: [], groupedAliases: new Set(["PYSEC-1"]) }] });
    expect(await repository.getVulnerability("PYSEC-1")).toEqual(alias);
    expect(await repository.listVulnerabilities({ limit: 1 })).toMatchObject({
      items: [{ id: "GHSA-1", groupedAliases: ["PYSEC-1"] }],
    });
    expect(send.mock.calls[3]?.[0].input).toMatchObject({
      FilterExpression: "attribute_not_exists(canonicalId)", ExclusiveStartKey: cursor,
    });
  });
});
