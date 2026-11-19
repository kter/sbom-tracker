import { createHash } from "node:crypto";
import { setTimeout as delay } from "node:timers/promises";
import { DynamoDBClient } from "@aws-sdk/client-dynamodb";
import {
  BatchWriteCommand, DeleteCommand, DynamoDBDocumentClient, GetCommand,
  PutCommand, QueryCommand, TransactWriteCommand, UpdateCommand,
} from "@aws-sdk/lib-dynamodb";
import type {
  BatchWriteCommandInput, BatchWriteCommandOutput, GetCommandOutput, QueryCommandInput,
  QueryCommandOutput, TransactWriteCommandInput,
} from "@aws-sdk/lib-dynamodb";
import type { FindingKey } from "@sbom-tracker/core";
import { allItems, InvalidPageToken } from "../repository.js";
import type {
  ApiKey, Finding, FindingState, Page, PageOptions, Project, ProjectComponent,
  TrackedPackage, TrackerRepository, Vulnerability,
} from "../repository.js";

type Command = BatchWriteCommand | DeleteCommand | GetCommand | PutCommand |
  QueryCommand | TransactWriteCommand | UpdateCommand;
type Result = Pick<GetCommandOutput, "Item"> &
  Pick<QueryCommandOutput, "Items" | "LastEvaluatedKey"> &
  Pick<BatchWriteCommandOutput, "UnprocessedItems">;
export type DynamoSend = (command: Command) => Promise<Result>;

type Item = NonNullable<GetCommandOutput["Item"]>;
type Writes = NonNullable<BatchWriteCommandInput["RequestItems"]>[string];
type Transaction = NonNullable<TransactWriteCommandInput["TransactItems"]>;

const projectPk = (id: string) => `PROJECT#${id}`;
const purlPk = (purl: string) => `PURL#${purl}`;
const vulnPk = (id: string) => `VULN#${id}`;
const apiKeyPk = (hash: string) => `APIKEY#${hash}`;
const meta = (PK: string) => ({ PK, SK: "META" });
const componentKey = (projectId: string, key: string) => ({ PK: projectPk(projectId), SK: `COMP#${key}` });
const findingPrefix = (purl: string) => `FINDING#${purl}#`;
const findingKey = (projectId: string, { purl, vulnId }: FindingKey) => ({
  PK: projectPk(projectId), SK: findingPrefix(purl) + vulnId,
});

function record<T>({ PK, SK, GSI1PK, GSI1SK, ...attributes }: Item): T {
  return attributes as T;
}

function projectRecord({ ingestLeaseToken, ingestLeaseUntil, ...item }: Item): Project {
  return record<Project>(item);
}

function findingRecord(item: Item): Finding {
  return { ...record<Omit<Finding, "projectId">>(item), projectId: String(item.PK).slice("PROJECT#".length) };
}

interface Query {
  partition: string;
  index?: boolean;
  prefix?: string;
  before?: string;
  state?: FindingState;
}

function decodeToken(token: string, { partition, index, prefix, before }: Query): Item {
  const bytes = Buffer.from(token, "base64url");
  if (bytes.toString("base64url") !== token) throw new InvalidPageToken();
  let key: Item;
  try {
    key = JSON.parse(bytes.toString("utf8"));
  } catch {
    throw new InvalidPageToken();
  }
  const names = index ? ["PK", "SK", "GSI1PK", "GSI1SK"] : ["PK", "SK"];
  if (!key || Object.keys(key).length !== names.length ||
      !names.every((name) => typeof key[name] === "string" && key[name].length > 0) ||
      Buffer.byteLength(key.PK) > 2048 || Buffer.byteLength(key.SK) > 1024 ||
      (index && (Buffer.byteLength(key.GSI1PK) > 2048 || Buffer.byteLength(key.GSI1SK) > 1024)) ||
      (index ? key.GSI1PK : key.PK) !== partition ||
      (prefix !== undefined && !key.SK.startsWith(prefix)) ||
      (before !== undefined && key.GSI1SK >= before)) {
    throw new InvalidPageToken();
  }
  return key;
}

function cancellationCodes(error: unknown): string[] {
  if (!(error instanceof Error) || error.name !== "TransactionCanceledException" ||
      !("CancellationReasons" in error)) return [];
  const reasons = error.CancellationReasons as { Code?: string }[] | undefined;
  return reasons?.flatMap(({ Code }) => Code && Code !== "None" ? [Code] : []) ?? [];
}

export function createDynamoRepository(
  tableName: string,
  send: DynamoSend = documentSend(),
  sleep: (ms: number) => Promise<unknown> = delay,
): TrackerRepository {
  async function get(key: Item) {
    return (await send(new GetCommand({ TableName: tableName, Key: key, ConsistentRead: true }))).Item;
  }

  async function queryPage(query: Query, { limit = 50, nextToken }: PageOptions): Promise<Page<Item>> {
    const { partition, index, prefix, before, state } = query;
    const partitionKey = index ? "GSI1PK" : "PK";
    const input: QueryCommandInput = {
      TableName: tableName,
      IndexName: index ? "GSI1" : undefined,
      ConsistentRead: index ? undefined : true,
      KeyConditionExpression: `${partitionKey} = :partition`,
      ExpressionAttributeValues: { ":partition": partition },
    };
    const values = input.ExpressionAttributeValues!;
    if (prefix !== undefined) {
      input.KeyConditionExpression += " AND begins_with(SK, :prefix)";
      values[":prefix"] = prefix;
    }
    if (before !== undefined) {
      input.KeyConditionExpression += " AND GSI1SK < :before";
      values[":before"] = before;
    }
    if (state !== undefined) {
      input.FilterExpression = "#state = :state";
      input.ExpressionAttributeNames = { "#state": "state" };
      values[":state"] = state;
    }

    let startKey = nextToken === undefined ? undefined : decodeToken(nextToken, query);
    const items: Item[] = [];
    do {
      const result = await send(new QueryCommand({
        ...input, ExclusiveStartKey: startKey, Limit: limit - items.length,
      }));
      items.push(...(result.Items ?? []));
      const key = result.LastEvaluatedKey;
      startKey = key && Object.keys(key).length ? key : undefined;
    } while (startKey && state !== undefined && items.length < limit);

    return startKey
      ? { items, nextToken: Buffer.from(JSON.stringify(startKey)).toString("base64url") }
      : { items };
  }

  async function mappedPage<T>(query: Query, options: PageOptions, map: (item: Item) => T): Promise<Page<T>> {
    const page = await queryPage(query, options);
    return { ...page, items: page.items.map(map) };
  }

  async function writeIf(command: DeleteCommand | PutCommand | TransactWriteCommand | UpdateCommand) {
    for (let retry = 0; ; retry++) {
      try {
        await send(command);
        return true;
      } catch (error) {
        if (error instanceof Error && error.name === "ConditionalCheckFailedException") return false;
        const codes = cancellationCodes(error);
        if (codes.length && codes.every((code) => code === "ConditionalCheckFailed")) return false;
        if (retry === 3 || !codes.length || !codes.every((code) => code === "TransactionConflict")) throw error;
        await sleep(25 * 2 ** retry);
      }
    }
  }

  async function batchWrite(writes: Writes) {
    for (let offset = 0; offset < writes.length; offset += 25) {
      let pending = writes.slice(offset, offset + 25);
      for (let attempt = 0; pending.length > 0; attempt++) {
        const { UnprocessedItems } = await send(new BatchWriteCommand({
          RequestItems: { [tableName]: pending },
        }));
        pending = UnprocessedItems?.[tableName] ?? [];
        if (!pending.length) break;
        if (attempt === 5) throw new Error("DynamoDB did not process all component writes");
        await sleep(25 * 2 ** attempt);
      }
    }
  }

  function findingCountUpdate(projectId: string, delta: number): Transaction[number] {
    return { Update: {
      TableName: tableName, Key: meta(projectPk(projectId)),
      ConditionExpression: "attribute_exists(PK)",
      UpdateExpression: "ADD openFindingCount :delta",
      ExpressionAttributeValues: { ":delta": delta },
    } };
  }

  return {
    async getProject(id) {
      const item = await get(meta(projectPk(id)));
      return item && projectRecord(item);
    },
    listProjects: (page) => mappedPage({ partition: "PROJECTS", index: true }, page, projectRecord),
    createProject(project) {
      const uniqueId = createHash("sha256").update(JSON.stringify([project.name, project.version])).digest("hex");
      // A GSI query cannot enforce uniqueness across concurrent creates.
      return writeIf(new TransactWriteCommand({ TransactItems: [
        { Put: {
          TableName: tableName, Item: meta(`PROJECTNAME#${uniqueId}`),
          ConditionExpression: "attribute_not_exists(PK)",
        } },
        { Put: {
          TableName: tableName,
          Item: { ...project, ...meta(projectPk(project.id)), GSI1PK: "PROJECTS", GSI1SK: `${project.name}#${project.version}` },
          ConditionExpression: "attribute_not_exists(PK)",
        } },
      ] }));
    },
    acquireIngestLease(id, uploadedAt, token, now, expiresAt) {
      return writeIf(new UpdateCommand({
        TableName: tableName, Key: meta(projectPk(id)),
        ConditionExpression: "attribute_exists(PK) AND (attribute_not_exists(lastBomAt) OR lastBomAt <= :uploaded)" +
          " AND (attribute_not_exists(ingestLeaseUntil) OR ingestLeaseUntil <= :now OR ingestLeaseToken = :token)",
        UpdateExpression: "SET ingestLeaseToken = :token, ingestLeaseUntil = :until",
        ExpressionAttributeValues: { ":uploaded": uploadedAt, ":token": token, ":now": now, ":until": expiresAt },
      }));
    },
    updateProjectBom(id, lastBomAt, componentCount, token) {
      return writeIf(new UpdateCommand({
        TableName: tableName, Key: meta(projectPk(id)),
        ConditionExpression: "ingestLeaseToken = :token",
        UpdateExpression: "SET lastBomAt = :at, componentCount = :count",
        ExpressionAttributeValues: { ":at": lastBomAt, ":count": componentCount, ":token": token },
      }));
    },
    async releaseIngestLease(id, token) {
      await writeIf(new UpdateCommand({
        TableName: tableName, Key: meta(projectPk(id)),
        ConditionExpression: "ingestLeaseToken = :token",
        UpdateExpression: "REMOVE ingestLeaseToken, ingestLeaseUntil",
        ExpressionAttributeValues: { ":token": token },
      }));
    },

    listComponents: (id, page) => mappedPage(
      { partition: projectPk(id), prefix: "COMP#" }, page,
      (item) => ({ ...record<Omit<ProjectComponent, "key">>(item), key: String(item.SK).slice("COMP#".length) }),
    ),
    writeComponents(id, upserts, deletes) {
      return batchWrite([
        ...upserts.map(({ key, ...component }) => ({ PutRequest: { Item: {
          ...component, ...componentKey(id, key),
          ...(component.purl ? { GSI1PK: purlPk(component.purl), GSI1SK: projectPk(id) } : {}),
        } } })),
        ...deletes.map((key) => ({ DeleteRequest: { Key: componentKey(id, key) } })),
      ]);
    },
    async projectsForPurl(purl) {
      const ids = new Set<string>();
      const query = { partition: purlPk(purl), index: true };
      for await (const item of allItems((page) => queryPage(query, page))) {
        ids.add(String(item.PK).slice("PROJECT#".length));
      }
      return [...ids];
    },

    async getFinding(projectId, key) {
      const item = await get(findingKey(projectId, key));
      return item && findingRecord(item);
    },
    listFindings: (id, state, page) => mappedPage(
      { partition: projectPk(id), prefix: "FINDING#", state: state === "all" ? undefined : state },
      page, findingRecord,
    ),
    async findingsForPurl(id, purl) {
      const findings: Finding[] = [];
      const query = { partition: projectPk(id), prefix: findingPrefix(purl) };
      for await (const finding of allItems((page) => mappedPage(query, page, findingRecord))) findings.push(finding);
      return findings;
    },
    async projectsForVulnerability(id) {
      const ids = new Set<string>();
      const query = { partition: vulnPk(id), index: true };
      for await (const item of allItems((page) => queryPage(query, page))) {
        if (item.state !== "resolved") ids.add(String(item.PK).slice("PROJECT#".length));
      }
      return [...ids];
    },
    openFinding({ projectId, ...finding }, previous) {
      return writeIf(new TransactWriteCommand({ TransactItems: [
        // The eventually consistent PURL index can still return a deleted component.
        { ConditionCheck: {
          TableName: tableName, Key: componentKey(projectId, finding.purl),
          ConditionExpression: "attribute_exists(PK)",
        } },
        { Put: {
          TableName: tableName,
          Item: { ...finding, ...findingKey(projectId, finding), GSI1PK: vulnPk(finding.vulnId), GSI1SK: projectPk(projectId) },
          ConditionExpression: previous ? "#state = :resolved" : "attribute_not_exists(PK)",
          ExpressionAttributeNames: previous ? { "#state": "state" } : undefined,
          ExpressionAttributeValues: previous ? { ":resolved": "resolved" } : undefined,
        } },
        findingCountUpdate(projectId, 1),
      ] }));
    },
    setFindingState(finding, state, updatedAt) {
      if (state === finding.state) return Promise.resolve(true);
      const update = {
        TableName: tableName, Key: findingKey(finding.projectId, finding),
        ConditionExpression: "#state = :previous",
        UpdateExpression: "SET #state = :state, updatedAt = :at",
        ExpressionAttributeNames: { "#state": "state" },
        ExpressionAttributeValues: { ":previous": finding.state, ":state": state, ":at": updatedAt },
      };
      const delta = Number(state === "open") - Number(finding.state === "open");
      if (delta === 0) return writeIf(new UpdateCommand(update));
      return writeIf(new TransactWriteCommand({
        TransactItems: [{ Update: update }, findingCountUpdate(finding.projectId, delta)],
      }));
    },
    async clearFindingNotification(finding, pendingNotification) {
      await writeIf(new UpdateCommand({
        TableName: tableName, Key: findingKey(finding.projectId, finding),
        ConditionExpression: "pendingNotification = :pending",
        UpdateExpression: "REMOVE pendingNotification",
        ExpressionAttributeValues: { ":pending": pendingNotification },
      }));
    },

    async ensurePackage(purl) {
      await writeIf(new PutCommand({
        TableName: tableName, Item: { ...meta(purlPk(purl)), purl, GSI1PK: "PURLS", GSI1SK: "0" },
        ConditionExpression: "attribute_not_exists(PK)",
      }));
    },
    async markPackageChecked(purl, checkedAt) {
      await writeIf(new UpdateCommand({
        TableName: tableName, Key: meta(purlPk(purl)),
        ConditionExpression: "attribute_not_exists(lastCheckedAt) OR lastCheckedAt < :at",
        UpdateExpression: "SET purl = :purl, GSI1PK = :packages, lastCheckedAt = :at, GSI1SK = :at",
        ExpressionAttributeValues: { ":purl": purl, ":packages": "PURLS", ":at": checkedAt },
      }));
    },
    listPackages: (before, page) => mappedPage({ partition: "PURLS", index: true, before }, page, record<TrackedPackage>),

    async getVulnerability(id) {
      const item = await get(meta(vulnPk(id)));
      return item && record<Vulnerability>(item);
    },
    async cacheVulnerability(vulnerability) {
      await writeIf(new PutCommand({
        TableName: tableName, Item: { ...vulnerability, ...meta(vulnPk(vulnerability.id)) },
        ConditionExpression: "attribute_not_exists(PK) OR #modified < :modified",
        ExpressionAttributeNames: { "#modified": "modified" },
        ExpressionAttributeValues: { ":modified": vulnerability.modified },
      }));
    },

    async getApiKey(hash) {
      const item = await get(meta(apiKeyPk(hash)));
      return item && record<ApiKey>(item);
    },
    async createApiKey(hash, key) {
      await send(new PutCommand({
        TableName: tableName, Item: { ...meta(apiKeyPk(hash)), ...key, GSI1PK: "APIKEYS", GSI1SK: key.createdAt },
        ConditionExpression: "attribute_not_exists(PK)",
      }));
    },
    listApiKeys: (page) => mappedPage({ partition: "APIKEYS", index: true }, page, record<ApiKey>),
    async deleteApiKey(keyId) {
      const query = { partition: "APIKEYS", index: true };
      for await (const item of allItems((page) => queryPage(query, page))) {
        if (item.keyId !== keyId) continue;
        return writeIf(new DeleteCommand({
          TableName: tableName, Key: { PK: item.PK, SK: item.SK },
          ConditionExpression: "keyId = :keyId",
          ExpressionAttributeValues: { ":keyId": keyId },
        }));
      }
      return false;
    },
  };
}

function documentSend(): DynamoSend {
  const client = DynamoDBDocumentClient.from(new DynamoDBClient({}), {
    marshallOptions: { removeUndefinedValues: true },
  });
  return client.send.bind(client);
}
