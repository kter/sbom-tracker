import { createHash, randomBytes } from "node:crypto";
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
import { analysisChangeComments, DEFAULT_ANALYSIS } from "@sbom-tracker/core";
import type { Analysis, FindingKey } from "@sbom-tracker/core";
import { BadRequest, Conflict, NotFound } from "../errors.js";
import { allItems, InvalidPageToken } from "../repository.js";
import type {
  AuditEntry, Finding, FindingState, Page, PageOptions, Project, ProjectComponent,
  SuppressionFilter, TrackedPackage, TrackerRepository, Vulnerability,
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
const meta = (PK: string) => ({ PK, SK: "META" });
const projectNameKey = (name: string, version: string) =>
  meta(`PROJECTNAME#${createHash("sha256").update(JSON.stringify([name, version])).digest("hex")}`);
const currentProjectName = "attribute_exists(PK) AND #name = :oldName AND #version = :oldVersion";
const projectNameAttributes = { "#name": "name", "#version": "version" };
const componentKey = (projectId: string, key: string) => ({ PK: projectPk(projectId), SK: `COMP#${key}` });
const findingPrefix = (purl: string) => `FINDING#${purl}#`;
const findingKey = (projectId: string, { purl, vulnId }: FindingKey) => ({
  PK: projectPk(projectId), SK: findingPrefix(purl) + vulnId,
});
const auditPrefix = ({ purl, vulnId }: FindingKey) => `AUDIT#${purl}#${vulnId}#`;
const mergeKey = (projectId: string, purl: string) => ({ PK: projectPk(projectId), SK: `MERGE#${purl}` });

interface AliasMerge extends FindingKey {
  mergeId: string;
  canonicalId?: string;
}

function record<T>({ PK, SK, GSI1PK, GSI1SK, ...attributes }: Item): T {
  return attributes as T;
}

function projectRecord({ ingestLeaseToken, ingestLeaseUntil, ...item }: Item): Project {
  return record<Project>(item);
}

function vulnerabilityRecord({ groupedAliases, ...item }: Item): Vulnerability {
  const { scoringVersion = 1, ...attributes } = record<Vulnerability>(item);
  return { ...attributes, scoringVersion, ...(groupedAliases ? { groupedAliases: [...groupedAliases] } : {}) };
}

function findingRecord({ aliases = [], analysisState, analysisJustification, analysisResponse, analysisDetails, suppressed, ...item }: Item): Finding {
  return {
    ...record<Omit<Finding, "projectId" | "analysis" | "aliases">>(item),
    aliases,
    projectId: String(item.PK).slice("PROJECT#".length),
    analysis: {
      state: analysisState ?? DEFAULT_ANALYSIS.state,
      justification: analysisJustification ?? DEFAULT_ANALYSIS.justification,
      response: analysisResponse ?? DEFAULT_ANALYSIS.response,
      ...(analysisDetails === undefined ? {} : { details: analysisDetails }),
      suppressed: suppressed ?? DEFAULT_ANALYSIS.suppressed,
    },
  };
}

function suppressionCondition(suppressed: boolean) {
  return suppressed ? "suppressed = :suppressed" : "(attribute_not_exists(suppressed) OR suppressed = :suppressed)";
}

interface Query {
  partition: string;
  index?: boolean;
  keysOnly?: boolean;
  prefix?: string;
  before?: string;
  state?: FindingState;
  suppressed?: SuppressionFilter;
  newestFirst?: boolean;
  canonicalOnly?: boolean;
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

function cancellationReasons(error: unknown) {
  if (!(error instanceof Error) || error.name !== "TransactionCanceledException" ||
      !("CancellationReasons" in error)) return [];
  const reasons = error.CancellationReasons as { Code?: string }[] | undefined;
  return reasons ?? [];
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
    const { partition, index, keysOnly, prefix, before, state, suppressed, newestFirst, canonicalOnly } = query;
    const partitionKey = index ? "GSI1PK" : "PK";
    const input: QueryCommandInput = {
      TableName: tableName,
      IndexName: index ? "GSI1" : undefined,
      ConsistentRead: index ? undefined : true,
      ScanIndexForward: newestFirst ? false : undefined,
      KeyConditionExpression: `${partitionKey} = :partition`,
      ExpressionAttributeValues: { ":partition": partition },
    };
    if (keysOnly) input.ProjectionExpression = "PK, SK";
    const values = input.ExpressionAttributeValues!;
    if (prefix !== undefined) {
      input.KeyConditionExpression += " AND begins_with(SK, :prefix)";
      values[":prefix"] = prefix;
    }
    if (before !== undefined) {
      input.KeyConditionExpression += " AND GSI1SK < :before";
      values[":before"] = before;
    }
    const filters: string[] = [];
    if (state !== undefined) {
      filters.push("#state = :state");
      input.ExpressionAttributeNames = { "#state": "state" };
      values[":state"] = state;
    }
    if (suppressed !== undefined && suppressed !== "all") {
      filters.push(suppressionCondition(suppressed === "true"));
      values[":suppressed"] = suppressed === "true";
    }
    if (canonicalOnly) filters.push("attribute_not_exists(canonicalId)");
    if (filters.length) input.FilterExpression = filters.join(" AND ");

    let startKey = nextToken === undefined ? undefined : decodeToken(nextToken, query);
    const items: Item[] = [];
    do {
      const result = await send(new QueryCommand({
        ...input, ExclusiveStartKey: startKey, Limit: limit - items.length,
      }));
      items.push(...(result.Items ?? []));
      const key = result.LastEvaluatedKey;
      startKey = key && Object.keys(key).length ? key : undefined;
    } while (startKey && filters.length && items.length < limit);

    return startKey
      ? { items, nextToken: Buffer.from(JSON.stringify(startKey)).toString("base64url") }
      : { items };
  }

  async function mappedPage<T>(query: Query, options: PageOptions, map: (item: Item) => T): Promise<Page<T>> {
    const page = await queryPage(query, options);
    return { ...page, items: page.items.map(map) };
  }

  async function writeIf(
    command: DeleteCommand | PutCommand | TransactWriteCommand | UpdateCommand, retryTransactionConflicts = true,
    onCancellation?: (reasons: { Code?: string }[]) => void,
  ) {
    for (let retry = 0; ; retry++) {
      try {
        await send(command);
        return true;
      } catch (error) {
        if (error instanceof Error && error.name === "ConditionalCheckFailedException") return false;
        const reasons = cancellationReasons(error);
        if (reasons.length) onCancellation?.(reasons);
        const codes = reasons.flatMap(({ Code }) => Code && Code !== "None" ? [Code] : []);
        if (codes.length && codes.every((code) =>
          code === "ConditionalCheckFailed" || (!retryTransactionConflicts && code === "TransactionConflict"))) return false;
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
        if (attempt === 5) throw new Error("DynamoDB did not process all batch writes");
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

  function projectExists(projectId: string): Transaction[number] {
    // Guard inserts that do not already update the project's finding count.
    return { ConditionCheck: {
      TableName: tableName, Key: meta(projectPk(projectId)), ConditionExpression: "attribute_exists(PK)",
    } };
  }

  function noAliasMerge(key: ReturnType<typeof mergeKey>): Transaction[number] {
    return { ConditionCheck: { TableName: tableName, Key: key, ConditionExpression: "attribute_not_exists(PK)" } };
  }

  function analysisGuard(finding: Finding) {
    return {
      TableName: tableName, Key: findingKey(finding.projectId, finding),
      ConditionExpression: "#state = :state AND updatedAt = :previousAt AND " +
        (finding.analysisRevision === undefined ? "attribute_not_exists(analysisRevision)" : "analysisRevision = :revision"),
      ExpressionAttributeNames: { "#state": "state" },
      ExpressionAttributeValues: {
        ":state": finding.state, ":previousAt": finding.updatedAt,
        ...(finding.analysisRevision === undefined ? {} : { ":revision": finding.analysisRevision }),
      },
    };
  }

  function analysisUpdate(finding: Finding, analysis: Analysis, timestamp: string): Transaction[number] {
    const guard = analysisGuard(finding);
    const remove: string[] = [];
    if (analysis.details === undefined) remove.push("analysisDetails");
    if (analysis.suppressed && !finding.analysis.suppressed) remove.push("pendingNotification");
    return { Update: {
      ...guard,
      UpdateExpression: "SET analysisState = :analysisState, analysisJustification = :justification, " +
        "analysisResponse = :response, suppressed = :suppressed, analysisRevision = :at, updatedAt = :at" +
        (analysis.details === undefined ? "" : ", analysisDetails = :details") +
        (remove.length ? ` REMOVE ${remove.join(", ")}` : ""),
      ExpressionAttributeValues: {
        ...guard.ExpressionAttributeValues, ":at": timestamp,
        ":analysisState": analysis.state, ":justification": analysis.justification,
        ":response": analysis.response, ":suppressed": analysis.suppressed,
        ...(analysis.details === undefined ? {} : { ":details": analysis.details }),
      },
    } };
  }

  function auditPut(finding: Finding, entry: AuditEntry, suffix: string): Transaction[number] {
    const SK = `${auditPrefix(finding)}${entry.timestamp}#${suffix}`;
    if (Buffer.byteLength(SK) > 1024) throw new BadRequest("Finding key is too long to record an audit entry");
    return { Put: {
      TableName: tableName,
      Item: { PK: projectPk(finding.projectId), SK, ...entry },
      ConditionExpression: "attribute_not_exists(PK)",
    } };
  }

  function auditItems(PK: string, key: FindingKey) {
    const prefix = auditPrefix(key);
    return allItems((page) => queryPage({ partition: PK, prefix }, page));
  }

  function copiedAuditItem(item: Item, merge: AliasMerge, canonicalId: string) {
    const prefix = `${auditPrefix({ purl: merge.purl, vulnId: canonicalId })}${item.timestamp}#`;
    const available = 1024 - Buffer.byteLength(prefix);
    if (available < 8) throw new BadRequest("Finding key is too long to record an audit entry");
    const suffix = String(item.SK).slice(String(item.SK).lastIndexOf("#") + 1);
    // Keep suffixes ordered within an original batch. Stable keys make every copy retryable.
    const namespace = createHash("sha256").update(merge.mergeId).digest("hex").slice(0, Math.min(24, available - 8));
    return { ...item, SK: prefix + namespace + suffix.slice(-(available - namespace.length)) };
  }

  async function finishAliasMerge(key: { PK: string; SK: string }, merge: AliasMerge) {
    // The transaction removed the source finding, so its audit items are stable.
    // Finish all copies before deleting any source entries.
    const audit: Item[] = [];
    for await (const item of auditItems(key.PK, merge)) audit.push(item);
    if ((await get(key))?.mergeId !== merge.mergeId) return;
    const { canonicalId } = merge;
    if (canonicalId !== undefined) {
      const prefix = auditPrefix(merge);
      await batchWrite(audit.filter((item) => String(item.SK).startsWith(`${prefix}${item.timestamp}#`))
        .map((item) => ({ PutRequest: { Item: copiedAuditItem(item, merge, canonicalId) } })));
    }
    await batchWrite(audit.map(({ PK, SK }) => ({ DeleteRequest: { Key: { PK, SK } } })));
    await writeIf(new DeleteCommand({
      TableName: tableName, Key: key, ConditionExpression: "mergeId = :mergeId",
      ExpressionAttributeValues: { ":mergeId": merge.mergeId },
    }));
  }

  return {
    async getProject(id) {
      const item = await get(meta(projectPk(id)));
      return item && projectRecord(item);
    },
    listProjects: (page) => mappedPage({ partition: "PROJECTS", index: true }, page, projectRecord),
    createProject(project) {
      // A GSI query cannot enforce uniqueness across concurrent creates.
      return writeIf(new TransactWriteCommand({ TransactItems: [
        { Put: {
          TableName: tableName, Item: projectNameKey(project.name, project.version),
          ConditionExpression: "attribute_not_exists(PK)",
        } },
        { Put: {
          TableName: tableName,
          Item: { ...project, ...meta(projectPk(project.id)), GSI1PK: "PROJECTS", GSI1SK: `${project.name}#${project.version}` },
          ConditionExpression: "attribute_not_exists(PK)",
        } },
      ] }));
    },
    updateProject(project, { name, version }) {
      return writeIf(new TransactWriteCommand({ TransactItems: [
        { Update: {
          TableName: tableName, Key: meta(projectPk(project.id)),
          ConditionExpression: currentProjectName,
          UpdateExpression: "SET #name = :name, #version = :version, GSI1SK = :sortKey",
          ExpressionAttributeNames: projectNameAttributes,
          ExpressionAttributeValues: {
            ":oldName": project.name, ":oldVersion": project.version, ":name": name, ":version": version,
            ":sortKey": `${name}#${version}`,
          },
        } },
        { Delete: { TableName: tableName, Key: projectNameKey(project.name, project.version) } },
        { Put: {
          TableName: tableName, Item: projectNameKey(name, version), ConditionExpression: "attribute_not_exists(PK)",
        } },
      ] }), false, (reasons) => {
        // DynamoDB reports cancellation reasons in transaction action order.
        if (reasons[2]?.Code === "ConditionalCheckFailed") {
          throw new Conflict("A project with this name and version already exists");
        }
      });
    },
    async deleteProject(id, now) {
      const partition = projectPk(id);
      const key = meta(partition);
      let deletedMeta = false;
      for (let attempt = 0; ; attempt++) {
        const item = await get(key);
        if (!item) break;
        if (typeof item.ingestLeaseUntil === "string" && item.ingestLeaseUntil > now) {
          throw new Conflict("An SBOM is being ingested. Please retry shortly.");
        }
        if (attempt > 3) throw new Conflict("Project changed concurrently. Please try again.");
        const { name, version } = projectRecord(item);
        deletedMeta = await writeIf(new TransactWriteCommand({ TransactItems: [
          { Delete: {
            TableName: tableName, Key: key,
            ConditionExpression: `${currentProjectName} AND (attribute_not_exists(ingestLeaseUntil) OR ingestLeaseUntil <= :now)`,
            ExpressionAttributeNames: projectNameAttributes,
            ExpressionAttributeValues: { ":oldName": name, ":oldVersion": version, ":now": now },
          } },
          { Delete: { TableName: tableName, Key: projectNameKey(name, version) } },
        ] }), false);
        if (deletedMeta) break;
      }

      // Package and vulnerability items are shared, and the bucket lifecycle expires SBOM objects.
      // Query only this project's partition, including on a retry after META is gone.
      let foundItems = false;
      let nextToken: string | undefined;
      do {
        const page = await queryPage({ partition, keysOnly: true }, { limit: 200, nextToken });
        if (page.items.length) {
          foundItems = true;
          await batchWrite(page.items.map(({ PK, SK }) => ({ DeleteRequest: { Key: { PK, SK } } })));
        }
        nextToken = page.nextToken;
      } while (nextToken);
      if (!deletedMeta && !foundItems) throw new NotFound("Project not found");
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
    listFindings: (id, state, page, suppressed) => mappedPage(
      { partition: projectPk(id), prefix: "FINDING#", state: state === "all" ? undefined : state, suppressed },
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
        if (item.state === "open") ids.add(String(item.PK).slice("PROJECT#".length));
      }
      return [...ids];
    },
    openFinding({ projectId, analysis, analysisRevision, ...finding }, previous) {
      const key = findingKey(projectId, finding);
      const actions: Transaction = [
        // The eventually consistent PURL index can still return a deleted component.
        { ConditionCheck: {
          TableName: tableName, Key: componentKey(projectId, finding.purl),
          ConditionExpression: "attribute_exists(PK)",
        } },
      ];
      const suppressed = previous?.analysis.suppressed ?? analysis.suppressed;
      if (previous) {
        const set = ["#state = :open", "updatedAt = :at", "severity = :severity", "#aliases = :aliases"];
        const remove: string[] = [];
        const values: Item = {
          ":open": "open", ":resolved": "resolved", ":suppressed": suppressed, ":at": finding.updatedAt,
          ":severity": finding.severity, ":aliases": finding.aliases,
        };
        for (const field of ["summary", "cvssScore", "fixedVersion", "pendingNotification"] as const) {
          if (finding[field] === undefined) {
            remove.push(field);
          } else {
            set.push(`${field} = :${field}`);
            values[`:${field}`] = finding[field];
          }
        }
        actions.push({ Update: {
          TableName: tableName, Key: key,
          ConditionExpression: `#state = :resolved AND ${suppressionCondition(suppressed)}`,
          UpdateExpression: `SET ${set.join(", ")}${remove.length ? ` REMOVE ${remove.join(", ")}` : ""}`,
          ExpressionAttributeNames: { "#state": "state", "#aliases": "aliases" },
          ExpressionAttributeValues: values,
        } });
      } else {
        actions.push({ Put: {
          TableName: tableName,
          Item: {
            ...finding, ...key, GSI1PK: vulnPk(finding.vulnId), GSI1SK: projectPk(projectId),
            analysisState: analysis.state, analysisJustification: analysis.justification, analysisResponse: analysis.response,
            analysisDetails: analysis.details, suppressed,
          },
          ConditionExpression: "attribute_not_exists(PK)",
        } });
      }
      if (!suppressed) actions.push(findingCountUpdate(projectId, 1));
      else if (!previous) actions.push(projectExists(projectId));
      actions.push(noAliasMerge(mergeKey(projectId, finding.purl)));
      return writeIf(new TransactWriteCommand({ TransactItems: actions }), true, (reasons) => {
        if (reasons[actions.length - 1]?.Code === "ConditionalCheckFailed") {
          throw new Error("Finding alias merge is still in progress");
        }
      });
    },
    async updateFindingDetails(finding, { severity, cvssScore, summary, aliases, fixedVersion }) {
      const set = ["severity = :severity", "#aliases = :aliases"];
      const remove: string[] = [];
      const values: Item = { ":open": "open", ":severity": severity, ":aliases": aliases };
      for (const [field, value] of Object.entries({ cvssScore, summary, fixedVersion })) {
        if (value === undefined) remove.push(field);
        else {
          set.push(`${field} = :${field}`);
          values[`:${field}`] = value;
        }
      }
      await writeIf(new UpdateCommand({
        TableName: tableName, Key: findingKey(finding.projectId, finding),
        ConditionExpression: "#state = :open",
        UpdateExpression: `SET ${set.join(", ")}${remove.length ? ` REMOVE ${remove.join(", ")}` : ""}`,
        ExpressionAttributeNames: { "#state": "state", "#aliases": "aliases" },
        ExpressionAttributeValues: values,
      }));
    },
    setFindingState(finding, state, updatedAt) {
      if (state === finding.state) return Promise.resolve(true);
      const { suppressed } = finding.analysis;
      const update = {
        TableName: tableName, Key: findingKey(finding.projectId, finding),
        ConditionExpression: `#state = :previous AND ${suppressionCondition(suppressed)}`,
        UpdateExpression: "SET #state = :state, updatedAt = :at",
        ExpressionAttributeNames: { "#state": "state" },
        ExpressionAttributeValues: { ":previous": finding.state, ":state": state, ":at": updatedAt, ":suppressed": suppressed },
      };
      const delta = Number(state === "open") - Number(finding.state === "open");
      if (suppressed) return writeIf(new UpdateCommand(update));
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
    async listAuditTrail(projectId, key) {
      const prefix = auditPrefix(key);
      const trail: AuditEntry[] = [];
      for await (const item of auditItems(projectPk(projectId), key)) {
        if (String(item.SK).startsWith(`${prefix}${item.timestamp}#`)) trail.push(record<AuditEntry>(item));
      }
      return trail;
    },
    async supersedeFinding(finding, canonical, timestamp) {
      const { projectId, purl, vulnId } = finding;
      const PK = projectPk(projectId);
      const audit: Item[] = [];
      for await (const item of auditItems(PK, finding)) audit.push(item);
      const hasAnalysis = analysisChangeComments(DEFAULT_ANALYSIS, finding.analysis).length > 0;
      const carry = analysisChangeComments(DEFAULT_ANALYSIS, canonical.analysis).length === 0;
      const analysis = carry ? finding.analysis : canonical.analysis;
      const actions: Transaction = [{ Delete: analysisGuard(finding) }];

      if (hasAnalysis || audit.length) {
        // Include historical entries in the canonical revision, even if their timestamps are ahead of this scan.
        let revision = Math.max(Date.parse(timestamp), Date.parse(canonical.updatedAt),
          canonical.analysisRevision ? Date.parse(canonical.analysisRevision) + 1 : 0);
        for (const item of audit) revision = Math.max(revision, (Date.parse(item.timestamp) || 0) + 1);
        const auditAt = new Date(revision).toISOString();
        actions.push(analysisUpdate(canonical, analysis, auditAt), auditPut(canonical, {
          timestamp: auditAt, commenter: "system",
          comment: carry ? `Merged from ${vulnId} (alias of ${canonical.vulnId})`
            : `Alias ${vulnId} merged; its analysis was not carried over`,
        }, randomBytes(4).toString("hex")));
      } else {
        actions.push({ ConditionCheck: analysisGuard(canonical) });
      }

      const removedOpenFinding = finding.state === "open" && !finding.analysis.suppressed;
      const suppressedCanonical = canonical.state === "open" && !canonical.analysis.suppressed && analysis.suppressed;
      const delta = -Number(removedOpenFinding) - Number(suppressedCanonical);
      actions.push(delta ? findingCountUpdate(projectId, delta) : projectExists(projectId));

      const key = mergeKey(projectId, purl);
      const merge: AliasMerge = {
        purl, vulnId, mergeId: randomBytes(8).toString("hex"), ...(carry ? { canonicalId: canonical.vulnId } : {}),
      };
      if (audit.length) actions.push({ Put: {
        TableName: tableName, Item: { ...key, ...merge }, ConditionExpression: "attribute_not_exists(PK)",
      } });
      else actions.push(noAliasMerge(key));
      const committed = await writeIf(new TransactWriteCommand({ TransactItems: actions }));
      if (committed && audit.length) await finishAliasMerge(key, merge);
      return committed;
    },
    async finishAliasMerges(projectId, purl) {
      const key = mergeKey(projectId, purl);
      const merge = await get(key);
      if (merge) await finishAliasMerge(key, record<AliasMerge>(merge));
    },
    writeAnalysis(finding, analysis, { timestamp, commenter, comments }) {
      const prefix = `${auditPrefix(finding)}${timestamp}#`;
      if (Buffer.byteLength(prefix) + 8 > 1024) throw new BadRequest("Finding key is too long to record an audit entry");
      const actions: Transaction = [analysisUpdate(finding, analysis, timestamp)];
      // The timestamp is shared by this transaction's comments. Order the suffixes so
      // DynamoDB returns the comments in the order they were produced.
      const suffixes = new Set<string>();
      while (suffixes.size < comments.length) suffixes.add(randomBytes(4).toString("hex"));
      for (const [index, suffix] of [...suffixes].sort().entries()) {
        actions.push(auditPut(finding, { timestamp, commenter, comment: comments[index]! }, suffix));
      }
      if (finding.state === "open" && finding.analysis.suppressed !== analysis.suppressed) {
        actions.push(findingCountUpdate(finding.projectId, analysis.suppressed ? -1 : 1));
      } else if (comments.length) {
        actions.push(projectExists(finding.projectId));
      }
      return writeIf(new TransactWriteCommand({ TransactItems: actions }), false);
    },

    async getPackage(purl) {
      const item = await get(meta(purlPk(purl)));
      return item && record<TrackedPackage>(item);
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
      return item && vulnerabilityRecord(item);
    },
    cacheVulnerability({ canonicalId, groupedAliases, ...vulnerability }) {
      const olderScoringVersion = vulnerability.scoringVersion > 1
        ? "attribute_not_exists(#scoringVersion) OR #scoringVersion < :scoringVersion"
        : "#scoringVersion < :scoringVersion";
      // Keep the alias marker when refreshing the cached OSV record.
      const attributes = {
        published: undefined, summary: undefined, cvssScore: undefined, cvssV3Score: undefined, cvssV4Score: undefined,
        affectedRanges: undefined,
        ...vulnerability, GSI1PK: "VULNS", GSI1SK: `${vulnerability.published ?? vulnerability.modified}#${vulnerability.id}`,
      };
      const set: string[] = [];
      const remove: string[] = [];
      const names: Record<string, string> = {};
      const values: Item = {};
      for (const [name, value] of Object.entries(attributes)) {
        names[`#${name}`] = name;
        if (value === undefined) remove.push(`#${name}`);
        else {
          set.push(`#${name} = :${name}`);
          values[`:${name}`] = value;
        }
      }
      return writeIf(new UpdateCommand({
        TableName: tableName, Key: meta(vulnPk(vulnerability.id)),
        UpdateExpression: `SET ${set.join(", ")}${remove.length ? ` REMOVE ${remove.join(", ")}` : ""}`,
        ConditionExpression: "attribute_not_exists(PK) OR #modified < :modified OR " +
          `(#modified = :modified AND (${olderScoringVersion}))`,
        ExpressionAttributeNames: names,
        ExpressionAttributeValues: values,
      }));
    },
    async markVulnerabilityAlias(id, canonicalId) {
      await writeIf(new UpdateCommand({
        TableName: tableName, Key: meta(vulnPk(id)), ConditionExpression: "attribute_exists(PK)",
        UpdateExpression: "SET canonicalId = :canonicalId", ExpressionAttributeValues: { ":canonicalId": canonicalId },
      }));
    },
    async addVulnerabilityAliases(id, aliases) {
      await writeIf(new UpdateCommand({
        TableName: tableName, Key: meta(vulnPk(id)), ConditionExpression: "attribute_exists(PK)",
        UpdateExpression: "ADD groupedAliases :aliases", ExpressionAttributeValues: { ":aliases": new Set(aliases) },
      }));
    },
    listVulnerabilities: (page) => mappedPage(
      { partition: "VULNS", index: true, newestFirst: true, canonicalOnly: true }, page, vulnerabilityRecord,
    ),
  };
}

function documentSend(): DynamoSend {
  const client = DynamoDBDocumentClient.from(new DynamoDBClient({}), {
    marshallOptions: { removeUndefinedValues: true },
  });
  return client.send.bind(client);
}
