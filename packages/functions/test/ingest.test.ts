import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { DEFAULT_ANALYSIS } from "@sbom-tracker/core";
import type { Finding } from "../src/repository.js";
import { ingest } from "../src/services/ingest.js";
import { memory, now, project, sqs, timestamp } from "./fakes.js";

const removed = "pkg:npm/obsolete@1";
const kept = "pkg:npm/%40example/kept@1";
const versionless = "pkg:npm/no-version";
const noPurl = "NOPURL#tools/other@2";
const bom = (components: unknown[]) => JSON.stringify({ bomFormat: "CycloneDX", specVersion: "1.6", components });
const s3 = (key: string, versionId?: string, eventTime?: string) => ({
  Records: [{ eventTime, s3: { object: { key, versionId } } }],
});
const clock = { now, leaseDeadline: now().getTime() + 60_000 };
let nextId = 0;
const id = () => String(++nextId);

function gate() {
  let open!: () => void;
  const wait = new Promise<void>((resolve) => { open = resolve; });
  return { open, wait };
}

beforeEach(() => {
  vi.spyOn(console, "warn").mockImplementation(() => {});
  vi.spyOn(console, "error").mockImplementation(() => {});
});
afterEach(() => vi.restoreAllMocks());

describe("ingest", () => {
  it("decodes S3 keys, replaces only changed components, resolves removed findings, and queues versioned purls", async () => {
    const db = memory();
    db.projects.set("project space", project("project space"));
    await db.repository.writeComponents("project space", [
      { key: kept, purl: kept, name: "kept", licenses: ["Apache-2.0"] },
      { key: removed, purl: removed, name: "obsolete", licenses: [] },
      { key: noPurl, group: "tools", name: "other", version: "2", licenses: [] },
    ], []);
    const write = vi.spyOn(db.repository, "writeComponents");
    db.packages.set(kept, { purl: kept, lastCheckedAt: "2026-10-01T00:00:00.000Z" });
    const finding: Finding = {
      projectId: "project space", purl: removed, vulnId: "OSV-1",
      state: "open", severity: "HIGH", aliases: [], firstSeenAt: timestamp, updatedAt: timestamp, analysis: DEFAULT_ANALYSIS,
    };
    db.storeFinding(finding);
    const review = { ...DEFAULT_ANALYSIS, state: "FALSE_POSITIVE", suppressed: true } as const;
    db.storeFinding({ ...finding, vulnId: "OSV-2", analysis: review });
    db.storeFinding({ ...finding, purl: kept });

    const readSbom = vi.fn(async () => bom([
      { name: "kept", purl: "pkg:npm/@example/kept@1?download_url=test", licenses: [{ license: { id: "MIT" } }] },
      { name: "no-version", purl: versionless },
      { group: "tools", name: "other", version: "2", "bom-ref": "ignored" },
    ]));
    const send = vi.fn(async () => {});
    const result = await ingest(sqs(["valid", s3("sboms%2Fproject+space%2Fupload%2B1.json", "version-id")]), {
      repository: db.repository, readSbom, send, ...clock, id,
    });

    expect(result).toEqual({ batchItemFailures: [] });
    expect(readSbom).toHaveBeenCalledWith("sboms/project space/upload+1.json", "version-id");
    expect(write).toHaveBeenCalledWith("project space", [
      { key: kept, purl: kept, name: "kept", licenses: ["MIT"] },
      { key: versionless, purl: versionless, name: "no-version", licenses: [] },
    ], [removed]);
    expect([...db.findings.values()].map(({ state }) => state)).toEqual(["resolved", "resolved", "open"]);
    expect(await db.repository.getFinding("project space", { purl: removed, vulnId: "OSV-2" })).toMatchObject({ analysis: review });
    expect(db.packages.get(kept)?.lastCheckedAt).toBe("2026-10-01T00:00:00.000Z");
    expect(db.packages.get(versionless)).toEqual({ purl: versionless });
    expect(db.projects.get("project space")).toMatchObject({
      lastBomAt: timestamp, componentCount: 3, openFindingCount: 1,
    });
    expect(send).toHaveBeenCalledExactlyOnceWith([kept]);
  });

  it("skips test events, invalid keys, missing projects and parse errors while retrying unexpected failures", async () => {
    const db = memory();
    db.projects.set("p1", project());
    const readSbom = vi.fn(async (key: string) => {
      if (key.endsWith("broken.json")) throw new Error("S3 unavailable");
      return "not a CycloneDX document";
    });
    const send = vi.fn(async () => {});
    const result = await ingest(sqs(
      ["test", { Event: "s3:TestEvent" }], ["wrong-path", s3("sboms/p1/too/deep.json")],
      ["wrong-encoding", s3("sboms/p1/%GG.json")], ["missing", s3("sboms/gone/valid.json")],
      ["broken", s3("sboms/p1/broken.json")], ["parse", s3("sboms/p1/invalid.json")],
    ), { repository: db.repository, readSbom, send, ...clock, id });

    expect(result).toEqual({ batchItemFailures: [{ itemIdentifier: "broken" }] });
    expect(readSbom.mock.calls.map(([key]) => key)).toEqual(["sboms/p1/broken.json", "sboms/p1/invalid.json"]);
    expect(send).not.toHaveBeenCalled();
    expect(console.warn).toHaveBeenCalledTimes(4);
    expect(db.projects.get("p1")?.lastBomAt).toBeUndefined();
  });

  it("resolves a removed finding on retry after its component was already deleted", async () => {
    const db = memory();
    db.projects.set("p1", project());
    await db.repository.writeComponents("p1", [{ key: removed, purl: removed, name: "old", licenses: [] }], []);
    db.storeFinding({
      projectId: "p1", purl: removed, vulnId: "OSV-1",
      state: "open", severity: "HIGH", aliases: [], firstSeenAt: timestamp, updatedAt: timestamp, analysis: DEFAULT_ANALYSIS,
    });
    vi.spyOn(db.repository, "setFindingState").mockRejectedValueOnce(new Error("transient error"));
    const dependencies = { repository: db.repository, readSbom: async () => bom([]), send: vi.fn(), ...clock, id };
    const event = sqs(["retry", s3("sboms/p1/upload.json")]);

    expect(await ingest(event, dependencies)).toEqual({ batchItemFailures: [{ itemIdentifier: "retry" }] });
    expect(db.components.get("p1")?.size).toBe(0);
    expect(await ingest(event, dependencies)).toEqual({ batchItemFailures: [] });
    expect([...db.findings.values()][0]?.state).toBe("resolved");
  });

  it("does not replace a newer SBOM when an older notification is retried", async () => {
    const db = memory();
    db.projects.set("p1", { ...project(), lastBomAt: timestamp });
    const readSbom = vi.fn();
    const info = vi.spyOn(console, "info").mockImplementation(() => {});
    const result = await ingest(sqs(["older", s3("sboms/p1/older.json", undefined, "2026-11-18T00:00:00Z")]), {
      repository: db.repository, readSbom, send: vi.fn(), ...clock, id,
    });

    expect(result).toEqual({ batchItemFailures: [] });
    expect(readSbom).not.toHaveBeenCalled();
    expect(info).toHaveBeenCalledWith("Skipping an older SBOM", "sboms/p1/older.json");
  });

  it("serializes overlapping uploads and retries the newer SBOM after the first releases its lease", async () => {
    const db = memory();
    db.projects.set("p1", project());
    const entered = gate();
    const release = gate();
    const write = db.repository.writeComponents;
    vi.spyOn(db.repository, "writeComponents").mockImplementationOnce(async (...args) => {
      entered.open();
      await release.wait;
      await write(...args);
    });
    const readSbom = async (key: string) => {
      const purl = key.endsWith("first.json") ? removed : kept;
      return bom([{ purl, name: "lib" }]);
    };
    const send = vi.fn();
    const dependencies = { repository: db.repository, readSbom, send, ...clock, id };
    const first = ingest(sqs(["first", s3("sboms/p1/first.json", undefined, "2026-11-18T00:00:00Z")]), dependencies);
    const second = sqs(["second", s3("sboms/p1/second.json", undefined, "2026-11-19T00:00:00Z")]);
    await entered.wait;
    const overlapping = await ingest(second, dependencies);
    release.open();

    expect(overlapping.batchItemFailures).toEqual([{ itemIdentifier: "second" }]);
    expect(await first).toEqual({ batchItemFailures: [] });
    expect(await ingest(second, dependencies)).toEqual({ batchItemFailures: [] });
    expect([...db.components.get("p1")!.keys()]).toEqual([kept]);
    expect(send.mock.calls).toEqual([[[removed]], [[kept]]]);
  });
});
