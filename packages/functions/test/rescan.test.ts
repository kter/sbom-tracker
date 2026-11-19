import { expect, it, vi } from "vitest";
import { rescan } from "../src/services/rescan.js";
import { memory, now, timestamp } from "./fakes.js";

it("dispatches versioned purls in groups of up to 1000 across repository pages", async () => {
  const db = memory();
  const purls = Array.from({ length: 2001 }, (_, index) => `pkg:npm/lib-${index}@1`);
  for (const purl of purls) db.packages.set(purl, { purl });
  const versionless = "pkg:npm/unversioned";
  db.packages.set(versionless, { purl: versionless });
  const checked = "pkg:npm/already-checked@1";
  db.packages.set(checked, { purl: checked, lastCheckedAt: timestamp });
  const list = vi.spyOn(db.repository, "listPackages");
  const log = vi.spyOn(console, "info").mockImplementation(() => {});
  const send = vi.fn(async (_purls: string[]) => {});

  try {
    await rescan({ repository: db.repository, send, now });
    expect(list).toHaveBeenCalledTimes(11);
    expect(list).toHaveBeenNthCalledWith(2, timestamp, { limit: 200, nextToken: "200" });
    expect(send.mock.calls.map(([purls]) => purls.length)).toEqual([1000, 1000, 1]);
    expect(send.mock.calls.flatMap(([purls]) => purls)).toEqual(purls);
    expect(log).toHaveBeenCalledWith("Dispatched packages for rescan", 2001);
  } finally {
    log.mockRestore();
  }
});
