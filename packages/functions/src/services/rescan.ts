import { allItems } from "../repository.js";
import type { TrackerRepository } from "../repository.js";
import { dispatchPurls } from "./queue.js";
import type { QueueSender } from "./queue.js";

interface Dependencies {
  repository: TrackerRepository;
  send: QueueSender;
  now: () => Date;
}

export async function rescan({ repository, send, now }: Dependencies): Promise<void> {
  const before = now().toISOString();
  async function* purls() {
    for await (const item of allItems((page) => repository.listPackages(before, page))) yield item.purl;
  }
  const total = await dispatchPurls(purls(), send);
  console.info("Dispatched packages for rescan", total);
}
