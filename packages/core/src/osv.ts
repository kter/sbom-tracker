import { hasVersion } from "./purl.js";
import type { OsvVulnerability } from "./types.js";

export interface OsvClientOptions {
  fetch: (url: string, init?: RequestInit) => Promise<Response>;
  baseUrl?: string;
  sleep?: (milliseconds: number) => void | Promise<void>;
}

export interface OsvClient {
  queryBatch(purls: string[]): Promise<Map<string, string[]>>;
  getVulnerability(id: string): Promise<OsvVulnerability>;
}

export class OsvError extends Error {
  constructor(public readonly status: number) {
    super(`OSV returned HTTP ${status}`);
    this.name = "OsvError";
  }
}

export class OsvResponseError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "OsvResponseError";
  }
}

interface Query {
  package: { purl: string };
  page_token?: string;
}

interface BatchResponse {
  results: { vulns?: { id: string }[]; next_page_token?: string }[];
}

const BATCH_SIZE = 1000;
const MAX_BATCH_ROUNDS = 100;
const MAX_RETRIES = 3;
const INITIAL_BACKOFF_MS = 1000;

export function createOsvClient({
  fetch,
  baseUrl = "https://api.osv.dev",
  sleep = (milliseconds) => new Promise<void>((resolve) => setTimeout(resolve, milliseconds)),
}: OsvClientOptions): OsvClient {
  const origin = baseUrl.replace(/\/+$/, "");

  async function request<T>(path: string, init: RequestInit): Promise<T> {
    for (let retry = 0; ; retry++) {
      const response = await fetch(`${origin}${path}`, init);
      if (response.ok) return response.json() as Promise<T>;

      const { status } = response;
      const retryable = status === 429 || (status >= 500 && status < 600);
      if (!retryable || retry === MAX_RETRIES) throw new OsvError(status);
      await sleep(INITIAL_BACKOFF_MS * 2 ** retry);
    }
  }

  return {
    async queryBatch(purls) {
      const idsByPurl = new Map<string, Set<string>>();
      const queries: { query: Query; ids: Set<string> }[] = [];
      for (const purl of purls) {
        const ids = idsByPurl.get(purl) ?? new Set<string>();
        idsByPurl.set(purl, ids);
        if (hasVersion(purl)) queries.push({ query: { package: { purl } }, ids });
      }

      for (let start = 0; start < queries.length; start += BATCH_SIZE) {
        let pending = queries.slice(start, start + BATCH_SIZE);
        for (let round = 0; pending.length > 0; round++) {
          if (round === MAX_BATCH_ROUNDS) {
            throw new OsvResponseError(`OSV querybatch exceeded ${MAX_BATCH_ROUNDS} rounds for a chunk`);
          }

          const response = await request<BatchResponse | null>("/v1/querybatch", {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify({ queries: pending.map(({ query }) => query) }),
          });
          const results = response?.results;
          if (!Array.isArray(results) || results.length !== pending.length) {
            throw new OsvResponseError(`OSV querybatch expected ${pending.length} results in an array`);
          }

          // Batch results use the same positions as the queries in this request.
          const nextPage: typeof pending = [];
          for (const [index, { query, ids }] of pending.entries()) {
            const result = results[index];
            for (const { id } of result?.vulns ?? []) ids.add(id);
            if (result?.next_page_token) {
              nextPage.push({ query: { ...query, page_token: result.next_page_token }, ids });
            }
          }
          pending = nextPage;
        }
      }

      return new Map(Array.from(idsByPurl, ([purl, ids]) => [purl, [...ids]]));
    },

    getVulnerability(id) {
      return request<OsvVulnerability>(`/v1/vulns/${encodeURIComponent(id)}`, { method: "GET" });
    },
  };
}
