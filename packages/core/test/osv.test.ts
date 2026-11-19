import { describe, expect, it, vi } from "vitest";
import { createOsvClient, OsvError, OsvResponseError } from "../src/index.js";
import type { OsvClientOptions, OsvVulnerability } from "../src/index.js";

interface BatchRequest {
  queries: { package: { purl: string }; page_token?: string }[];
}

function readBatch(init?: RequestInit): BatchRequest {
  return JSON.parse(String(init?.body));
}

describe("queryBatch", () => {
  it("sends at most 1000 purls per request and maps results across chunks", async () => {
    const purls = Array.from({ length: 1001 }, (_, index) => `pkg:npm/package-${index}@1.0.0`);
    const fetch = vi.fn<OsvClientOptions["fetch"]>(async (_url, init) => {
      const { queries } = readBatch(init);
      return Response.json({
        results: queries.map(({ package: { purl } }) => ({ vulns: [{ id: `OSV-for-${purl}` }] })),
      });
    });

    const result = await createOsvClient({ fetch }).queryBatch(purls);

    expect(fetch).toHaveBeenCalledTimes(2);
    expect(fetch).toHaveBeenNthCalledWith(1, "https://api.osv.dev/v1/querybatch", expect.objectContaining({
      method: "POST",
      headers: { "content-type": "application/json" },
    }));
    expect(fetch.mock.calls.map(([, init]) => readBatch(init).queries)).toEqual([
      purls.slice(0, 1000).map((purl) => ({ package: { purl } })),
      purls.slice(1000).map((purl) => ({ package: { purl } })),
    ]);
    expect(result).toEqual(new Map(purls.map((purl) => [purl, [`OSV-for-${purl}`]])));
  });

  it("paginates each query independently and collects all unique IDs", async () => {
    const first = "pkg:npm/first@1.0.0";
    const second = "pkg:npm/second@1.0.0";
    const third = "pkg:npm/third@1.0.0";
    const fetch = vi.fn<OsvClientOptions["fetch"]>()
      .mockResolvedValueOnce(Response.json({ results: [
        { vulns: [{ id: "OSV-1" }], next_page_token: "first-page-2" },
        {},
        { next_page_token: "third-page-2" },
      ] }))
      .mockResolvedValueOnce(Response.json({ results: [
        { vulns: [{ id: "OSV-1" }, { id: "OSV-2" }] },
        { vulns: [{ id: "OSV-3" }], next_page_token: "third-page-3" },
      ] }))
      .mockResolvedValueOnce(Response.json({ results: [{ vulns: [{ id: "OSV-4" }] }] }));

    const result = await createOsvClient({ fetch }).queryBatch([first, second, third]);

    expect(result).toEqual(new Map([
      [first, ["OSV-1", "OSV-2"]],
      [second, []],
      [third, ["OSV-3", "OSV-4"]],
    ]));
    expect(fetch.mock.calls.map(([, init]) => readBatch(init).queries)).toEqual([
      [{ package: { purl: first } }, { package: { purl: second } }, { package: { purl: third } }],
      [
        { package: { purl: first }, page_token: "first-page-2" },
        { package: { purl: third }, page_token: "third-page-2" },
      ],
      [{ package: { purl: third }, page_token: "third-page-3" }],
    ]);
  });

  it.each([
    ["fewer results than queries", { results: [{}] }],
    ["more results than queries", { results: [{}, {}, {}] }],
    ["no results field", {}],
    ["a non-array results field", { results: { length: 2 } }],
    ["a null body", null],
  ])("rejects a response with %s", async (_description, body) => {
    const fetch = vi.fn<OsvClientOptions["fetch"]>().mockResolvedValueOnce(Response.json(body));
    const request = createOsvClient({ fetch }).queryBatch(["pkg:npm/first@1.0.0", "pkg:npm/second@1.0.0"]);

    await expect(request).rejects.toBeInstanceOf(OsvResponseError);
  });

  it("rejects after 100 rounds when OSV keeps returning a page token", async () => {
    const fetch = vi.fn<OsvClientOptions["fetch"]>(async () => {
      if (fetch.mock.calls.length > 100) throw new Error("Unexpected request after round 100");
      return Response.json({ results: [{ next_page_token: "repeat" }] });
    });
    const request = createOsvClient({ fetch }).queryBatch(["pkg:npm/test@1.0.0"]);

    await expect(request).rejects.toBeInstanceOf(OsvResponseError);
    expect(fetch).toHaveBeenCalledTimes(100);
  });

  it("accepts a final page on round 100", async () => {
    const purl = "pkg:npm/test@1.0.0";
    const fetch = vi.fn<OsvClientOptions["fetch"]>(async () => Response.json({ results: [
      fetch.mock.calls.length < 100 ? { next_page_token: "continue" } : { vulns: [{ id: "OSV-1" }] },
    ] }));

    expect(await createOsvClient({ fetch }).queryBatch([purl])).toEqual(new Map([[purl, ["OSV-1"]]]));
    expect(fetch).toHaveBeenCalledTimes(100);
  });

  it("only sends versioned purls and keeps skipped purls in the result", async () => {
    const versionless = "pkg:npm/%40scope/versionless";
    const versioned = "pkg:npm/versioned@1.0.0";
    const fetch = vi.fn<OsvClientOptions["fetch"]>().mockResolvedValueOnce(Response.json({ results: [{}] }));

    const result = await createOsvClient({ fetch }).queryBatch([versionless, versioned]);

    expect(result).toEqual(new Map([[versionless, []], [versioned, []]]));
    expect(fetch.mock.calls.map(([, init]) => readBatch(init).queries)).toEqual([
      [{ package: { purl: versioned } }],
    ]);
  });

  it("avoids a request when there are no versioned purls", async () => {
    const fetch = vi.fn<OsvClientOptions["fetch"]>();
    const client = createOsvClient({ fetch });

    expect(await client.queryBatch([])).toEqual(new Map());
    expect(await client.queryBatch(["pkg:npm/versionless", "invalid@1.0.0"])).toEqual(new Map([
      ["pkg:npm/versionless", []], ["invalid@1.0.0", []],
    ]));
    expect(fetch).not.toHaveBeenCalled();
  });

  it("retries a rate-limited request and returns the successful result", async () => {
    const purl = "pkg:npm/test@1.0.0";
    const sleep = vi.fn();
    const fetch = vi.fn<OsvClientOptions["fetch"]>()
      .mockResolvedValueOnce(new Response(null, { status: 429 }))
      .mockResolvedValueOnce(Response.json({ results: [{ vulns: [{ id: "OSV-1" }] }] }));

    expect(await createOsvClient({ fetch, sleep }).queryBatch([purl])).toEqual(new Map([[purl, ["OSV-1"]]]));
    expect(fetch).toHaveBeenCalledTimes(2);
    expect(fetch.mock.calls[1]).toEqual(fetch.mock.calls[0]);
    expect(sleep.mock.calls).toEqual([[1000]]);
  });

  it("throws an OsvError when queryBatch exhausts its retries", async () => {
    const sleep = vi.fn();
    const fetch = vi.fn<OsvClientOptions["fetch"]>().mockResolvedValue(new Response(null, { status: 503 }));
    const request = createOsvClient({ fetch, sleep }).queryBatch(["pkg:npm/test@1.0.0"]);

    await expect(request).rejects.toThrow(OsvError);
    await expect(request).rejects.toMatchObject({ status: 503 });
    expect(fetch).toHaveBeenCalledTimes(4);
    expect(sleep.mock.calls).toEqual([[1000], [2000], [4000]]);
  });
});

describe("getVulnerability", () => {
  it("fetches details from the configured base URL and encodes the ID", async () => {
    const vulnerability: OsvVulnerability = {
      id: "OSV/test",
      modified: "2026-01-01T00:00:00Z",
      summary: "Example vulnerability",
    };
    const fetch = vi.fn<OsvClientOptions["fetch"]>().mockResolvedValueOnce(Response.json(vulnerability));
    const client = createOsvClient({ fetch, baseUrl: "https://osv.example/" });

    expect(await client.getVulnerability(vulnerability.id)).toEqual(vulnerability);
    expect(fetch).toHaveBeenCalledExactlyOnceWith("https://osv.example/v1/vulns/OSV%2Ftest", { method: "GET" });
  });

  it("throws an OsvError after three retries on 5xx responses", async () => {
    const sleep = vi.fn();
    const fetch = vi.fn<OsvClientOptions["fetch"]>()
      .mockResolvedValueOnce(new Response(null, { status: 500 }))
      .mockResolvedValueOnce(new Response(null, { status: 502 }))
      .mockResolvedValueOnce(new Response(null, { status: 503 }))
      .mockResolvedValueOnce(new Response(null, { status: 504 }));
    const request = createOsvClient({ fetch, sleep }).getVulnerability("OSV-1");

    await expect(request).rejects.toThrow(OsvError);
    await expect(request).rejects.toMatchObject({ status: 504 });
    expect(fetch).toHaveBeenCalledTimes(4);
    expect(sleep.mock.calls).toEqual([[1000], [2000], [4000]]);
  });

  it("throws immediately on a non-retryable status", async () => {
    const sleep = vi.fn();
    const fetch = vi.fn<OsvClientOptions["fetch"]>().mockResolvedValueOnce(new Response(null, { status: 404 }));
    const request = createOsvClient({ fetch, sleep }).getVulnerability("OSV-1");

    await expect(request).rejects.toThrow(OsvError);
    await expect(request).rejects.toMatchObject({ status: 404 });
    expect(fetch).toHaveBeenCalledTimes(1);
    expect(sleep).not.toHaveBeenCalled();
  });
});
