import { describe, expect, it, vi } from "vitest";
import { loadConfig, parseConfig } from "../src/config";

const config = {
  apiUrl: "https://api.example.com",
  region: "ap-northeast-1",
  userPoolId: "ap-northeast-1_Example123",
  userPoolClientId: "client123",
  cognitoDomain: "https://tracker.auth.ap-northeast-1.amazoncognito.com",
  sbomBucket: "example-sboms",
};

describe("parseConfig", () => {
  it("accepts CDK configuration and normalizes base URLs", () => {
    expect(parseConfig({ ...config, apiUrl: `${config.apiUrl}/stage/`, cognitoDomain: `${config.cognitoDomain}/` }))
      .toEqual({ ...config, apiUrl: `${config.apiUrl}/stage` });
    expect(parseConfig({ ...config, apiUrl: "http://localhost:3000/" }).apiUrl).toBe("http://localhost:3000");
  });

  it.each(Object.keys(config))("requires %s", (key) => {
    expect(() => parseConfig({ ...config, [key]: "  " })).toThrow(key);
    expect(() => parseConfig({ ...config, [key]: undefined })).toThrow(key);
    expect(() => parseConfig({ ...config, [key]: 123 })).toThrow(key);
  });

  it("accepts a bucket and an optional IAM role ARN", () => {
    const ciRoleArn = "arn:aws:iam::123456789012:role/github";
    expect(parseConfig({ ...config, sbomBucket: "  example-sboms ", ciRoleArn })).toEqual({ ...config, ciRoleArn });
    expect(parseConfig(config)).not.toHaveProperty("ciRoleArn");
  });

  it.each(["https://example.test/role", "arn:aws:s3:::bucket", "", " ", 123, null])("rejects invalid ciRoleArn %j", (ciRoleArn) => {
    expect(() => parseConfig({ ...config, ciRoleArn })).toThrow("ciRoleArn");
  });

  it.each([[null], [[]], ["config"]])("rejects non-object config %j", (value) => {
    expect(() => parseConfig(value)).toThrow("JSON object");
  });

  it.each(["/api", "http://api.example.com", "https://api.example.com/?q=test", "https://user:pass@api.example.com", "javascript:alert(1)"])
    ("rejects an invalid API URL (%s)", (apiUrl) => {
      expect(() => parseConfig({ ...config, apiUrl })).toThrow("invalid apiUrl");
    });

  it("requires a secure Cognito origin and identifiers suitable for the issuer", () => {
    expect(() => parseConfig({ ...config, cognitoDomain: `${config.cognitoDomain}/oauth2` })).toThrow("invalid cognitoDomain");
    expect(() => parseConfig({ ...config, cognitoDomain: "http://localhost:5173" })).toThrow("invalid cognitoDomain");
    expect(() => parseConfig({ ...config, region: "bad.region" })).toThrow("invalid region");
    expect(() => parseConfig({ ...config, userPoolId: "us-east-1_Example123" })).toThrow("invalid userPoolId");
    expect(() => parseConfig({ ...config, userPoolClientId: "client&logout_uri=value" })).toThrow("invalid userPoolClientId");
  });
});

describe("loadConfig", () => {
  it("loads and validates the runtime file", async () => {
    const fetcher = vi.fn<typeof fetch>().mockResolvedValue(Response.json(config));
    await expect(loadConfig(fetcher)).resolves.toEqual(config);
    expect(fetcher).toHaveBeenCalledWith("/config.json", { cache: "no-store" });
  });

  it("explains a missing file, HTML fallback, or failed request", async () => {
    const fetcher = vi.fn<typeof fetch>();
    fetcher.mockResolvedValueOnce(new Response(null, { status: 404 }));
    await expect(loadConfig(fetcher)).rejects.toThrow(/404.*public\/config\.json/);
    fetcher.mockResolvedValueOnce(new Response("<!doctype html>"));
    await expect(loadConfig(fetcher)).rejects.toThrow("did not contain valid JSON");
    fetcher.mockRejectedValueOnce(new TypeError("Failed to fetch"));
    await expect(loadConfig(fetcher)).rejects.toThrow("Could not load /config.json");
  });
});
