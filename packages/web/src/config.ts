export interface Config {
  apiUrl: string;
  region: string;
  userPoolId: string;
  userPoolClientId: string;
  cognitoDomain: string;
  sbomBucket: string;
  ciRoleArn?: string;
}

function field(config: Record<string, unknown>, name: keyof Config): string {
  const value = config[name];
  if (typeof value !== "string" || !value.trim()) {
    throw new Error(`config.json requires a non-empty ${name}.`);
  }
  return value.trim();
}

function configUrl(value: string, name: "apiUrl" | "cognitoDomain"): URL {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw new Error(`config.json has an invalid ${name}.`);
  }
  const localApi = name === "apiUrl" && url.protocol === "http:" &&
    ["localhost", "127.0.0.1", "[::1]"].includes(url.hostname);
  if (!/^https?:\/\//i.test(value) || (url.protocol !== "https:" && !localApi) ||
      url.username || url.password || value.includes("?") || value.includes("#") ||
      (name === "cognitoDomain" && url.pathname !== "/")) {
    throw new Error(`config.json has an invalid ${name}.`);
  }
  return url;
}

export function parseConfig(value: unknown): Config {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new Error("config.json must contain a JSON object.");
  }
  const config = value as Record<string, unknown>;
  const apiUrl = configUrl(field(config, "apiUrl"), "apiUrl").href.replace(/\/+$/, "");
  const cognitoDomain = configUrl(field(config, "cognitoDomain"), "cognitoDomain").origin;
  const region = field(config, "region");
  const userPoolId = field(config, "userPoolId");
  const userPoolClientId = field(config, "userPoolClientId");
  const sbomBucket = field(config, "sbomBucket");
  const ciRoleArn = config.ciRoleArn === undefined ? undefined : field(config, "ciRoleArn");
  if (!/^[a-z]{2,}(?:-[a-z]+)+-\d+$/.test(region)) throw new Error("config.json has an invalid region.");
  if (!userPoolId.startsWith(`${region}_`) || !/^[\w-]+_[A-Za-z0-9]+$/.test(userPoolId)) {
    throw new Error("config.json has an invalid userPoolId for this region.");
  }
  if (!/^[\w+]+$/.test(userPoolClientId)) throw new Error("config.json has an invalid userPoolClientId.");
  if (ciRoleArn !== undefined && !ciRoleArn.startsWith("arn:aws:iam::")) {
    throw new Error("config.json has an invalid ciRoleArn.");
  }
  return { apiUrl, cognitoDomain, region, userPoolId, userPoolClientId, sbomBucket, ...(ciRoleArn !== undefined && { ciRoleArn }) };
}

export async function loadConfig(fetcher: typeof fetch = fetch): Promise<Config> {
  let response: Response;
  try {
    response = await fetcher("/config.json", { cache: "no-store" });
  } catch {
    throw new Error("Could not load /config.json. Check the network connection and reload.");
  }
  if (!response.ok) {
    throw new Error(`Could not load /config.json (HTTP ${response.status}). For local development, create public/config.json.`);
  }
  const value: unknown = await response.json().catch(() => {
    throw new Error("/config.json did not contain valid JSON. For local development, create public/config.json.");
  });
  return parseConfig(value);
}
