type RequiredEnv = "TABLE_NAME" | "BUCKET_NAME" | "ANALYZE_QUEUE_URL" | "NOTIFY_TOPIC_ARN";

export function requiredEnv(name: RequiredEnv): string {
  const value = process.env[name]?.trim();
  if (!value) throw new Error(`Missing environment variable ${name}`);
  return value;
}

export function osvBaseUrl(): string | undefined {
  const value = process.env.OSV_BASE_URL;
  if (value === undefined) return undefined;
  const url = URL.parse(value);
  if (!url || !["http:", "https:"].includes(url.protocol) || url.search || url.hash) {
    throw new Error("OSV_BASE_URL must be an HTTP or HTTPS base URL");
  }
  return url.href;
}
