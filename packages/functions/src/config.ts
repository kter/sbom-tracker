type RequiredEnv = "TABLE_NAME" | "BUCKET_NAME" | "ANALYZE_QUEUE_URL" | "NOTIFY_TOPIC_ARN";

export function requiredEnv(name: RequiredEnv): string {
  const value = process.env[name]?.trim();
  if (!value) throw new Error(`Missing environment variable ${name}`);
  return value;
}

export function uploadUrlTtlSeconds(): number {
  const value = process.env.UPLOAD_URL_TTL_SECONDS ?? "900";
  const seconds = Number(value);
  if (!/^\d+$/.test(value) || seconds < 1 || seconds > 604800) {
    throw new Error("UPLOAD_URL_TTL_SECONDS must be an integer from 1 through 604800");
  }
  return seconds;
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
