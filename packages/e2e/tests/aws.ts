import { execFileSync } from "node:child_process";

const env = {
  ...process.env,
  AWS_PROFILE: process.env.AWS_PROFILE ?? "dev",
  AWS_REGION: process.env.AWS_REGION ?? "ap-northeast-1",
};

function aws(args: string[]): string {
  return execFileSync("aws", args, { env, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }).trim();
}

export function e2ePassword(): string {
  const name = process.env.E2E_PASSWORD_PARAMETER ?? "/sbom-tracker/dev/e2e-password";
  return aws(["ssm", "get-parameter", "--name", name, "--with-decryption", "--query", "Parameter.Value", "--output", "text"]);
}

export function uploadSbom(bucket: string, projectId: string, file: string): void {
  aws(["s3", "cp", file, `s3://${bucket}/sboms/${projectId}/e2e-${Date.now()}.json`, "--content-type", "application/json"]);
}
