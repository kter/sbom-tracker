import { describe, expect, it } from "vitest";
import { ciWorkflow } from "../src/ci";

const config = { region: "ap-northeast-1", sbomBucket: "example-sboms" };

describe("ciWorkflow", () => {
  it("inserts the CI role, region, bucket and project ID and preserves GitHub expressions", () => {
    const ciRoleArn = "arn:aws:iam::123456789012:role/tracker-ci";
    const snippet = ciWorkflow({ ...config, ciRoleArn }, "project-123");
    expect(snippet).toContain("permissions:\n  contents: read\n  id-token: write");
    expect(snippet).toContain("uses: aws-actions/configure-aws-credentials@v4");
    expect(snippet).toContain(`role-to-assume: "${ciRoleArn}"\n          aws-region: ${config.region}`);
    expect(snippet).toContain("uses: anchore/sbom-action@v0\n        with:\n          format: cyclonedx-json\n          output-file: bom.json");
    expect(snippet).toContain('aws s3 cp bom.json "s3://example-sboms/sboms/project-123/${{ github.run_id }}-${{ github.run_attempt }}.json" --content-type application/json');
  });

  it("provides no workflow when there is no CI role", () => {
    expect(ciWorkflow(config, "project-123")).toBeUndefined();
  });
});
