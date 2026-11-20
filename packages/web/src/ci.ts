import type { Config } from "./config";

export function ciWorkflow({ ciRoleArn, region, sbomBucket }: Pick<Config, "ciRoleArn" | "region" | "sbomBucket">, projectId: string) {
  if (!ciRoleArn) return undefined;
  const destination = `s3://${sbomBucket}/sboms/${projectId}/`.replace(/["\\$`]/g, "\\$&");
  return `name: Upload SBOM
on: [push, workflow_dispatch]

permissions:
  contents: read
  id-token: write

jobs:
  upload-sbom:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: aws-actions/configure-aws-credentials@v4
        with:
          role-to-assume: ${JSON.stringify(ciRoleArn)}
          aws-region: ${region}
      - uses: anchore/sbom-action@v0
        with:
          format: cyclonedx-json
          output-file: bom.json
          upload-artifact: false
      - name: Upload SBOM
        run: >-
          aws s3 cp bom.json "${destination}\${{ github.run_id }}-\${{ github.run_attempt }}.json" --content-type application/json`;
}
