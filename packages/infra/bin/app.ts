import { App } from "aws-cdk-lib";
import { TrackerStack } from "../lib/tracker-stack.js";

const app = new App();

new TrackerStack(app, "TrackerStack", {
  env: {
    account: process.env.CDK_DEFAULT_ACCOUNT,
    region: process.env.CDK_DEFAULT_REGION,
  },
});
