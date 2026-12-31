# デプロイと運用

dev 環境（AWS プロファイル `dev`、`ap-northeast-1`）へのデプロイと、日々の運用の手順をまとめる。

## 前提

- Node.js 22.12 以上と、`npm install` 済みのリポジトリ
- AWS CLI のプロファイル `dev`
- cdkd の bootstrap（アカウントとリージョンごとに一度だけ。dev は 2026-11-20 に実施済み）

```bash
cd packages/infra
npx cdkd bootstrap --profile dev --region ap-northeast-1 --no-assets
```

bootstrap は状態を置く S3 バケット `cdkd-state-<アカウントID>` と、KMS キー `alias/cdkd-noecho-mac` を作る。KMS キーは月 1 ドルかかり、オプションでは外せない。`--no-assets` を付けたので、Lambda のコードは既存の CDK bootstrap バケットに置かれる。`cdk gc` を実行するとこのコードが消される可能性があるが、もう一度デプロイすれば戻る。

## デプロイ

```bash
NOTIFY_EMAIL=<通知先のメールアドレス> npm run deploy
```

`scripts/deploy.sh` が UI をビルドし、続けて `cdkd deploy TrackerStack` を実行する。変更がなければ 1 秒ほどで終わる。

二つの値を省略すると、デプロイ済みのものが消える。スクリプトはそれを防ぐために、次の順で処理する。

- `NOTIFY_EMAIL` がなければ、何もせずに止まる。省略してデプロイすると SNS のメール購読が削除されるからだ
- デプロイの前に必ず UI をビルドする。`packages/web/dist` がないままデプロイすると、UI の配置（`BucketDeployment`）がスタックから外れるからだ

プロファイルとリージョンは `AWS_PROFILE`、`AWS_REGION` で変えられる。cdkd のオプションは後ろに付ければそのまま渡る（例: `npm run deploy -- --dry-run`）。

初めてデプロイしたときは、SNS から購読確認のメールが届く。「Confirm subscription」を押すまで通知は届かない。

### 環境ごとの設定

ドメインと Cognito の設定は `packages/infra/cdk.json` の `context` にある。

| キー | dev の値 | 意味 |
|---|---|---|
| `cognitoDomainPrefix` | `sbom-tracker-dev` | Cognito のログイン画面のドメイン。リージョン内で一意 |
| `dlqAlarms` | `false` | DLQ の CloudWatch アラームを作るか。省略すると作る。dev では費用を抑えるために作らない |
| `domainName` | `sbom-tracker.dev.devtools.site` | UI のドメイン。API は `api.` を前に付けたもの |
| `hostedZoneId` / `hostedZoneName` | `dev.devtools.site` のゾーン | DNS レコードと、API 用証明書の DNS 検証に使う |
| `webCertificateArn` | `*.dev.devtools.site` の証明書（us-east-1） | CloudFront 用。dev の他のアプリと共用 |
| `githubOidcProviderArn` | アカウントにある GitHub の OIDC プロバイダー | CI 用ロールの信頼先。プロバイダーは作らず、既存のものを使う |
| `githubSubjectPattern` | `repo:kter/*` | ロールを引き受けられる GitHub のリポジトリ |

ドメインの 4 つの値は、全部そろえるか、全部外すかのどちらかにする。全部外すと、CloudFront と API Gateway の既定のドメインで動く。 GitHub の 2 つの値も同じで、全部外すと CI 用のロールを作らない。ロールの ARN はデプロイの出力（`TrackerStack.CiRoleArn`）にある。

### cdkd で困ったとき

cdkd は CloudFormation を通さずに AWS の API を直接呼ぶ、開発・検証向けのツールだ。本番に出すときや、cdkd で解決できない問題が出たときは、`npx cdkd export` でスタックを CloudFormation に引き渡し、以後は `npx cdk deploy` を使う。cdkd の状態を残したまま `cdk deploy` を実行すると、同じ構成のリソースがもう一組作られ、ドメインのように名前が固定のリソースで失敗する。必ず export を先に行う。

## E2E テスト

`packages/e2e` の Playwright のテストは、デプロイ済みの dev 環境に本物のログインで入り、SBOM の取り込みから分析、プロジェクトの削除までを一通り操作する。テスト用のプロジェクトは最後に自分で消す。

```bash
scripts/create-e2e-user.sh            # 初回だけ。E2E 用ユーザーを作り、パスワードを SSM に保存する
npx -w @sbom-tracker/e2e playwright install chromium   # 初回だけ
npm run e2e -w @sbom-tracker/e2e
```

E2E 用ユーザーは `e2e@sbom-tracker.invalid` で、パスワードは SSM の `/sbom-tracker/dev/e2e-password`（SecureString）にある。テストは `dev` プロファイルで SSM からパスワードを読み、SBOM を S3 に直接置く。スクリプトをもう一度実行すると、パスワードを作り直す。

## ユーザーの追加

セルフサインアップは無効にしてある。ユーザーは管理者が作る。

```bash
aws cognito-idp admin-create-user --profile dev --region ap-northeast-1 \
  --user-pool-id <UserPoolId> \
  --username <メールアドレス> \
  --user-attributes Name=email,Value=<メールアドレス> Name=email_verified,Value=true \
  --desired-delivery-mediums EMAIL
```

仮パスワードが書かれた招待メールが届き、初回ログインで新しいパスワードを設定する。`UserPoolId` はデプロイの出力（`TrackerStack.UserPoolId`）にある。

## 運用

### 処理できなかったメッセージ

取り込みと解析のキューには DLQ を付けてある。5 回失敗したメッセージは DLQ に移る。`dlqAlarms` が有効な環境では、DLQ にメッセージが入ると CloudWatch のアラームが鳴り、通知と同じ SNS トピックからメールが届く。DLQ が空に戻ったときにもメールが届く。dev ではアラームを作らないので、次のコマンドで確かめる。

```bash
aws sqs get-queue-attributes --profile dev --region ap-northeast-1 \
  --queue-url <IngestDLQUrl または AnalyzeDLQUrl> \
  --attribute-names ApproximateNumberOfMessages
```

URL はデプロイの出力にある。0 でなければ、該当する Lambda（`TrackerStack-Ingest...` または `TrackerStack-Analyze...`）のログを CloudWatch Logs で確かめる。ログの保持期間は 14 日だ。

解析できない SBOM（形式が違う、壊れている）は、エラーではなくログに警告を残して読み飛ばす。DLQ には入らない。

### 再スキャン

EventBridge Scheduler が毎日 18:00 UTC（03:00 JST）に再スキャンの Lambda を呼ぶ。全パッケージを 1000 件ずつ解析キューに積み、解析の Lambda は同時実行 2 で OSV.dev に問い合わせる。手動で回したいときは、再スキャンの Lambda をそのまま実行すればよい。

```bash
aws lambda invoke --profile dev --region ap-northeast-1 \
  --function-name <TrackerStack-Rescan... の関数名> /dev/null
```

### 削除

```bash
cd packages/infra
AWS_REGION=ap-northeast-1 npx cdkd destroy TrackerStack --profile dev
```

DynamoDB テーブル、S3 バケット（中身ごと）、Cognito のユーザープールも消える。dev 用の設定なので、どのリソースにも削除保護は付けていない。
