# サーバーレス版 SBOM 脆弱性トラッカー 設計

Dependency-Track の主要機能を、AWS 上で「使っていないときの費用がほぼゼロ」になる構成で作り直す。

## 前提

- 言語: TypeScript（Node.js 22 の Lambda）
- IaC: AWS CDK（TypeScript）。デプロイは CloudFormation を通さない [cdkd](https://github.com/go-to-k/cdkd)（`@cdkd/cli`）で行う。cdkd は開発・検証向けで本番は非推奨なので、本番に出す段階で `cdk deploy` へ戻すか `cdkd export` で CloudFormation に引き渡す
- CDK のコードは cdkd 向けに曲げず、通常の L2 コンストラクトで書く（S3 イベント通知は `addEventNotification`、UI の配置は `BucketDeployment`）。cdkd でデプロイできない箇所が出たら、コードは変えずに `cdk deploy` に切り替える
- 利用者: 自分と少人数チーム。Cognito に数名登録し、CI からは API キーで呼ぶ
- 待機中に課金されるサービスは使わない: NAT Gateway、ALB、RDS、Secrets Manager、KMS のカスタマー管理キー、VPC 内 Lambda
- 残る固定費はストレージ（S3、DynamoDB）と、独自ドメインを使う場合の Route 53 のみ

## MVP の範囲

1. プロジェクトの作成と、CycloneDX SBOM（JSON）のアップロード
2. コンポーネントの一覧と、OSV.dev による脆弱性の照合
3. 日次の再スキャンと、新しい脆弱性が見つかったときの通知
4. 脆弱性を閲覧する簡易 UI

後回し: CycloneDX XML、SPDX、ポリシー評価、ライセンス違反、VEX、監査トレイル、SSO。

## 構成

```
CI ──(API key)──> API Gateway HTTP API ──> Lambda (api)
                         │                     │
UI (S3+CloudFront) ─(Cognito JWT)─┘            ├── DynamoDB (single table)
                                               └── S3 presigned URL 発行
CI ──PUT──> S3 (sboms/{projectId}/{uploadId}.json) ──event notification──> SQS (ingest) ──> Lambda (ingest) ──> SQS (analyze) ──> Lambda (analyze) ──> OSV.dev
EventBridge Scheduler (daily) ──> Lambda (rescan-dispatch) ──> SQS (analyze)
Lambda (analyze) ── 新規 finding ──> SNS topic（メール。Slack は MVP では扱わない）
```

## パッケージ構成（npm workspaces）

| パス | 中身 |
|---|---|
| `packages/core` | AWS に依存しない純粋なロジック。SBOM の解析、purl の正規化、OSV クライアント、finding の差分計算、重大度の判定 |
| `packages/functions` | Lambda ハンドラーと DynamoDB/S3/SQS/SNS のアダプター |
| `packages/infra` | CDK アプリ |
| `packages/web` | React + Vite の SPA |

## データモデル（DynamoDB シングルテーブル）

テーブル名 `Tracker`、キーは `PK` / `SK`、GSI1（`GSI1PK` / `GSI1SK`）。

| エンティティ | PK | SK | GSI1PK | GSI1SK |
|---|---|---|---|---|
| Project | `PROJECT#{projectId}` | `META` | `PROJECTS` | `{name}#{version}` |
| ProjectComponent | `PROJECT#{projectId}` | `COMP#{purl}` | `PURL#{purl}` | `PROJECT#{projectId}` |
| Finding | `PROJECT#{projectId}` | `FINDING#{purl}#{vulnId}` | `VULN#{vulnId}` | `PROJECT#{projectId}` |
| Package（全プロジェクトで一意な purl） | `PURL#{purl}` | `META` | `PURLS` | `{lastCheckedAt}` |
| Vulnerability（OSV のキャッシュ） | `VULN#{vulnId}` | `META` | — | — |
| ApiKey | `APIKEY#{sha256(key)}` | `META` | `APIKEYS` | `{createdAt}` |

| ProjectName（名前と版の一意性を守る番兵） | `PROJECTNAME#{sha256(name,version)}` | `META` | — | — |

- Finding の状態は `open` / `resolved`（SBOM からコンポーネントが消えた、または OSV が報告しなくなった） / `suppressed`（手動）。`resolved` はシステムだけが付け外しし、API からの変更は 409 で拒む
- コンポーネントが消えると `suppressed` の Finding も `resolved` になる。コンポーネントが戻ると `open` で再開し、通知も飛ぶ（抑制は引き継がない）
- SBOM の取り込みは、Project の `ingestLeaseToken` / `ingestLeaseUntil` でプロジェクト単位に排他する。S3 の `eventTime` が `lastBomAt` より古い SBOM は取り込まない
- 通知は Finding の `pendingNotification` トークンで少なくとも一度の送信を保証する。SNS への送信が失敗したら、元の SQS メッセージを失敗扱いにして再試行させる
- SQS の二つのキューには DLQ（`maxReceiveCount`）を付け、可視性タイムアウトを Lambda のタイムアウト以上にする。解析できないメッセージはここに落ちる
- 再スキャンは Package 単位で行い、結果を GSI1 の `PURL#` 逆引きで各プロジェクトの Finding に展開する
- 少人数利用を前提に、`PURLS` のホットパーティションは許容する

## 脆弱性の照合

- `POST https://api.osv.dev/v1/querybatch` に purl を最大 1000 件ずつ送り、脆弱性 ID を得る
- 詳細は `GET https://api.osv.dev/v1/vulns/{id}` で取り、`modified` が変わったときだけ更新する
- バージョンを持たない purl は照合しない
- 重大度は OSV の `database_specific.severity`（GHSA）を優先し、なければ `severity[]` の CVSS ベクトルを保存して `UNKNOWN` とする

## API（MVP）

CI 向け（`x-api-key` ヘッダー、Lambda オーソライザー）:

- `POST /v1/projects/{projectId}/bom-uploads` → `uploadId` と S3 の署名付き PUT URL を返す。PUT が終わればイベント通知で取り込みが始まる
- `GET /v1/projects/{projectId}/findings`

UI 向け（Cognito JWT オーソライザー）:

- `GET/POST /ui/projects`、`GET /ui/projects/{projectId}`
- `GET /ui/projects/{projectId}/components`、`GET /ui/projects/{projectId}/findings`
- `PATCH /ui/projects/{projectId}/findings/{findingId}`（suppress）
- `GET /ui/vulns/{vulnId}`（影響を受けるプロジェクト一覧付き）
- `POST /ui/api-keys`、`GET /ui/api-keys`、`DELETE /ui/api-keys/{keyId}`

## 実装の順序

1. `packages/core` とモノレポの土台（AWS 非依存、単体テスト付き）
2. `packages/functions` と `packages/infra`（`cdk synth` とアサーションテスト、`cdkd diff` / `cdkd deploy --dry-run` での確認）
3. `packages/web`
4. デプロイ手順と運用ドキュメント
