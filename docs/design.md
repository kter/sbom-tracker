# サーバーレス版 SBOM 脆弱性トラッカー 設計

Dependency-Track の主要機能を、AWS 上で「使っていないときの費用がほぼゼロ」になる構成で作り直す。

## 前提

- 言語: TypeScript（Node.js 22 の Lambda）
- IaC: AWS CDK（TypeScript）。デプロイは CloudFormation を通さない [cdkd](https://github.com/go-to-k/cdkd)（`@cdkd/cli`）で行う。cdkd は開発・検証向けで本番は非推奨なので、本番に出す段階で `cdk deploy` へ戻すか `cdkd export` で CloudFormation に引き渡す
- CDK のコードは cdkd 向けに曲げず、通常の L2 コンストラクトで書く（S3 イベント通知は `addEventNotification`、UI の配置は `BucketDeployment`）。cdkd でデプロイできない箇所が出たら、コードは変えずに `cdk deploy` に切り替える
- 利用者: 自分と少人数チーム。Cognito に数名登録する。CI は GitHub Actions の OIDC で IAM ロールを引き受け、SBOM を S3 に直接置く（API キーは持たない）
- 待機中に課金されるサービスは使わない: NAT Gateway、ALB、RDS、Secrets Manager、KMS のカスタマー管理キー、VPC 内 Lambda
- 残る固定費はストレージ（S3、DynamoDB）と、独自ドメインを使う場合の Route 53 のみ

## 範囲

1. プロジェクトの作成と、CycloneDX SBOM（JSON）のアップロード
2. コンポーネントの一覧と、OSV.dev による脆弱性の照合
3. 日次の再スキャンと、新しい脆弱性が見つかったときの通知
4. 本家と同じ三つのポートフォリオ画面: Components、Vulnerabilities、Vulnerability Audit（Finding ごとの分析と監査履歴）
5. CVSS v4.0 と v3.x の基本スコアの計算

後回し: CycloneDX XML、SPDX、ポリシー評価、ライセンス違反、VEX、CVSS の脅威・環境スコア、EPSS、KEV、SSO。CI から Finding を読む API も持たない（結果はメールと UI で確認する）。

## 構成

```
UI (S3+CloudFront) ──(Cognito ID token)──> API Gateway HTTP API ──> Lambda (api) ──> DynamoDB (single table)
GitHub Actions ──OIDC──> IAM role (s3:PutObject on sboms/*)
GitHub Actions ──PutObject──> S3 (sboms/{projectId}/{uploadId}.json) ──event notification──> SQS (ingest) ──> Lambda (ingest) ──> SQS (analyze) ──> Lambda (analyze) ──> OSV.dev
EventBridge Scheduler (daily) ──> Lambda (rescan-dispatch) ──> SQS (analyze)
Lambda (analyze) ── 新規・再オープンの finding ──> SNS topic（メール。Slack は MVP では扱わない）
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
| Vulnerability（OSV のキャッシュ） | `VULN#{vulnId}` | `META` | `VULNS` | `{published または modified}#{vulnId}` |
| AuditEntry（分析の監査履歴） | `PROJECT#{projectId}` | `AUDIT#{purl}#{vulnId}#{時刻}#{乱数}` | — | — |
| ProjectName（名前と版の一意性を守る番兵） | `PROJECTNAME#{sha256(name,version)}` | `META` | — | — |
| AliasMerge（別名をまとめるときの作業記録） | `PROJECT#{projectId}` | `MERGE#{purl}` | — | — |

- Finding の状態は `open` / `resolved`（SBOM からコンポーネントが消えた、または OSV が報告しなくなった）の二つで、システムだけが付け外しする
- 分析は本家と同じ五項目（状態、正当化、対応、詳細、抑制）を Finding のアイテムに持つ。`resolved` から `open` に戻っても分析は引き継がれる。値を変えると本家の `AnalysisCommentFormatter` と同じ文言の履歴が AuditEntry に積まれ、記録者はログインユーザーのメールアドレス（ID トークンの `email`）になる
- Project の `openFindingCount` は、`open` で抑制していない Finding の数。抑制した Finding は通知しない
- OSV は同じ問題を複数の ID で返すことがある（GHSA と PYSEC など）。同じ purl について返った ID を、`aliases` の直接の参照と共通の別名（CVE など）でまとめ、1 つの Finding にする。Finding のキーにはまとめ先の ID（GHSA、PYSEC、CVE、その他の順に優先し、同順位は辞書順）を使い、ほかの ID と別名は Finding の `aliases` に持つ。重大度とスコアはまとめ先のものを使い、まとめ先が `UNKNOWN` ならスコアの最も高い ID のものを使う
- まとめ先が変わったとき（OSV に後から GHSA が加わったときなど）、古い ID の Finding は解析の中で消す。分析や監査履歴があり、まとめ先にまだ分析がなければ、それらをまとめ先へ引き継ぐ。監査履歴のコピーは AliasMerge の記録を先に書いてから行うので、途中で止まっても次の解析で再開する
- まとめられた側の脆弱性キャッシュには `canonicalId` を付け、Vulnerabilities の一覧から外す。詳細画面はまとめ先へのリンクを出す
- SBOM の取り込みは、Project の `ingestLeaseToken` / `ingestLeaseUntil` でプロジェクト単位に排他する。S3 の `eventTime` が `lastBomAt` より古い SBOM は取り込まない
- 通知は Finding の `pendingNotification` トークンで少なくとも一度の送信を保証する。SNS への送信が失敗したら、元の SQS メッセージを失敗扱いにして再試行させる
- SQS の二つのキューには DLQ（`maxReceiveCount`）を付け、可視性タイムアウトを Lambda のタイムアウト以上にする。解析できないメッセージはここに落ちる。DLQ には CloudWatch アラームを付け、SNS トピックに通知する（アラーム 2 つで月 0.2 ドル）
- 再スキャンは Package 単位で行い、結果を GSI1 の `PURL#` 逆引きで各プロジェクトの Finding に展開する
- 少人数利用を前提に、`PURLS` のホットパーティションは許容する

## 脆弱性の照合

- `POST https://api.osv.dev/v1/querybatch` に purl を最大 1000 件ずつ送り、脆弱性 ID を得る
- 詳細は `GET https://api.osv.dev/v1/vulns/{id}` で取り、`modified` が変わったときだけ更新する
- バージョンを持たない purl は照合しない
- 重大度は OSV の `database_specific.severity`（GHSA）を優先する。なければ CVSS のベクトルから基本スコアを計算して重大度を決め、どちらもなければ `UNKNOWN` とする。スコアは v4.0 を優先し、なければ v3.x を使う。Finding にも写し、並べ替えに使う
- v4.0 の計算は FIRST の公式計算機（cvss-v4-calculator、BSD-2-Clause）の移植で、丸めも FIRST に合わせる。脅威・環境の評価項目は無視し、基本スコア（CVSS-B）だけを出す
- OSV の影響範囲から導入済みのバージョンに対応する最小の修正版を求め、Finding の `fixedVersion` に保存して、画面と通知メールに表示する
- スコアの計算方法や保存する OSV の項目を変えたら、キャッシュ形式の版を示す `SCORING_VERSION` を上げる。日次の再スキャンで古いキャッシュを OSV から取り直し、open の Finding を更新する

## API

すべて UI 向けで、Cognito の JWT オーソライザーを通る。ルートは GET / POST / PUT / PATCH / DELETE を明示する（`ANY` は OPTIONS にも一致し、CORS のプリフライトをオーソライザーが弾くため）。

- `GET/POST /ui/projects`、`GET/PATCH/DELETE /ui/projects/{projectId}`（名前と版の変更、削除。削除は取り込み中なら 409 で拒み、プロジェクトのパーティションをすべて消す。Package と脆弱性のキャッシュは他のプロジェクトと共有なので残す）
- `GET /ui/projects/{projectId}/components`、`GET /ui/projects/{projectId}/findings`（`state`、`suppressed`）
- `GET/PUT /ui/projects/{projectId}/findings/{findingId}/analysis`
- `GET /ui/components`（`q`）、`GET /ui/component?purl=`
- `GET /ui/vulnerabilities`（`q`、`severity`）、`GET /ui/vulns/{vulnId}`
- `GET /ui/findings`（ポートフォリオ全体。`state`、`suppressed`、`severity`、`analysisState`、`q`、`groupBy=vulnerability`、`offset`、`limit`）。全プロジェクトの Finding を Lambda の中で集めて絞り込む。規模が大きくなったら Finding 用の GSI を足す

## 実装の順序

1. `packages/core` とモノレポの土台（AWS 非依存、単体テスト付き）
2. `packages/functions` と `packages/infra`（`cdk synth` とアサーションテスト、`cdkd diff` / `cdkd deploy --dry-run` での確認）
3. `packages/web`
4. デプロイ手順と運用ドキュメント
