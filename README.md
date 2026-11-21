# SBOM Tracker

CycloneDX の SBOM を受け取り、含まれるパッケージの脆弱性を OSV.dev で照合して追跡するアプリ。Dependency-Track の主要機能を、AWS のサーバーレス構成で作り直している。使っていない時間の費用は、ストレージ代と cdkd の KMS キー（月 1 ドル）程度に収まる。

- UI: https://sbom-tracker.dev.devtools.site
- API: https://api.sbom-tracker.dev.devtools.site

設計の詳細（構成図、DynamoDB のテーブル設計、API 一覧）は [docs/design.md](docs/design.md)、デプロイと運用の手順は [docs/deploy.md](docs/deploy.md) にある。

## できること

- プロジェクトを作り、GitHub Actions から CycloneDX JSON（1.2〜1.7）を送る
- SBOM のコンポーネントを OSV.dev に照会し、脆弱性を Finding として記録する。重大度、CVSS の基本スコア（v4.0 を優先し、なければ v3.x）、上げるべき修正版も付ける。GHSA と PYSEC のように同じ問題を指す ID は、別名として 1 件にまとめる
- 毎日 03:00（JST）に全パッケージを照会し直す。通知メールでは、新規・再オープンの Finding をプロジェクトごとに確認できる。CVSS スコアや CVE、概要があれば表示し、プロジェクト・脆弱性・Audit の各画面へのリンクを付ける
- 本家と同じ三つの画面で、ポートフォリオ全体を見渡す
  - Components: 全プロジェクトのパッケージを検索し、使っているプロジェクトと脆弱性を見る
  - Vulnerabilities: 取り込んだ脆弱性を重大度や ID で探す
  - Audit: 全プロジェクトの Finding を絞り込み、脆弱性ごとにもまとめる
- Finding ごとに分析（状態、正当化、対応、詳細、抑制）とコメントを残す。変更は監査履歴として記録される
- プロジェクトの名前と版を変える、プロジェクトを消す

CycloneDX XML、SPDX、ポリシー評価、ライセンス違反の検知、VEX には対応していない。

## 構成

| パス | 中身 |
|---|---|
| `packages/core` | AWS に依存しないロジック。SBOM の解析、purl の正規化、OSV クライアント、差分計算 |
| `packages/functions` | Lambda ハンドラー（API、取り込み、解析、再スキャン）と DynamoDB アダプター |
| `packages/infra` | AWS CDK のスタック。デプロイには cdkd を使う |
| `packages/web` | React の SPA。Cognito でログインする |
| `packages/e2e` | dev 環境に対する Playwright の E2E テスト |
| `scripts/deploy.sh` | UI をビルドしてから cdkd でデプロイするスクリプト |

## 開発

Node.js 22.12 以上が要る。

```bash
npm install
npm run typecheck   # 全パッケージの型チェック
npm test            # 全パッケージのテスト
npm run build       # UI のビルド（packages/web/dist）
npm run e2e -w @sbom-tracker/e2e   # dev 環境に対する E2E（dev の AWS 認証情報が要る）
```

GitHub Actions の CI（`.github/workflows/ci.yml`）が、PR と `main` への push のたびに型チェック、テスト、UI のビルド、`cdk synth` を実行する。E2E は dev 環境と AWS の認証情報が要るので CI には含めず、ローカルで実行する。

UI をローカルで動かすときは、デプロイ済みの値を `packages/web/public/config.json` に置いてから `npm run dev -w @sbom-tracker/web` を実行する。値は `https://sbom-tracker.dev.devtools.site/config.json` と同じでよい。`http://localhost:5173` は Cognito のコールバック URL と API の CORS に登録済みなので、ローカルの UI から dev の API とログインがそのまま使える。`config.json` は `.gitignore` に入れてある。

## CI から SBOM を送る

GitHub Actions が OIDC で IAM ロールを引き受け、SBOM を S3 に直接置く。API キーのような秘密情報は要らない。引き受けられるのは `kter` 配下のリポジトリで、権限は SBOM バケットの `sboms/` 以下への書き込みだけだ。

1. UI でプロジェクトを作る
2. プロジェクト画面の「CI upload」に出るワークフローを、対象リポジトリの `.github/workflows/` に置く。ロール ARN、バケット名、プロジェクト ID は埋め込まれた状態で表示される

置いた SBOM は S3 のイベント通知から自動で取り込まれ、数秒から数十秒で UI に結果が出る。syft は既定で開発用の依存（`devDependencies`）を SBOM に入れない。監視するのは出荷するものだけと決めているので、この既定のまま使う。開発用の依存の脆弱性は Dependabot で見る。このリポジトリ自身も [.github/workflows/sbom.yml](.github/workflows/sbom.yml) で SBOM を送っている。こちらは値を直接書かず、リポジトリの Variables（`SBOM_CI_ROLE_ARN`、`SBOM_BUCKET`、`SBOM_PROJECT_ID`）から読む。

ロールはどのプロジェクト ID にも SBOM を置けるので、`kter` のリポジトリ同士なら他のプロジェクトにも書き込める。少人数で使う前提の割り切りだ。
