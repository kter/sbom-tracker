# SBOM Tracker

CycloneDX の SBOM を受け取り、含まれるパッケージの脆弱性を OSV.dev で照合して追跡するアプリ。Dependency-Track の主要機能を、AWS のサーバーレス構成で作り直している。使っていない時間の費用は、ストレージ代と cdkd の KMS キー（月 1 ドル）程度に収まる。

- UI: https://sbom-tracker.dev.devtools.site
- API: https://api.sbom-tracker.dev.devtools.site

設計の詳細（構成図、DynamoDB のテーブル設計、API 一覧）は [docs/design.md](docs/design.md)、デプロイと運用の手順は [docs/deploy.md](docs/deploy.md) にある。

## できること

- プロジェクトを作り、CI から CycloneDX JSON（1.2〜1.7）をアップロードする
- アップロードされた SBOM のコンポーネントを OSV.dev に照会し、脆弱性を Finding として記録する
- 毎日 03:00（JST）に全パッケージを照会し直し、新しく見つかった脆弱性をメールで通知する
- UI で Finding を確認し、対応不要なものを抑制（suppress）する

CycloneDX XML、SPDX、ポリシー評価、ライセンス違反の検知、VEX には対応していない。

## 構成

| パス | 中身 |
|---|---|
| `packages/core` | AWS に依存しないロジック。SBOM の解析、purl の正規化、OSV クライアント、差分計算 |
| `packages/functions` | Lambda ハンドラー（API、API キーのオーソライザー、取り込み、解析、再スキャン）と DynamoDB アダプター |
| `packages/infra` | AWS CDK のスタック。デプロイには cdkd を使う |
| `packages/web` | React の SPA。Cognito でログインする |
| `scripts/deploy.sh` | UI をビルドしてから cdkd でデプロイするスクリプト |

## 開発

Node.js 22.12 以上が要る。

```bash
npm install
npm run typecheck   # 全パッケージの型チェック
npm test            # 全パッケージのテスト
npm run build       # UI のビルド（packages/web/dist）
```

UI をローカルで動かすときは、デプロイ済みの値を `packages/web/public/config.json` に置いてから `npm run dev -w @sbom-tracker/web` を実行する。値は `https://sbom-tracker.dev.devtools.site/config.json` と同じでよい。`http://localhost:5173` は Cognito のコールバック URL と API の CORS に登録済みなので、ローカルの UI から dev の API とログインがそのまま使える。`config.json` は `.gitignore` に入れてある。

## CI から SBOM を送る

1. UI の「API keys」でキーを発行する。キーは発行時に一度だけ表示される
2. UI でプロジェクトを作る
3. CI で SBOM を作り（syft や cdxgen など）、次のように送る。プロジェクトの画面の「Upload from CI」に、プロジェクト ID を埋めた同じコマンドが出る

```bash
URL=$(curl -fsS -X POST -H "x-api-key: $SBOM_API_KEY" \
  "https://api.sbom-tracker.dev.devtools.site/v1/projects/<projectId>/bom-uploads" | jq -r -e '.url') &&
curl -fsS -X PUT -H 'content-type: application/json' --data-binary @bom.json "$URL"
```

アップロードが終わると、S3 のイベント通知から取り込みと照合が自動で始まる。結果は数秒から数十秒で UI に出る。

API キーは全プロジェクトに対して有効で、プロジェクトごとに権限を分ける仕組みはない。削除したキーも、オーソライザーのキャッシュが切れるまでの最大 5 分は通る。
