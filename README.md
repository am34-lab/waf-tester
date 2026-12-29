# WAF Detection Tester

Python (Flask) ベースのWAF(Web Application Firewall)検知テストツール。
[gotestwaf](https://github.com/wallarm/gotestwaf) のOWASPテストケースをベースにしたペイロードを使用し、WAFの検知能力をブラウザからテストします。

サーバーサイド (Python) からリクエストを送信するため、CORS やMixed Contentの制約を受けません。

> **注意**: このツールは許可されたセキュリティテスト専用です。許可なく第三者のシステムに対して使用しないでください。

## セットアップ

### 必要なもの

- Git
- Python 3.9+

### 1. コードを取得

```bash
git clone https://github.com/am34-lab/waf-tester.git
cd waf-tester
```

以降のコマンドは、この `waf-tester` フォルダーで実行します。

### 2. インストール

macOS / Linux:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

Windows (PowerShell):

```powershell
py -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

> `.venv\Scripts\Activate.ps1` で「スクリプトの実行が無効」と出る場合は、一度だけ次を実行してから再試行してください。
>
> ```powershell
> Set-ExecutionPolicy -Scope CurrentUser RemoteSigned
> ```

WSL (Ubuntu など):

Linux と同じ手順です。`python3 -m venv` でエラーが出る場合は、先に venv パッケージを入れてください。

```bash
sudo apt update && sudo apt install -y python3-venv
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

> WSL では、プロジェクトを `/mnt/c/...` ではなく WSL のホーム (`~`) 以下に置くと、動作が速く権限の問題も避けられます。

### 3. 起動

```bash
python app.py
```

ブラウザで `http://localhost:5000` を開きます。終了するときは `Ctrl+C` を押します。WSL の場合も、Windows 側のブラウザから `http://localhost:5000` を開けます。

次回からは、`waf-tester` フォルダーで仮想環境を有効にして (`source .venv/bin/activate`、Windows は `.venv\Scripts\Activate.ps1`)、`python app.py` を実行します。

ツールには認証がないため、起動したコンピューターからのみ接続できます。別のコンピューターから使う場合は、公開せずに SSH トンネルを使用してください。

```bash
ssh -N -L 5000:localhost:5000 USER@HOST
```

### 更新

```bash
git pull
pip install -r requirements.txt
```

## AWS WAF 検証環境 (CloudFormation)

`cloudformation.yaml` で、AWS WAF を適用した ALB と、このツールを動かす EC2 を作成できます。ALB は WAF を通過したリクエストすべてに 200 を返します。

必要なものは、設定済みの AWS CLI と、デプロイ先リージョンの EC2 キーペアです。ツールは EC2 が自動で取得するため、手元でのインストールと起動は不要です。

> **権限について**: CLI 利用者に EC2・ALB・WAF の作成権限が直接なく、CloudFormation のサービスロール経由でリソースを作成する構成の場合は、`--role-arn` でそのロールを渡してください。付けないと権限不足で失敗します。ロールには、このテンプレートが作成するリソース (EC2・ALB・WAF・VPC・CloudWatch Logs など) の作成権限が必要です。

テンプレートを使うので、先に「1. コードを取得」を済ませ、`waf-tester` フォルダーで実行します。

```bash
aws cloudformation deploy \
  --template-file cloudformation.yaml \
  --stack-name waf-test \
  --parameter-overrides KeyPairName=YOUR_KEY AllowedSSHCidr=YOUR_IP/32 \
  --role-arn arn:aws:iam::<ACCOUNT_ID>:role/<CFN_SERVICE_ROLE>
```

`--role-arn` は、CLI 利用者自身に EC2・ALB・WAF の作成権限があり、その利用者の権限で直接デプロイできる場合は不要です。

### IAM ポリシーの例

`iam/` に、この構成で使う IAM ポリシーの例を置いています。アカウント ID は `<ACCOUNT_ID>` に置き換えてあるので、自分のアカウント ID を入れて使ってください。リージョンは `ap-northeast-1` 前提です（別リージョンに展開する場合は ARN 内のリージョンも読み替えてください）。

| ファイル | 用途 |
|---------|------|
| `iam/cli-user-policy.json` | CLI 利用者に付与する権限。スタック操作、テンプレート検証、`iam:PassRole`（CloudFormation ロールのみ）、AMI パラメータとキーペアの参照 |
| `iam/cfn-role-policy.json` | CloudFormation サービスロールに付与する権限。EC2・ALB・WAF・CloudWatch Logs などリソースの作成・削除 |
| `iam/cfn-role-trust-policy.json` | 同ロールの信頼ポリシー（`cloudformation.amazonaws.com` からの `sts:AssumeRole` を許可）|

現在の `cloudformation.yaml` が作成するリソースに合わせた内容ですが、テンプレートを変更した場合は権限の過不足を見直してください。

完了したら、接続に必要な情報を表示します。

```bash
aws cloudformation describe-stacks --stack-name waf-test --query "Stacks[0].Outputs"
```

ツールには認証がないため、外部には公開していません。出力の `TunnelCommand` で SSH トンネルを張り、`http://localhost:5000` を開いて `ALBDNS` をターゲットに指定します。WAF のログは CloudWatch Logs の `WAFLogGroupName` に出力されます。

稼働中は料金がかかるため、終了後は `aws cloudformation delete-stack --stack-name waf-test` で削除してください。

## Usage

### 1. ターゲットを設定

| 項目 | 説明 | 例 |
|------|------|----|
| Target URL / IP | テスト対象のURL or IP | `http://192.168.1.100` |
| Port | ポート番号 | `80`, `443`, `8080` |
| Path | リクエストパス | `/`, `/api/v1/search` |
| HTTP Method | HTTPメソッド (`All` で GET と POST の両方) | `GET`, `POST`, `PUT`, `PATCH`, `All` |
| Request Delay | リクエスト間隔 (ms) | `200` |
| Timeout | リクエストタイムアウト (秒) | `10` |
| Custom Headers | カスタムヘッダー (1行1つ) | `Authorization: Bearer token` |

### 2. 攻撃カテゴリを選択

以下の18カテゴリから任意に選択できます:

| カテゴリ | 内容 | ペイロード数 |
|----------|------|-------------|
| SQLi | SQLインジェクション | 15 |
| XSS | クロスサイトスクリプティング | 22 |
| RCE | リモートコード実行 | 12 |
| Path Traversal | パストラバーサル | 9 |
| Shell Injection | シェルインジェクション | 7 |
| NoSQL Injection | NoSQLインジェクション | 8 |
| XXE | XML外部エンティティ | 6 |
| SSTI | サーバーサイドテンプレートインジェクション | 7 |
| LDAP Injection | LDAPインジェクション | 5 |
| CRLF | CRLFインジェクション | 7 |
| SSI | サーバーサイドインクルード | 4 |
| Mail Injection | メールインジェクション | 4 |
| File Upload | 拡張子や Content-Type を偽装したファイルのアップロード | 14 |
| Spring/OGNL | Spring / Struts の式・テンプレートインジェクション | 8 |
| Shellshock | Bash 環境変数経由の RCE (主にヘッダー) | 5 |
| GraphQL | introspection・バッチ・操作へのインジェクション | 7 |
| Prototype Pollution | JSON の `__proto__` / constructor 汚染 | 5 |
| HTTP Header | Host 偽装・XFF・URL 上書きなど悪意あるヘッダー値 | 9 |

**Legitimate** タブでは、攻撃に似た正常な入力 (`O'Brien`、SQLに触れた文章、HTMLやJSONなど) を送り、誤検知を測定します。既定で選択されており、攻撃より先に1回ずつ送信します。

### 3. エンコーディングを選択

ペイロードに適用するエンコーディングを選択します。複数選択可能で、選択した数だけリクエスト数が倍増します。

- **Plain** — エンコードなし (パラメータの区切りになる `&` `+` `#` などのみエスケープ)
- **URL Encode** — URLエンコード
- **Double URL** — 二重URLエンコード
- **Base64** — Base64エンコード
- **Unicode** — 全文字を `\uXXXX` 形式にエスケープ
- **Mixed Case** — 英字の大小を交互にする (`SeLeCt`)。大小を区別するシグネチャの回避を試す
- **Whitespace** — 空白をタブに置き換える。キーワード境界に頼るルールの回避を試す
- **HTML Entity** — 各文字を `&#NN;` に変換する。XSS シグネチャの回避を試す

### 4. インジェクションポイントを選択

ペイロードを挿入する箇所を指定します:

- **All** — 以下のすべてを順に試し、カテゴリとインジェクションポイントごとの Block Rate を表で比較
- **Body Parameter** — `test=<payload>` としてリクエストボディに挿入 (HTTP Method が GET の場合は POST で送信)
- **JSON Body** — `{"test": "<payload>"}` として送信。NoSQL Injection の `{"$ne": 1}` などは文字列ではなくオブジェクトとして送信し、Unicode は JSON のエスケープとして送信
- **XML Body** — `<root><test><payload></test></root>` として送信
- **File Upload** — `test.txt` の内容として multipart/form-data で送信
- **URL Parameter** — `?test=<payload>` としてURLクエリに挿入
- **Header** — `X-Test: <payload>` ヘッダーに挿入
- **Cookie** — `Cookie: test=<payload>` に挿入
- **URL Path** — URLパスの末尾に挿入

次のカテゴリは、インジェクションポイントとエンコーディングの選択にかかわらず、実際の攻撃と同じ形式で1回ずつ送信します。

- **XXE** — 本文全体を XML (`application/xml`) として送信
- **GraphQL / Prototype Pollution** — 本文全体を JSON として送信
- **HTTP Header** — 各ペイロードを指定のヘッダーに設定して送信
- **File Upload / WP-ShellUpload** — multipart/form-data のファイルとして送信
- **WP-XMLRPC / WP-LoginBrute / AWS-BotControl-UA** — それぞれ専用の形式で送信
- **WordPress のパス系 (Enumeration / PathTraversal / PluginExploit)** — HTTP Method の選択にかかわらず GET で送信

JSON / XML / ファイルの中身は通常 URL デコードされないため、これらと URL Encode を組み合わせると、無害な文字列を見逃しとして数えることがあります。All ではこの組み合わせ (ヘッダーを含む) を自動で除外します。

All はリクエスト数が大幅に増えます (初期設定で約1,450件)。WAF のレート制限を超えると、検知ではない Blocked が混ざるため、Request Delay を 200ms 以上にすることをお勧めします。

### 5. テスト実行

**Start Test** をクリックするとテストが開始されます。

- サーバーからストリーミングでリアルタイムに結果が返されます
- プログレスバーと統計情報がリアルタイムに更新されます
- 各リクエストの結果は **Blocked** / **Passed** / **Error** に分類されます
- **Stop Test** でいつでも中断できます

### 6. 結果の確認・エクスポート

- **All / Blocked / Passed** ボタンで結果をフィルタリング
- **Export CSV** で結果をCSVファイルとしてダウンロード
- **Download Report** でレポート (集計・挿入箇所別・すり抜け・誤検知) を HTML ファイルとして保存

## API エンドポイント

| エンドポイント | メソッド | 説明 |
|---------------|---------|------|
| `/` | GET | Web UI |
| `/api/categories` | GET | 攻撃カテゴリ一覧と件数を取得 |
| `/api/test` | POST | 単発テスト実行 |
| `/api/test/batch` | POST | バッチテスト実行 (NDJSON ストリーミング) |

## 判定ロジック

| レスポンス | 判定 |
|-----------|------|
| HTTP 403, 406, 429, 493 | Blocked |
| `x-amzn-waf-action` ヘッダーあり (AWS WAF の CAPTCHA / Challenge) | Blocked |
| レスポンスボディにWAFのブロック画面特有の文言を含む (`Request blocked` 等) | Blocked |
| 上記以外の HTTP 5xx (アプリ障害と区別できないため) | Error |
| 上記以外の正常レスポンス | Passed |
| ネットワークエラー / タイムアウト | Error |

Block Rate は `Blocked / (Blocked + Passed)` で計算し、Error とレート制限テストは含めません。
False Positive は、正常リクエストのうち Blocked になった割合です。

### 攻撃なしのリクエストとの比較

リクエストの形式 (パラメータ、XML、ファイル、User-Agent、パス、XML-RPC、ログイン) ごとに、最初に無害なリクエストを送ります。

- 無害なリクエストも Blocked になる場合、同じ HTTP ステータスの Blocked は WAF の検知とは言えないため Error にします
- 攻撃の送信後に無害なリクエストが Blocked に変わった場合は、IP の遮断などで Block Rate が実際より高い可能性があるため警告します
- 特定のパス (`/.htaccess` など) だけをアプリやWebサーバーが拒否する場合は区別できません

## アーキテクチャ

```
Browser (UI)  <---->  Flask Server (Python)  <---->  Target WAF
                        port 5000
```

- フロントエンド: HTML/CSS/JavaScript (templates/index.html)
- バックエンド: Python Flask (app.py)
- HTTP リクエスト: Python `requests` ライブラリ (サーバーサイド)
- 結果配信: NDJSON ストリーミング
