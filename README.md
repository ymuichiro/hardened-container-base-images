# Secure Runtime Base Images for Azure App Service

Azure App Service for Containers（Linux / `linux/amd64`）向けの、セキュリティ強化済みベースイメージです。
Python および Node.js のアプリケーションイメージで `FROM` して利用することを前提としています。

## 特徴と保護範囲

アプリケーションに**任意ファイル読み取り（ディレクトリトラバーサル等）の脆弱性が存在した場合でも、OSレベルで機密情報の漏えいを抑止**します。

* **許可領域外の読み取り遮断（Landlock）**: アプリケーションや言語ランタイムの実行に必要なパス以外のファイル読み取り・ディレクトリ一覧の取得をカーネルレベルで拒否します。
* **環境変数・メモリの保護（Dumpable / procfs制御）**: `/proc/self/environ` や `/proc/self/mem` 経由での環境変数（シークレット等）およびプロセスメモリの読み取りをブロックします。
* **最小権限での実行**: 非特権ユーザー（`UID/GID 10001`、Capability 0）で動作し、特権昇格（`no_new_privs`）を抑止します。
* **起動時の検証**: ランチャーが Landlock の設定や共有ライブラリの解決に失敗した場合、終了コード `78` で停止します。Python・Node.js の起動後に、共有ライブラリが Dumpable の設定と procfs の拒否を確認します。

> **スコープ外の事項（本イメージが防がないもの）**
>
> 任意コード実行（RCE）そのもの、RCE下での通常の環境変数APIによる値取得、DoS攻撃、およびファイル書き込み・削除の独自制限は対象外です（書き込み等は通常のOSファイルパーミッションに従います）。

Landlock ABI 3 以上を利用できる Linux ホストと、同梱の glibc を使う実行ファイルが必要です。
派生イメージでは `ENTRYPOINT` と非 root ユーザー設定を継承し、実行ファイル、環境変数、マウントを管理者が管理してください。
共有ライブラリの事前検査は依存関係の解決を確認します。実際の適用は、アプリの起動ログ `[hardening] OK: Dumpable=0, procfs denied` で確認できます。

## 含まれるもの

Debian 13 Slim (glibc) をベースに、最小限のランタイムと保護ランチャーのみで構成されています。パッケージマネージャの依存解決やアプリ本体は含まれません。

* **共通ベース (`base`)**: Debian 13 Slim、非rootユーザー設定、Landlock/Dumpableを適用するランチャーおよび共有ライブラリ（`security/hardening.c`）
* **Python ランタイム (`python`)**: 共通ベース + Python ランタイム
* **Node.js ランタイム (`node`)**: 共通ベース + Node.js ランタイム

### 読み取りが許可される領域

以下のパス以外は、原則として読み取りが拒否されます（`/etc` 全体、`/proc`、`/sys`、`/home` などは不可）。
許可領域の配下はアプリから読み取れます。保護したい秘密ファイルは許可領域に配置したり、マウントしたりしないでください。

| パス | 用途 |
|---|---|
| `/app` | アプリケーションコード、依存パッケージ |
| `/opt/venv` | Python 仮想環境（存在する場合） |
| `/tmp` | 一時ファイル |
| `/usr/bin`, `/usr/local/bin` | 言語ランタイム、標準コマンド |
| `/usr/lib`, `/usr/local/lib` | 共有ライブラリ、標準ライブラリ |
| `/usr/share/zoneinfo`, `/usr/share/ca-certificates`, `/usr/share/locale` | タイムゾーン、CA証明書、ロケール |
| `/etc/ssl/certs`, `/etc/ssl/openssl.cnf` | TLS/SSL 証明書および設定 |
| `/etc/ld.so.cache`, `/etc/nsswitch.conf`, `/etc/resolv.conf`, `/etc/hosts`, `/etc/gai.conf`, `/etc/host.conf`, `/etc/localtime` | 動的リンク、名前解決、時刻設定 |
| `/dev/null`, `/dev/zero`, `/dev/urandom`, `/dev/random` | 基本デバイス |

## クイックスタート

### GHCR のイメージを使う

GHCR パッケージの公開後は、派生アプリの Dockerfile で以下のいずれかを指定できます。
運用時は、動作確認済みイメージの `@sha256:...` を `FROM` に指定すると、再ビルド時にも同じイメージを取得できます。

```dockerfile
FROM ghcr.io/ymuichiro/secure-runtime-base-images-for-azure-app-service-python:latest
COPY --chown=0:10001 --chmod=0440 app.py /app/app.py
CMD ["/usr/bin/python3", "/app/app.py"]
```

```dockerfile
FROM ghcr.io/ymuichiro/secure-runtime-base-images-for-azure-app-service-node:latest
COPY --chown=0:10001 --chmod=0440 app.js /app/app.js
CMD ["/app/app.js"]
```

### ローカルでビルドする

Docker Buildx（Bake）で、共通ベースから Python・Node.js 向けの `linux/amd64` イメージをビルドします。
起動確認は対象アーキテクチャの Linux 環境で実施してください。

```bash
docker buildx bake --load
docker run --rm hardening:python /usr/bin/python3 --version
docker run --rm hardening:node --version
```

## GHCR への公開手順

1. `docker buildx bake --no-cache --load` で候補を作成し、Docker Scout で各イメージを検査します。例は `docker scout cves --only-severity critical,high local://hardening:python` です。
2. 検査結果を確認した上で、GitHub Actions の **Build and publish runtime images** を `main` から手動実行します。ワークフローは Dockerfile のビルドチェックとコンテナの起動確認を通過した両イメージを、`sha-<コミット SHA>` と `latest` で登録します。共通ベースはビルド内で使います。
3. 初回登録後、Packages で Python・Node.js 両方のパッケージを Public に設定します。リポジトリとパッケージの公開設定は個別に管理されます。 [GitHub Docs](https://docs.github.com/en/packages/learn-github-packages/configuring-a-packages-access-control-and-visibility)
4. GHCR にログインしていない Docker 環境で、両方の `docker pull --platform linux/amd64` が成功することを確認します。

毎回の手動ビルドで Debian パッケージを取り直します。Debian・Node.js の上流イメージと Dockerfile フロントエンドを更新する際は、Dockerfile のダイジェストを更新して再ビルドしてください。Node.js の実行ファイルは上流イメージから取得するため、Debian の APT 更新とは別に更新します。
