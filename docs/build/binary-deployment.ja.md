[English](binary-deployment.md) | [日本語](binary-deployment.ja.md)

# ビルドと配置

この文書では、現在の実装を 1 台の Linux ホストで動かす手順を説明します。
設定キーの意味と範囲、コマンド、シグナル、ログ、監視については、[運用リファレンス](../operations/operator-reference.ja.md) を参照してください。
管理プロセスの設定と API は、[管理リファレンス](../operations/admin-reference.ja.md) にあります。

この文書に出てくるパス（`/opt/tukuyomi-core`、`/etc/tukuyomi-core`、`/var/lib/tukuyomi-core`）と OS ユーザーの名前（`tukuyomi`）は例です。
設定に書くパスはどれも絶対パスにします。
`.`・`..`・空の要素・末尾の `/` を含むパスは受け付けません。

## 構成要素

| 構成要素 | 内容 |
|---|---|
| `tukuyomi-proxy`（Rust、`proxy/`） | HTTP/HTTPS のリクエストを受信して転送します。検査カーネル（`kernel/`、Rust のライブラリ）を組み込み、検査プロセスの起動・停止・再起動を受け持ちます。同じ実行ファイルに、ルールストアのコマンド（`rules`）、managed 設定のコマンド（`managed`）、IP レピュテーションのリストのコマンド（`reputation import` と `reputation fetch`。管理画面のための `reputation serve` を含みます）、通知プロセスとその試験（`notify`）、証明書のコマンド（`acme renew`。管理画面のための `acme serve` を含みます）、設定の検証（`config check`）、管理プロセス（`admin`）も入っています |
| `tukuyomi-inspector`（Go、`inspector/`） | Coraza でリクエストを検査します。プロキシが子プロセスとして起動し、引き継いだ Unix ドメインソケットのペアで通信します。待ち受けるポートは持ちません。設定の `kernel.inspector` に指定します |
| `tukuyomi-inspector-modsecurity`（Rust と C++、`inspector-modsecurity/`） | ModSecurity v3（libmodsecurity 3.0.19）でリクエストを検査します。必要になるのは、ModSecurity の世代（`rules import --engine modsecurity`）を使う場合と、デフォルトのエンジンかアップストリームのエンジンに `modsecurity` を指定する場合だけです。使わないホストでは省略できます。プロキシが子プロセスとして起動し、引き継いだ Unix ドメインソケットのペアで通信します。待ち受けるポートは持ちません。設定の `kernel.engines.modsecurity.inspector` に指定します |
| `tukuyomi-records-ship`（Rust、`records-ship/`） | ログ送信プロセスで、プロキシのログファイルの行を PostgreSQL か MySQL のテーブルへ送ります。ログを DB へ送る場合か、DB でログを検索する場合だけ必要で、どちらもしないホストでは省略できます。プロキシとは別のユニットで動き、同じ設定ファイルを読みます。待ち受けるポートは持ちません |
| 検索プロセス | ログ送信プロセスと同じ実行ファイルの `tukuyomi-records-ship search <config>` です。ほかのユニットとは別のユニットで動かします。DB のログのテーブルを読み、管理プロセスが Unix ドメインソケットで頼む検索に答えます。管理画面と管理 API から DB のログを検索する場合だけ必要です（[運用リファレンス](../operations/operator-reference.ja.md) の「DB のログの検索」）。待ち受けるポートは持ちません |
| 管理プロセス | 同じ実行ファイルの `tukuyomi-proxy admin <config>` です。プロキシとは別のユニットで動かします。ループバックアドレスで待ち受け、管理 API と管理画面（実行ファイルに組み込み済み）を提供します。ルールの世代を操作し、制御ソケットを通じてプロキシに切り替えを依頼します |
| 通知プロセス | 同じ実行ファイルの `tukuyomi-proxy notify <config>` です。プロキシとは別のユニットで動かします。プロキシの監視用のリスナー（`status`）を読んで、通知を webhook へ送ります。通知を使うときだけ必要です（[運用リファレンス](../operations/operator-reference.ja.md) の「通知」）。通知が届くことは、保証しません |
| レピュテーションリストの更新 | 同じ実行ファイルの `tukuyomi-proxy reputation fetch <config>` です。timer が、プロキシとは別のユニットで実行する短時間のコマンドです。IP レピュテーションのリストを 1 つの HTTPS のアドレス（`reputation_store.feed`）から取って選択します。リストを取得するときだけ必要です（[運用リファレンス](../operations/operator-reference.ja.md) の「IP レピュテーション」） |
| 管理画面のためのソケットのユニット | 同じ実行ファイルの `tukuyomi-proxy acme serve <config>` と `tukuyomi-proxy reputation serve <config>` です。systemd のソケットのユニットが、接続のたびに起動する短時間のコマンドで、プロキシや管理プロセスとは別のユニットで動かします。管理画面が、managed 設定のバージョンを反映する前の証明書の発行と、レピュテーションリストの取得・インポートを頼むために使います。管理プロセスに、ホストの外へ出る手段、アカウントの鍵、URL を持たせずに済みます。この 2 つのボタンを使うときだけ必要です（下の「管理画面のためのソケットのユニット」） |
| 設定ファイル | 1 つの JSON ファイルです。省略できると決まっている設定キー（`acme`、`records`、`capture`、`access`、`rate_limit`、`expose_waf_debug_headers`、`block_response`、`upstream_error_response`、`reputation_store`、`reputation`、`geo`、`admin` など）以外には、デフォルト値がないので、すべて書きます。プロキシ、管理プロセス、ログ送信プロセス、通知プロセスが同じファイルを読みます |
| ルールストア | ルールの世代を置くディレクトリです（設定の `rules.store.dir`）。`rules import` が世代を作り、`rules activate` が使う世代をエンジン（Coraza か ModSecurity）ごとに選択します。管理プロセスも同じ操作をします |
| 検査プロセスの作業ディレクトリ | 起動ごとの一時ディレクトリを作る親ディレクトリです（設定の `kernel.tmp_root`） |
| 証明書と鍵 | TLS のリスナーで使います。`acme renew` で発行・更新するか、運用者が置きます |
| ログのディレクトリ | 標準エラーに出すログのコピーを置くディレクトリです（設定の `records.dir`）。プロキシが書き、管理プロセスとログ送信プロセスが読みます。ログ送信プロセスは、送信済みの位置（`ship.state`）もここに書きます |
| キャプチャのディレクトリ | ルールがブロックしたリクエストのキャプチャを置くディレクトリです（設定の `capture.dir`）。リクエストのキャプチャを使う場合だけ必要です。プロキシが書き、管理プロセスとログ送信プロセスは読みません |
| 接続文字列のファイル | ログ送信プロセスが DB に接続するための文字列（パスワードを含む）を書いたファイルです（設定の `records.ship.db_dsn_file`）。ログ送信プロセスだけが読みます |
| 検索の接続文字列のファイルと検索のソケット | 検索用の DB のユーザーの文字列を書いたファイル（設定の `records.search.db_dsn_file`。検索プロセスだけが読みます）と、検索プロセスが待ち受け、管理プロセスが頼みに来る Unix ドメインソケット（設定の `records.search.socket`）です |
| 管理データの保存先 | 管理プロセスが、ユーザー、API トークン、監査ログ、切り替えの履歴を置くディレクトリです（設定の `admin.store.dir`） |
| 制御ソケット | プロキシが管理プロセスからの依頼を受ける Unix ドメインソケットです（設定の `admin.control`） |
| 通知のファイル | webhook の URL のファイル、鍵のファイル、CA のファイル（設定の `notifications.webhook`）と、通知プロセスのディレクトリ（`notifications.dir`）です。秘密と、通知プロセスの状態が入ります |
| レピュテーションストア | IP レピュテーションのリストを置くディレクトリです（設定の `reputation_store.dir`）。IP レピュテーションを使うときだけ必要です。`reputation import` と `reputation fetch` がリストを置き、プロキシが読みます。リストは運用者が用意するか、配布元を選びます。リストはプロキシに同梱していません |
| 国のデータベース | アクセス制御（`access`）の国の指定に使う、MaxMind DB 形式のファイルです（設定の `geo.country_db`）。運用者が用意します |

検査プロセス、管理プロセス、ログ送信プロセス、検索プロセス、通知プロセスは、プロキシと同じ OS ユーザーで動きます。

## 必要な環境

- Linux。動作を確認しているのは x86_64 だけです。
- Landlock と seccomp のフィルターが有効な Linux。
  - 検査プロセスはルールを読んだ後に、Landlock と seccomp のフィルターで自身の権限を制限します（下の「検査プロセスの権限の制限」）。
  - Landlock が無い Linux や、`seccomp` システムコールが失敗する環境では、検査プロセスは起動しません（exit 14）。
    プロキシも起動しません（ログは `stop: the kernel failed, engine <engine>: Exit(14)`）。
    `rules import` の事前検証も、管理プロセスのインポートの事前検証も失敗します。
    制限をかけずに動かす設定はありません。
  - seccomp のフィルターをかけられないときの理由（`start: sandbox: seccomp:` を含む行）は、cgo でビルドしたときの理由と同じ行に出ます（下の「ソースからのビルド」）。
  - Landlock を使うには、Linux 5.13 以上で、LSM の一覧に `landlock` が入っている必要があります。一覧は `/sys/kernel/security/lsm` で確認できます。
    どのディストリビューションが Landlock をデフォルトで有効にしているかは、確認していません。
  - seccomp のフィルターを使うには、`CONFIG_SECCOMP_FILTER` が有効な Linux カーネルが必要です。環境が `seccomp` システムコールを拒否していないことも必要です。
    コンテナのプロファイルなど、システムコールを制限する仕組みが拒否することがあります。
    どのコンテナのプロファイルが許可しているかは、確認していません。
  - Linux カーネルの `spec_store_bypass_disable` が、seccomp を使うプロセスにも投機的ストアバイパスの緩和策を適用する設定のときは、フィルターをかけた検査プロセスにもその緩和策がかかり、CPU によっては遅くなることがあります。
    どの設定かは `/sys/devices/system/cpu/vulnerabilities/spec_store_bypass` で確認できます。
  - Linux のバージョンによって、制限できる範囲が違います。
    どの Landlock の ABI バージョンで制限したかは、外からは分かりません。
    各バージョンで何を制限できるかは、下の「検査プロセスの権限の制限」の表のとおりです。
- ModSecurity の検査プロセスを動かすホストに必要な共有ライブラリは、libstdc++、libgcc_s、libc、libm だけです。
  libmodsecurity、YAJL、PCRE2 は実行ファイルに静的リンクしてあるため、インストールは不要です。
- 常時動くのは、プロキシ 1 つと、起動したエンジンごとに 1 つずつの検査プロセスです。
  管理プロセス、ログ送信プロセス、検索プロセス、通知プロセスは、これとは別のプロセスです。
  - Coraza だけなら検査プロセスは 1 つで、Coraza と ModSecurity の両方を起動すると 2 つになります。
  - エンジンの世代を切り替えている間は、そのエンジンの検査プロセスが一時的に 1 つ増えます。
    切り替えはプロキシ全体で同時に 1 つまでです。
  - 管理プロセスはインポートの事前検証のたびに、検査プロセスを 1 つ起動します。コマンドの `rules import` も同じです。
  - メモリの目安は、[運用リファレンス](../operations/operator-reference.ja.md) の「検査エンジンの選択」を参照してください。
- リスナーに `http3` があるときは、そのリスナーのアドレスとポートで、プロキシが UDP のパケットも受け取ります（[運用リファレンス](../operations/operator-reference.ja.md) の `proxy.listeners` の `http3`）。
  ホストのファイアウォールと、プロキシの前にあるロードバランサーで、この UDP のポートを通してください。
- ビルドに必要なもの:
  - Rust 1.94.1 以上（`proxy/Cargo.toml` の `rust-version`）
  - C コンパイラ（TLS に使う aws-lc-rs が C のコードをビルドします）
  - Go 1.27.2（`inspector/go.mod`）。
    検査プロセスはビルドに使った Go のバージョンを検査カーネルに通知します。
    検査カーネルが受け付けるのは、`go1.27.2` でビルドしたものだけです。
- ModSecurity の検査プロセスをビルドする場合だけ、さらに次のものが必要です。
  - `rustc` 1.94.1 ちょうど（`rustc -vV` の `release:` の行が `1.94.1`）。
    プロキシと違って、別のバージョンでビルドした検査プロセスは検査カーネルが受け付けません（下の「ModSecurity の検査プロセス」）。
  - C と C++ のコンパイラ、make
  - libyajl-dev と libpcre2-dev（静的ライブラリの `libyajl_s.a` と `libpcre2-8.a`）
  - bash、curl、sha256sum、tar（libmodsecurity のダウンロードに使います）。
    アーカイブを `BUILD_MODSECURITY_ARCHIVE_FILE` で渡す場合は、curl は要りません。
- CRS のダウンロードに必要なもの: bash、curl、sha256sum、tar
- ログを DB へ送る場合だけ必要なもの:
  - PostgreSQL か MySQL のサーバー。動作を確認しているのは PostgreSQL 16・18 と MySQL 8.0 です。
  - ログのディレクトリのファイルシステムが、ファイルの作成時刻（`statx` の btime）を返すこと。動作を確認しているのは ext4 だけです。

## リリースの tarball

0.1.0 から、Linux x86_64 用の実行ファイルの tarball を GitHub のリリースで配布しています。
ソースからビルドしない場合は、これを使います。
0.2.1 からは、運用ガイド（ドキュメントを書籍の形にまとめ直したもの）の EPUB と PDF も、日本語版と英語版を同じリリースに付けています。

| ファイル | 内容 |
|---|---|
| `tukuyomi-core_v0.5.2_linux_amd64.tar.gz` | ディレクトリ `tukuyomi-core_v0.5.2_linux_amd64/` の中に、4 つの実行ファイル（上の「構成要素」）、`README.md`、`README.ja.md`、`LICENSE`、`NOTICE`、`THIRD-PARTY-LICENSES`、`docs/`、`scripts/fetch-crs.sh` |
| `tukuyomi-core_v0.5.2_linux_amd64.tar.gz.sha256` | tarball の SHA-256 |
| `tukuyomi-core_v0.5.2_guide_ja.epub`、`tukuyomi-core_v0.5.2_guide_ja.pdf` | 運用ガイドの日本語版（EPUB と PDF） |
| `tukuyomi-core_v0.5.2_guide_en.epub`、`tukuyomi-core_v0.5.2_guide_en.pdf` | 運用ガイドの英語版（EPUB と PDF） |
| `tukuyomi-core_v0.5.2_SHA256SUMS` | tarball と 4 つの本の SHA-256 |

- ダウンロードしたら、展開する前に SHA-256 を確認します。

  ```bash
  sha256sum -c tukuyomi-core_v0.5.2_linux_amd64.tar.gz.sha256
  tar -xzf tukuyomi-core_v0.5.2_linux_amd64.tar.gz
  ```

- 本は tarball に入っていません。
  ダウンロードした本は、`tukuyomi-core_v0.5.2_SHA256SUMS` の行で確認できます（例: ダウンロードしたディレクトリで `sha256sum -c --ignore-missing tukuyomi-core_v0.5.2_SHA256SUMS`）。
- 実行ファイルは Ubuntu 26.04.1 LTS（glibc 2.43、gcc 15.2.0）上で、`rustc` 1.94.1 と Go 1.27.2 を使ってビルドしています。
  動作を確認したのはビルドしたホストだけです。
- `tukuyomi-proxy` が `GLIBC_2.39` のシンボルを使うため、動かすホストには glibc 2.39 以上が必要です。
  ModSecurity の検査プロセスには、さらに libstdc++ の `GLIBCXX_3.4.29` と `CXXABI_1.3.15` のシンボルが必要です。
  これより古い Linux では動きません。その場合は、ソースからビルドしてください（下の「ソースからのビルド」）。
- 検査プロセス（`tukuyomi-inspector`）は静的リンクしてあり、TLS のライブラリ（aws-lc）も実行ファイルに静的リンクしてあります。
- 実行ファイルは、たとえば `/opt/tukuyomi-core/bin/` に、所有者を root、権限を 0711 にして置きます（下の「実行ファイルの置き方」）。
  その後の手順は、ソースからビルドした場合と同じです（下の「OS ユーザーとディレクトリ」と「初回起動の手順」）。

## ソースからのビルド

この節のコマンドは、ソースツリーの最上位のディレクトリで実行します。
`proxy/` でプロキシをビルドすると、検査カーネルも一緒にビルドされます。

```bash
(cd proxy && cargo build --release --locked)
```

実行ファイルは `proxy/target/release/tukuyomi-proxy` にできます。
管理画面のファイル（`proxy/admin-ui/`）はこのビルドで実行ファイルに組み込まれるので、画面のための別のビルドや配布は必要ありません。

検査プロセスは `inspector/` で cgo を使わずにビルドします。

```bash
(cd inspector && CGO_ENABLED=0 go build -mod=readonly -o tukuyomi-inspector .)
```

`CGO_ENABLED=0` は必ず指定してください。

- 検査プロセスは Landlock などの設定をすべてのスレッドにかけるため、Go の `syscall.AllThreadsSyscall` を使います。
  cgo を使った実行ファイルではこの呼び出しが `ENOTSUP` を返すため、検査プロセスは起動しません（exit 14）。
- 起動しない理由（`the inspector is built with cgo and cannot restrict every thread`）は、検査プロセスの標準出力・標準エラーには出ません。
  理由が出るのは、`rules import` の `the inspector said:` の行と、SIGUSR1 の切り替えが失敗したときの `reload: the inspector said:` の行だけです。
  プロキシの起動では、`stop: the kernel failed, engine <engine>: Exit(14)` の行だけが出ます。

### ModSecurity の検査プロセス

ModSecurity の世代を使う場合だけビルドするもので、Coraza の世代だけを使うホストには不要です。
まず、libmodsecurity（ModSecurity v3.0.19）を静的ライブラリとして新しいディレクトリ（prefix）にビルドします。
次に、その prefix を指定して検査プロセスをビルドします。
2 つのコマンドの `<new-dir>` には、同じ絶対パスを指定します。

```bash
scripts/build-modsecurity.sh <new-dir>
(cd inspector-modsecurity && TUKUYOMI_MODSECURITY_PREFIX=<new-dir> cargo build --release --locked)
```

実行ファイルは `inspector-modsecurity/target/release/tukuyomi-inspector-modsecurity` にできます。

`scripts/build-modsecurity.sh` の動作は次のとおりです。

- ダウンロードするバージョン（3.0.19）と配布アーカイブ（`modsecurity-v3.0.19.tar.gz`）の sha256（`4e8f62b55980e8fc922750878105be7720a8f3286faafa57a2bf8c3f5a68dc81`）は、スクリプトの中に固定してあります。引数では変えられません。
- アーカイブは https でだけダウンロードし、固定した sha256 と一致してから中身を読みます。
  GitHub に接続できないホストでは、固定したアーカイブのコピーを `BUILD_MODSECURITY_ARCHIVE_FILE` で渡せます。その場合も、sha256 などの検証は同じように行います。
- 新しいディレクトリには、まだ存在しないパスを指定します。
  相対パスはカレントディレクトリからのパスとして絶対パスに直します。
  その絶対パスは、英数字と `.`・`_`・`+`・`-` だけでできている必要があり、`.` で始まる名前は使えません。
- 新しいディレクトリの親ディレクトリは、すでに存在していて、実行する OS ユーザーが書き込める必要があります。
  スクリプトはその隣に一時ディレクトリを作り、最後に 1 回のリネームで新しいディレクトリを置きます。
- すでにあるディレクトリには手を付けず、途中で失敗した場合は何も残りません。
- ビルドには数分かかります。
- configure はこのスクリプトに固定したフラグで実行します。
  curl、Lua、MaxMind、GeoIP、libxml2、LMDB、ssdeep は使わず、YAJL と PCRE2 だけを使います。
  configure の結果がそうならなければ、エラーで終わります。
  この設定は、外部からルールを取り込む、スクリプトを実行する、データベースを参照する、XML を解析する、といった機能をルールに使わせないための保護の一部です。変えないでください。
- prefix には、`include/`、`lib/libmodsecurity.a`、`include-src/`（libmodsecurity の内部のヘッダー）、`archive.sha256`（固定したアーカイブの sha256 を書いた 1 行）ができます。

次の場合、検査プロセスのビルドはエラーで終わります。

- `TUKUYOMI_MODSECURITY_PREFIX` が無い、または絶対パスでない
- prefix に `include/modsecurity/modsecurity.h`、`include-src/src/variables/variable.h`、`lib/libmodsecurity.a` のどれかが無い
- prefix の `archive.sha256` が読めない、または小文字の 16 進数 64 桁の 1 行でない
- C++ コンパイラが `libpcre2-8.a`（libpcre2-dev）か `libyajl_s.a`（libyajl-dev）を見つけられない

検査プロセスは起動時の最初のメッセージ（HELLO）で、ビルドに使ったコンパイラのバージョン、libmodsecurity のバージョン、アーカイブの sha256 を検査カーネルに通知します。
検査カーネルが受け付けるのは、次の 3 つがすべて一致する ModSecurity の検査プロセスだけです。

| 項目 | 受け付ける値 |
|---|---|
| ビルドに使ったコンパイラ | `rustc 1.94.1` |
| libmodsecurity のバージョン | `v3.0.19` |
| アーカイブの sha256 | 上の `4e8f62b5…a68dc81` |

一致しない場合、検査カーネルは `hello toolchain differs`、`hello engine version differs`、`hello engine source differs` のどれかを出して、その検査プロセスを受け付けません。検査プロセスの再起動もしません。
プロキシの起動では、`stop: the kernel failed, engine <engine>: Hello("<message>")` の行が出ます。
`rules import` では、`rules import: the trial failed: the inspector could not be started (Hello("<message>"))` の行が出ます。

### ログ送信プロセス

ログを DB へ送る場合か、DB でログを検索する場合だけ（検索プロセスは同じ実行ファイルです）、`records-ship/` でビルドします。
プロキシのライブラリも一緒にビルドされます。

```bash
(cd records-ship && cargo build --release --locked)
```

実行ファイルは `records-ship/target/release/tukuyomi-records-ship` にできます。
必要なものはプロキシと同じです（Rust 1.94.1 以上と C コンパイラ）。

### CRS の取得

CRS（OWASP Core Rule Set）は同梱していないので、`scripts/fetch-crs.sh` でダウンロードします。
スクリプトはサービスの OS ユーザーで実行してください。
CRS は Apache License 2.0 で配布されています。
スクリプトが取り出すのはルールのファイルだけで、アーカイブの `LICENSE` は取り出しません。

```bash
sudo -u tukuyomi scripts/fetch-crs.sh /var/lib/tukuyomi-core/crs-4.25.3
```

- ダウンロードするバージョン（4.25.3）と配布アーカイブの sha256 は、スクリプトの中に固定してあります。引数では変えられません。
- アーカイブは https でだけダウンロードし、固定した sha256 と一致してから中身を読みます。
  GitHub に接続できないホストでは、固定したアーカイブのコピーを `FETCH_CRS_ARCHIVE_FILE` で渡せます。その場合も、sha256 などの検証は同じように行います。
- 新しいディレクトリには、次の 4 つだけが入ります。
  - `crs-setup.conf`（`crs-setup.conf.example` のコピーで、ルール 900510 だけを有効にしたもの）
  - `crs-setup.conf.example`
  - `rules/*.conf`
  - `rules/*.data`
- スクリプトは `umask 077` で動くので、できたディレクトリとファイルを読めるのは実行した OS ユーザーだけです。
  root で実行すると、サービスの OS ユーザーで実行する `rules import` が読めません。
- 新しいディレクトリの親ディレクトリは、すでに存在していて、実行する OS ユーザーが書き込める必要があります。
  スクリプトはその隣に一時ディレクトリを作ります。
- すでにあるディレクトリには手を付けず、途中で失敗した場合は何も残りません。
- 運用者はインポートの前に `crs-setup.conf` を編集できます。
  たとえば、受け付けるボディの型を追加できます（[運用リファレンス](../operations/operator-reference.ja.md) の「ルールセットと世代」）。
- ルール 900510 は、XML のボディの属性の値も CRS のルールに読ませる設定です。
  無効にすると、CRS はリクエストごとにこの値をルールの対象から外すので、XML でないリクエストも含めて、検査に時間がかかります（運用リファレンスの「XML のボディの検査」）。

## OS ユーザーとディレクトリ

プロキシは root では動きません。
プロセスの 4 つのユーザー ID（real、effective、saved、file system）のどれかが 0 の場合、起動もすべてのコマンドも、`host check refused` の行を出して拒否します（exit 1）。

- 専用の OS ユーザーを作り、サービスもコマンドもその OS ユーザーで実行してください。たとえば、`sudo -u tukuyomi tukuyomi-proxy ...` とします。
- root で作った鍵を別の OS ユーザーで動くプロキシが読めないため、`acme renew` も root での実行を拒否します。
- 管理プロセス（`admin`）と、その短時間で終わるコマンド（`admin bootstrap`・`admin reset`）も、同じ OS ユーザーで実行します。
  ルールストア、ログのディレクトリ、制御ソケット、managed ストアを使えるのは、その OS ユーザーだけ（0700）だからです。
  別の OS ユーザーで動かすと、どれも使えません。
- ログ送信プロセスも、ログのディレクトリを読んでそこに `ship.state` を書くため、同じ OS ユーザーで動かします。
  ログ送信プロセスも root では動きません。
- 検索プロセス（`tukuyomi-records-ship search`）も、同じ OS ユーザーで動かします。その OS ユーザーで動く管理プロセスが、その OS ユーザーだけが使えるソケット（0700 のディレクトリの中の 0600）で頼むためです。
  検索プロセスも root では動きません。
- 通知プロセス（`notify`）と、その試験（`notify test`）も、同じ OS ユーザーで動かします。通知プロセスが書く状態のファイルを、管理プロセスが読むためです。
  通知プロセスも root では動きません。

ディレクトリとファイルの例を次に示します。

| 例 | 設定キー | 所有者と権限 |
|---|---|---|
| `/opt/tukuyomi-core/bin/tukuyomi-proxy`、`/opt/tukuyomi-core/bin/tukuyomi-inspector` | `kernel.inspector`（Coraza の検査プロセスの方） | root。権限は 0711（下の「実行ファイルの置き方」） |
| `/opt/tukuyomi-core/bin/tukuyomi-inspector-modsecurity` | `kernel.engines.modsecurity.inspector`（ModSecurity の検査プロセスの方。省略できます） | root。権限は 0711 |
| `/opt/tukuyomi-core/bin/tukuyomi-records-ship` | （ログ送信プロセスのユニット。省略できます） | root。権限は 0711 |
| `/etc/tukuyomi-core/config.json` | （起動の引数） | root。サービスの OS ユーザーが読める必要があります。サイズは 256 KiB まで |
| `/var/lib/tukuyomi-core/store` | `rules.store.dir` | サービスの OS ユーザー。権限は 0700 |
| `/var/lib/tukuyomi-core/tmp` | `kernel.tmp_root` | サービスの OS ユーザー。権限は 0700。setgid は付けません |
| `/var/lib/tukuyomi-core/managed` | `managed.dir`（managed 設定を使う場合） | サービスの OS ユーザー。権限は 0700。中の `versions/`・`files/`・`acme/` などは、コマンド、管理プロセス、`acme renew` が作ります |
| `/var/lib/tukuyomi-core/tls/` | リスナーと管理画面のルート（`admin.route`）が使う証明書の `cert_file`・`key_file` | サービスの OS ユーザー（`acme renew` が書きます）。managed 設定では、ACME のサイトの証明書は managed ストアの `acme/` にあります |
| `/var/lib/tukuyomi-core/acme/account.key` | `acme.account_key_file` | `acme renew` が初回の実行時に作ります（0600） |
| `/var/lib/tukuyomi-core/challenges` | `acme.challenge_dir` | サービスの OS ユーザー。チャレンジ専用のディレクトリにします |
| `/var/lib/tukuyomi-core/records` | `records.dir` | サービスの OS ユーザー。権限は 0700。中の `records.log` などはプロキシが、`ship.state` はログ送信プロセスが、0600 で作ります |
| `/var/lib/tukuyomi-core/capture` | `capture.dir`（リクエストのキャプチャを使う場合） | サービスの OS ユーザー。権限は 0700。中の `capture.log` などはプロキシが、0600 で作ります |
| `/etc/tukuyomi-core/records-db.dsn` | `records.ship.db_dsn_file`（ログ送信プロセスを使う場合） | 所有者はサービスの OS ユーザーで、権限は 0600。設定ファイルと違い、root を所有者にしません（ログ送信プロセスが所有者と権限を検証します） |
| `/var/lib/tukuyomi-core/admin` | `admin.store.dir`（管理データの保存先） | サービスの OS ユーザー。権限は 0700。中の `users/`・`tokens/`・`audit/` などは管理プロセスが作ります |
| `/var/lib/tukuyomi-reputation` | `reputation_store.dir`（IP レピュテーションを使う場合） | サービスの OS ユーザー。権限はちょうど 0700。ストアだけに使います。プロキシと管理プロセスは読むだけで、`reputation import` と `reputation fetch` が、中に `current`、`lock`、リストを 0600 で作ります |
| `/etc/tukuyomi-reputation/` | `reputation_store.feed` のファイル。`url_file`（`feed.url`）と `ca_file`（`roots.pem`）です（リストを取得する場合） | ディレクトリの所有者は root で、サービスの OS ユーザーは変更できません。ほかのユニットから隠します（下の「レピュテーションリストの更新のタイマー」）。`feed.url` はサービスの OS ユーザーが所有し、権限は 0600。`roots.pem` は、サービスの OS ユーザーが変更できないものにします |
| `/etc/tukuyomi-notifications/` | `notifications.webhook` のファイル。`url_file`（`webhook.url`）、`secret_file`（`webhook.key`。`signed_json` のときだけ）、`ca_file`（`roots.pem`）です（通知を使う場合） | ディレクトリの所有者は root で、サービスの OS ユーザーは変更できません。ほかのユニットからは読めないようにします（下の「通知のユニット」）。`webhook.url` と `webhook.key` はサービスの OS ユーザーが所有し、権限は 0600。`roots.pem` は、サービスの OS ユーザーが変更できないものにします |
| `/etc/tukuyomi-search/records.dsn` | `records.search.db_dsn_file`（DB のログを検索する場合） | 所有者はサービスの OS ユーザーで、権限は 0600（検索プロセスが所有者と権限を検証します）。root だけが変更できるディレクトリに置き、そのディレクトリをほかのユニットから隠します（下の「検索プロセスのユニット」）。ログ送信プロセスの接続文字列とは別のファイルです。読むことしかできない DB のユーザーのものです |
| `/var/lib/tukuyomi-search` | `records.search.socket` を置くディレクトリ（例のソケットは `/var/lib/tukuyomi-search/search.sock`） | サービスの OS ユーザー。権限は 0700。ソケットだけに使います。ソケットは検索プロセスが 0600 で作ります。ソケットのパスは 107 バイトまで |
| `/var/lib/tukuyomi-notifications` | `notifications.dir`（通知を使う場合） | サービスの OS ユーザー。権限はちょうど 0700。通知プロセスだけに使います。通知プロセスが、中に `lock` と `notify.state` を作ります |
| `/var/lib/tukuyomi-core/control` | `admin.control` を置くディレクトリ（例のソケットは `/var/lib/tukuyomi-core/control/proxy.sock`） | サービスの OS ユーザー。権限は 0700。ソケットはプロキシが 0600 で作ります。ソケットのパスは 107 バイトまで |
| `/var/lib/tukuyomi-core/crs-4.25.3` | `admin.crs_dir`（管理 API で CRS をインポートする場合） | 「CRS の取得」で作ったディレクトリ。サービスの OS ユーザーが読める必要があります |
| `/etc/tukuyomi-core/country.mmdb` | `geo.country_db` | root。サービスの OS ユーザーが読めて、書き換えられない形にします（0644）。プロキシは所有者と権限を検証しません |

- 設定の `kernel.inspector` は省略できない設定キーなので、ModSecurity の世代だけを使うホストでも書きます。
  `kernel.engines` は、ModSecurity の世代を使う場合だけ書きます。
  書かないと、ModSecurity の世代はインポートも選択もできず、起動時にも受け付けません（[運用リファレンス](../operations/operator-reference.ja.md) の「`kernel`」）。
  `kernel.default_engine` を `modsecurity` にするときも、`kernel.inspector` は書きます。`kernel.engines` も必要です。
- 上の表のディレクトリは、プロキシもコマンドも作りません。先に作っておいてください。
  ディレクトリの中にできるものは、それぞれ次のものが作ります。
  - ルールストアの中のもの（`generations/`、`staging/`、`using/` など）は、コマンドとプロキシ（`tries/` は、編集を試すときの編集後のルール一式を置く場所で、管理プロセスも作ります）
  - managed ストアの中のものは、コマンド、管理プロセス、`acme renew`
  - 管理データの保存先の中身は、管理プロセス
  - ログファイルとキャプチャのファイル、制御ソケットは、プロキシ
- ルールストア、ログのディレクトリ、キャプチャのディレクトリ、管理データの保存先、制御ソケットを置くディレクトリ、managed ストア、`challenge_dir`、レピュテーションストア、通知のディレクトリ（`notifications.dir`）、検索のソケットを置くディレクトリ（`records.search.socket`）は、別々のディレクトリにします。
  同じディレクトリにすることも、互いの中に置くこともできません（設定を受け付けません）。
  レピュテーションストア、通知のディレクトリ、検索のソケットを置くディレクトリ、キャプチャのディレクトリは、`kernel.tmp_root` とも別にします（どれも、もう一方の中には置けません）。
  上の表の例は、通知のディレクトリ（`/var/lib/tukuyomi-notifications`）とレピュテーションストア（`/var/lib/tukuyomi-reputation`）を除いて、どれも `/var/lib/tukuyomi-core` の下にある別々のディレクトリです。通知のユニットとレピュテーションリストの更新のユニットは `/var/lib/tukuyomi-core` を隠すので、この 2 つのディレクトリは、その下に置かないでください。
  重なりは書いたままのパスで比べます。シンボリックリンクは使わないでください。
- 下の「systemd」にある例のユニットは、`ReadWritePaths=/var/lib/tukuyomi-core` で、この下のディレクトリに書き込めるようにしています。
  managed ストアとキャプチャのディレクトリもこの下に置けば、ユニットを変更する必要はありません。
  別の場所に置く場合は、`ReadWritePaths` に追加してください。
  プロキシと管理プロセスはレピュテーションストアを読むだけなので、`ReadWritePaths` に入れる必要はありません（例では `/var/lib/tukuyomi-core` の外にあり、書き込むのはレピュテーションリストの更新のユニットです。下の「レピュテーションリストの更新のタイマー」）。`reputation import` は、サービスの OS ユーザーで、ストアに書き込める場所から実行してください。
- ルールストア、作業ディレクトリ、ログのディレクトリ、キャプチャのディレクトリ、管理データの保存先、制御ソケットを置くディレクトリ、managed ストアについては、次の条件を検証します。
  - シンボリックリンクではないディレクトリであること
  - 所有者がプロセスの OS ユーザーであること
  - グループとその他のユーザーに権限が無いこと
- これらのディレクトリを検証するタイミングは、それぞれ違います。
  - ルールストアは、プロキシの起動、`config check`、`rules` のコマンドで検証し、管理プロセスがルールストアを開くときも検証します。
    条件を満たさなければ、exit 1 で拒否します。
  - managed ストアは、開くたびに検証します（プロキシの起動と設定のリロード、`config check`、`managed` のコマンド、`acme renew`、管理プロセス）。
    条件を満たさなければ、受け付けません（プロキシの起動と `config check` は exit 1）。
  - 作業ディレクトリは、検査プロセスを起動するたびに検証します（プロキシの起動、検査プロセスの再起動、SIGUSR1 の切り替え、`rules import` の事前検証）。
    条件を満たさなければ、検査プロセスを起動しません。
    プロキシの起動では exit 1 で終わり、SIGUSR1 の切り替えでは今の世代が動き続け、検査プロセスの再起動ではプロキシが停止します。
  - ログのディレクトリは、プロキシの起動時に検証します。
    条件を満たさなければ、プロキシは起動しません（exit 1）。
    ログファイルを開き直す前と、ローテーションする前にも検証します。
  - キャプチャのディレクトリは、ログのディレクトリと同じように検証します。
    プロキシの起動時に検証し、条件を満たさなければ、プロキシは起動しません（exit 1）。
    キャプチャのファイルを開き直す前と、ローテーションする前にも検証します。
  - 制御ソケットを置くディレクトリは、プロキシの起動時に検証します。
    条件を満たさなければ、プロキシは起動しません（exit 1）。
  - 管理データの保存先は、管理プロセスの起動と、`admin bootstrap`・`admin reset` で検証します。
    条件を満たさなければ、exit 1 で拒否します。
  - レピュテーションストアは、プロキシの起動、`config check`、`reputation import`、`reputation fetch` で検証し、プロキシは動作中も 1 秒ごとに、ディレクトリと `current` を見直します。
    ここまでのものより厳しく、ディレクトリの権限はちょうど 0700 で、中のファイルはどれも、サービスの OS ユーザーの持ち物の通常のファイルで、権限は 0600、ほかのハードリンクは無い、という条件です（[運用リファレンス](../operations/operator-reference.ja.md) の「IP レピュテーション」）。
  - 検索のソケットを置くディレクトリは、検索プロセスの起動時に検証します。条件は、シンボリックリンクではないディレクトリで、プロセスの OS ユーザーが所有し、グループとその他のユーザーに権限が無いことです。満たさなければ、プロセスは起動しません（exit 1）。`config check` が検証するのは、ほかの作業ディレクトリと重ならないことだけで、ディレクトリは開きません。
  - 通知のディレクトリは、通知プロセスの起動時に検証します。条件は、本物のディレクトリで、プロセスの OS ユーザーが所有し、権限がちょうど 0700 であること、中の `lock` がそのユーザーの所有で権限 0600 であることです。満たさなければ、プロセスは起動しません（exit 1）。管理プロセスも、状態を読むとき（`GET /api/notifications`）にディレクトリと `notify.state` を検証し、満たさなければ 503 を返します（`lock` は検証しません）。`config check` が検証するのは、ほかの作業ディレクトリと重ならないことだけで、ディレクトリは開きません。
  - `config check` と `acme renew` は、作業ディレクトリを検証しません。
    `config check` は、ログのディレクトリ、キャプチャのディレクトリ、制御ソケットを置くディレクトリ、管理データの保存先も検証しません。
- 上のディレクトリの親ディレクトリは検証しません。
  ほかの OS ユーザーが親ディレクトリの中に名前を作ったり置き換えたりできないようにするのは、運用者の責任です。
- 作業ディレクトリに setgid が付いていると、中に作るディレクトリがその属性を受け継いで権限の検証に失敗し、検査プロセスを起動できません。
- `acme renew` は、証明書・鍵・チャレンジのファイルをそれぞれのディレクトリに一時ファイルとして書いてから置き換えるため、サービスの OS ユーザーがこれらのディレクトリに書き込める必要があります。
  ACME のサイトでは、managed ストアの `acme/` の中に書きます。
- 設定ファイルを読めない OS ユーザーでコマンドを実行すると、設定を読む段階で受け付けません。
  ルールストアや managed ストアの所有者と違う OS ユーザーで実行すると、それぞれを開く段階で受け付けません。

### 実行ファイルの置き方

実行ファイルは、所有者を root、権限を 0711 にして置きます。
0711 は、所有者が読み書きと実行をでき、ほかのユーザーは実行だけできる権限です。0755 にはしないでください。
使わない実行ファイルは省いてください。

```bash
sudo install -d -m 0755 -o root -g root /opt/tukuyomi-core/bin
sudo install -m 0711 -o root -g root tukuyomi-proxy tukuyomi-inspector \
  tukuyomi-inspector-modsecurity tukuyomi-records-ship /opt/tukuyomi-core/bin/
```

- サービスは同じ OS ユーザーで動き、ユニットの `InaccessiblePaths=` の行がファイルを隠すのは、そのユニットのファイルシステムの中だけです。
  別のユニットで、同じ OS ユーザーで動いているプロセスは、そのファイルが見えるユニットのプロセスの `/proc/<pid>/root/<パス>` として、ファイルを開けます（たとえば検索プロセスの接続文字列）。
  そのプロセスの環境変数（`/proc/<pid>/environ`）、メモリ（`/proc/<pid>/mem`）、開いているファイル（`/proc/<pid>/fd`）も読めます。
- サービスの OS ユーザーが実行ファイルを読めないときは、その実行ファイルから起動したプロセスを、カーネルがダンプ不可として扱い、この 4 つのパスを、同じ OS ユーザーのほかのプロセスに対して閉じます。
  つまり、行はユニットのファイルシステムの中でファイルを隠し、実行ファイルの権限は `/proc` を通る道を閉じます。
  この節の、ファイルを隠すすべてのユニット（検索プロセス、通知プロセス、レピュテーションリストの更新など）で、両方が必要です。
- ダンプ不可のプロセスは、サービスの OS ユーザーが読めるコアダンプも残しません。書かれないか、root だけが読める形で書かれます。
  これは sysctl の `fs.suid_dumpable` が 0 か 2 のときです（1 だと、どのユーザーでもダンプを読めるので、使わないでください）。
  試験用のホストでデバッグするときは、実行ファイルを一時的に 0755 で置いてください。
- tukuyomi core は、実行ファイルを読みません。
  プロキシは、`kernel.inspector`（と ModSecurity の検査プロセス）のパスのファイルを実行して検査プロセスを起動し（`rules import` の試行でも同じです）、`config check` などのコマンドは、パスの形だけを検証します。
  チェックサム、`ldd`、コピーなどで実行ファイルを自分で読むときは、root で行ってください。
- 確かめるには、`sudo -u tukuyomi head -c 1 /opt/tukuyomi-core/bin/tukuyomi-proxy` を実行します。「Permission denied」になるのが正しい状態です。
  サービスが動いているときは、`sudo -u tukuyomi ls /proc/$(systemctl show -p MainPID --value tukuyomi-core-search.service)/root/` も「Permission denied」になります。0755 だと、ディレクトリの一覧が出ます。
- 権限が効くのはプロセスの起動のときなので、実行ファイルを入れ替えたら、サービスを再起動してください。
  root は防げませんし、サービスごとに別の OS ユーザーで動かすことの代わりにもなりません。

### 国のデータベース

国の指定（全体の `access`、`host_policies` の `access`、ルートの `access` の `deny_countries`・`allow_countries`）を使う場合だけ必要です。

- データベースはプロキシに同梱しておらず、プロキシが取得することもありません。
  MaxMind DB 形式（バージョン 2）のファイルを運用者が用意します。
  使用許諾は、提供元の条件に従って運用者が守ってください。
- 置く場所と権限: 所有者を root にして、サービスの OS ユーザーが読めるが書き換えられないファイル（0644）にします。
  例は `/etc/tukuyomi-core/country.mmdb` です。
  プロキシは所有者と権限を検証せず、中身を `geo.sha256` で検証します。
  シンボリックリンクは受け付けません。
  サイズは 256 MiB までです。
- 設定の全体を読むコマンド（プロキシの起動とリロード、`config check`、`acme renew`、`rules deactivate`、`managed import`・`managed activate`）は、どれもサービスの OS ユーザーでこのファイルの全体を読みます。
  このファイルを読めない OS ユーザーで実行したコマンドは、設定を読む段階で受け付けません。
  `rules` のほかのコマンド、`reputation import`、`reputation fetch`、`notify` の各コマンド、`admin` のコマンド、管理プロセス、ログ送信プロセスは、このファイルを読みません。
- 国の指定があれば、プロキシは検証したファイルの全体をメモリに保持します。
  ファイルを読むコマンドは、読むたびに全体を検証するので、大きいファイルでは時間とメモリを使います。
- ファイルの SHA-256 を求めて、設定の `geo.sha256` に書きます。
  値が一致しないと、このファイルを読むコマンドは、設定を受け付けません。

  ```bash
  sha256sum /etc/tukuyomi-core/country.mmdb
  ```

- データベースを入れ替えるときは、新しいファイルを別の名前で置き、設定の `geo.country_db` と `geo.sha256` を 1 回の置き換えで書き換えます。
  `config check` で検証してから、プロキシにリロードさせます（`systemctl reload`）。
  プロキシは起動時とリロードのたびにデータベースを読みます。
  管理プロセスはデータベースを読みません。
- 国の判定では、プライベートアドレスや、IPv4 だけのデータベースでの IPv6 アドレスは `UNKNOWN` になります。
  設定キーと国の判定の方法は、[運用リファレンス](../operations/operator-reference.ja.md) の「アクセス制御とレート制限」を参照してください。

## 初回起動の手順

設定ファイルに `managed` を書く場合（managed 設定を使う場合）は、[運用リファレンス](../operations/operator-reference.ja.md) の「managed 設定での初回起動」の手順で進めてください。
その手順では、下の 2〜4 と 7 をそのまま使います。
managed 設定を使うかどうかは、同じ文書の「managed 設定を使うかどうか」を参照して判断してください。

1. 設定ファイルを書きます。
   設定キーの一覧と例は、[運用リファレンス](../operations/operator-reference.ja.md) を参照してください。
   上の表のディレクトリは先に作っておきます。
   国の指定を使う場合は、国のデータベースも置いて、`sha256` を書きます（上の「国のデータベース」）。
2. CRS をダウンロードします（上の「CRS の取得」）。
3. ルールセットをインポートします。

   ```bash
   sudo -u tukuyomi /opt/tukuyomi-core/bin/tukuyomi-proxy rules import /etc/tukuyomi-core/config.json --crs /var/lib/tukuyomi-core/crs-4.25.3 --detect-only
   ```

   - インポートでは、事前検証として検査プロセスを 1 つ起動します。
     検査する決まったリクエストは、ModSecurity の世代は 3 つ、Coraza の世代は 4 つです。
     事前検証に通ったときだけ世代が作られ、標準出力に `<fingerprint> created` が出ます。
     同じ内容の世代がすでにある場合は、`already exists` が出ます。
   - `--detect-only` を付けると検知のみの世代になり、運用者のルールがブロックするはずだったリクエストも通してログに残します。
     最初はこの世代で動かし、誤検知を確認してから、ブロックする世代に切り替えることをおすすめします。
   - ブロックする世代では、事前検証のリクエストが 1 つでもブロックされると事前検証が失敗し、世代は作られません。
     `crs-setup.conf` の設定を厳しくした場合などは、ログを見て設定を直してください。
     ブロックが意図したものなら、どのリクエストをどのルールがブロックしたかを確かめてから、`--accept-block` を付けます。事前検証のすべてのリクエストのブロックを受け入れます。
   - ModSecurity で検査する世代を作るには、`--engine modsecurity` を付けます。
     設定の `kernel.engines` に検査プロセスを指定しておく必要があります。
     事前検証はそのエンジンの検査プロセスで実行されます。
4. 世代を選択します。

   ```bash
   sudo -u tukuyomi /opt/tukuyomi-core/bin/tukuyomi-proxy rules activate /etc/tukuyomi-core/config.json <fingerprint>
   ```

   - 世代はエンジンごとに選択し、最初に選択するのはデフォルトのエンジンの世代です。
     デフォルトのエンジンは設定の `kernel.default_engine` に書いたエンジンです。`kernel.default_engine` を書かないときは `coraza` になります。
     デフォルトのエンジンに選択中の世代が無いと、プロキシは起動しません。
   - ModSecurity だけで始めるときは、設定の `kernel.default_engine` を `modsecurity` にして、ModSecurity の世代を選択します。
     `kernel.default_engine` を書かずに ModSecurity の世代だけを選択すると、`config check` と起動は、`rules store refused: no generation is chosen for kernel.default_engine, but one is chosen for another engine` で拒否されます（exit 1）。
   - エンジンごとの選択の詳細は、[運用リファレンス](../operations/operator-reference.ja.md) の「エンジンごとの選択中の世代」を参照してください。
5. 設定を検証します。

   ```bash
   sudo -u tukuyomi /opt/tukuyomi-core/bin/tukuyomi-proxy config check /etc/tukuyomi-core/config.json
   ```

   - 問題がなければ、標準出力に `accepted` が出て exit 0 になります。
   - デフォルトのエンジンの世代を選択する前に実行すると、`rules store refused: no generation is chosen` で拒否されます（exit 1）。
     アップストリームのエンジンに選択中の世代が無いときも、同じ文で拒否されます。
     設定そのもののエラーは exit 2 で分かるため、手順 1 の後にも実行できます。
   - `config check` は、アップストリームのサーバー名と、TLS の証明書と鍵のファイルも検証します。
     受け付けられなかった場合も同じ exit 1 になり、どれが原因かは行の先頭（`upstream refused`、`tls refused`）で区別できます。
   - `config check` は検査プロセスを起動しないので、作業ディレクトリ、検査プロセスの実行ファイル、Landlock、seccomp は検証しません。
6. サービスを起動します（下の「systemd」）。
7. 管理プロセスを使う場合は、そのユニットも起動して（下の「管理プロセスのユニット」）、最初のユーザーを作成します。

   ```bash
   read -r -s -p 'password: ' PW; echo
   printf '%s\n' "$PW" | sudo -u tukuyomi /opt/tukuyomi-core/bin/tukuyomi-proxy admin bootstrap /etc/tukuyomi-core/config.json <name>
   unset PW
   ```

   - パスワードは引数には渡さず、標準入力の最初の 1 行から読みます（12〜128 バイト）。
     名前は、`a-z`・`0-9`・`.`・`_`・`-` で 1〜32 バイトです。
   - 作成するユーザーのロールは `owner` です。
     成功すると、`created owner <name>` が出ます。
     管理データの保存先にユーザーが 1 人でもいれば、拒否されます（exit 1）。
   - このコマンドは、管理プロセスの起動の前でも後でも実行できます。
     パスワードを忘れたユーザーには、`admin reset` を使います。
   - 管理 API、ロール、画面については、[管理リファレンス](../operations/admin-reference.ja.md) を参照してください。
8. ログを DB へ送る場合は、DB のユーザーと DB を用意します。
   接続文字列のファイルは、所有者をサービスの OS ユーザーにして、0600 で置きます。
   設定に `records.ship` を書いて、ログ送信プロセスのユニットを起動します（下の「ログ送信プロセスのユニット」）。
   テーブルは、ログ送信プロセスが最初に接続したときに作成します。
   テーブルの権限と接続文字列の形式は、[運用リファレンス](../operations/operator-reference.ja.md) の「ログ送信プロセス」を参照してください。
9. IP レピュテーションを使う場合は、レピュテーションストアのディレクトリ（権限 0700。ストアだけに使います。例は `/var/lib/tukuyomi-reputation`）を作り、リストの入れ方を選びます。
   取得するときは、運用リファレンスの「IP レピュテーション」の「リストの取得」の手順 1 に進みます（下の「レピュテーションリストの更新のタイマー」も参照）。その順に進めれば、プロキシの再起動は 1 回で済みます。
   手で入れるときは、設定に `reputation_store` を書き、`config check` を実行して、プロキシと、使っていれば管理プロセスを再起動してから、リストをインポートします。
   `reputation` は、リストが入った後で初めて有効にします。
   手順と、拒否してはいけないアドレスについては、[運用リファレンス](../operations/operator-reference.ja.md) の「アクセス制御とレート制限」の「IP レピュテーション」を参照してください。
10. 通知を使う場合は、[運用リファレンス](../operations/operator-reference.ja.md) の「監視」の「通知」の「始め方」を、そこにある順に行います。ディレクトリを 2 つ作って設定に `notifications` を書き、ユニットとほかのユニットに足す行を置いたら（下の「通知のユニット」）、サービスを再起動します。そのあとファイルを置き、ホストの送信の規則で止めるべき接続を止め、`notify test` で試験を送ってから、ユニットを起動します。あとから足すユニットも、すでに使っている機能のファイルを隠します。ユニットの例には、レピュテーションリストの更新の 2 行が入っています。通知が届くことは保証しません。
11. リクエストのキャプチャを使う場合は、[運用リファレンス](../operations/operator-reference.ja.md) の「リクエストのキャプチャ」の「始め方」に進みます。キャプチャのディレクトリ（権限 0700。`ReadWritePaths` の中に置きます。例は `/var/lib/tukuyomi-core/capture`）を作り、すべての実行ファイルを同じビルドに入れ替えてから、設定に `capture` を書いて、`config check` を実行し、プロキシを再起動します。キャプチャのファイルは、ログが記録しないものを平文のまま持つので、先に「注意」を読んでください。

## systemd

サービスのユニットの例を次に示します。
ほかのユニットからファイルを隠す行（`InaccessiblePaths=`）は、実行ファイルの権限（0711）と合わせて効きます（上の「実行ファイルの置き方」）。

```ini
[Unit]
Description=tukuyomi-core WAF
After=network-online.target
Wants=network-online.target

[Service]
Type=notify
User=tukuyomi
Group=tukuyomi
ExecStart=/opt/tukuyomi-core/bin/tukuyomi-proxy /etc/tukuyomi-core/config.json
ExecReload=/opt/tukuyomi-core/bin/tukuyomi-proxy config check /etc/tukuyomi-core/config.json
ExecReload=/bin/kill -HUP $MAINPID
KillMode=mixed
KillSignal=SIGTERM
TimeoutStartSec=90
TimeoutStopSec=60
LogRateLimitIntervalSec=0
Restart=on-failure
RestartSec=5
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
ReadWritePaths=/var/lib/tukuyomi-core
InaccessiblePaths=-/etc/tukuyomi-core/records-db.dsn
LimitNOFILE=65536
InaccessiblePaths=-/run/tukuyomi-core-remote

[Install]
WantedBy=multi-user.target
```

- `KillMode=mixed` にします。
  - デフォルトの `control-group` では、停止の SIGTERM が検査プロセスにも届きます。
  - 検査プロセスは SIGTERM を処理せずその場で終了するため、プロキシが検査プロセスを順に停止すること（残りの検査を終えて、終了の通知を受けること）ができなくなります。
  - `mixed` では、SIGTERM はプロキシにだけ届き、プロキシは自分で検査プロセスを停止してから終了します。
- `Type=notify` にします。
  プロキシは、起動するすべてのエンジンで検査カーネルの準備ができ、すべてのリスナーをバインドした後で `READY=1` を systemd へ送ります。
  停止の始めには `STOPPING=1` を送ります。
  `systemctl start` と、`After=` でこのユニットの後に並べたユニットは、`READY=1` が届くまで待ちます。
  `Type=simple` では、実行した時点で起動したとみなされます。
  - 通知を送るのはプロキシのメインプロセスだけで、`NotifyAccess` はデフォルト（`main`）のままで問題ありません。
  - `TimeoutStartSec` は、アップストリームの名前解決の時間（`resolve_timeout_ms`）と、検査カーネルの準備を待つ時間（`ready_wait_ms`）の合計より長くします。
    この時間が過ぎても `READY=1` が届かないと、systemd はプロキシを停止します。
- `TimeoutStopSec` は、`stop_wait_ms`、`kill_grace_ms`、ログの書き出しの 200 ms（`capture` を使うときは、さらに 200 ms）の合計より長くします。
  短いと、systemd が先に SIGKILL を送ります。
  停止の流れは、[運用リファレンス](../operations/operator-reference.ja.md) の「停止」を参照してください。
- `LogRateLimitIntervalSec=0` を指定します。
  journald のレート制限がデフォルトのままだと、リクエストが集中したときに、リクエストのログがジャーナルに入らずに失われます。
- ログはジャーナルに入ります。設定に `records` があれば、同じログがファイルにも書かれます（上の「OS ユーザーとディレクトリ」）。
  保存期間と容量は journald の設定（`/etc/systemd/journald.conf` の `SystemMaxUse`、`MaxRetentionSec` など）で決めます。
  ログにはクライアントのアドレスとパスが入ります。
  ジャーナルを読めるグループ（Ubuntu では `adm`・`systemd-journal`）に入れる OS ユーザーは、最小限にしてください。
  ログの形式は、[運用リファレンス](../operations/operator-reference.ja.md) の「ログ」を参照してください。
- 監視用のリスナー（設定の `status`）を置くと、同じホストの監視プログラムから `/healthz`・`/readyz`・`/metrics` にアクセスできます。
  ロードバランサーの準備状態の確認には、`/readyz` を使います。
- シグナルは、プロキシのメインプロセスにだけ送ってください（`ExecReload` の `$MAINPID`、または `systemctl kill --kill-whom=main`）。
  - `--kill-whom=main` を付けない `systemctl kill` は、検査プロセスにもシグナルを送ります。
  - 検査プロセスは SIGUSR1・SIGUSR2 を無視しますが、SIGTERM・SIGINT・SIGHUP が届くと終了します。
- `systemctl reload` は、2 つの `ExecReload` を順に実行します。
  SIGHUP を送るのは、`config check` が通ったときだけです。
  プロキシは設定ファイルをリロードし、停止せずに新しい設定に切り替えます（[運用リファレンス](../operations/operator-reference.ja.md) の「SIGHUP（設定のリロード）」）。
  - `config check` が受け付けない設定では、SIGHUP は送られず、`systemctl reload` が失敗を返します。
  - `config check` が通ると、`systemctl reload` は SIGHUP を送った時点で成功を返し、リロードの完了は待ちません。
    次の理由で拒否するのは動作中のプロキシだけなので、この場合も `systemctl reload` は成功を返します。
    - 動作中に変更できない設定キーが変わっていること
    - アップストリームのエンジンが稼働していないこと
    - 新しいリスナーをバインドできないこと
  - 結果はログの行と `/metrics` で確認します。
    ログでは、`reload: configuration replaced <SHA-256>` の行と `reload: configuration refused: <reason>` の行を見ます。
    `managed` のある設定では、前者の後に ` managed <version>` が続きます。
    `/metrics` では、`tukuyomi_config_reloads_total` を見ます。
  - 選択中の世代を `config check` が受け付けない間は、`systemctl reload` も拒否されます。
    なお、リロードそのものは世代に触れません。
- 設定を変更する手順: 新しい設定を別の名前のファイルに書いてから、1 回の置き換えで元のファイルと差し替えます。
  次に `systemctl reload tukuyomi-core.service` を実行し、ログの行で結果を確認します。
  動作中に変更できない設定キーを変えたときは、`systemctl restart` で再起動します。
  管理プロセス、ログ送信プロセス、検索プロセス、通知プロセスは設定をリロードしません。それらが読む設定キーを変えたら、そのプロセスを再起動します。
- 入れ替えの順序: SIGHUP を受けると停止していた以前のバージョンから入れ替えるときは、新しい実行ファイルを入れて再起動してから、ユニットの `ExecReload` を変更して `systemctl daemon-reload` を実行します。
  両方を変更してから再起動してもかまいません。
  前のバージョンのまま新しいユニットで `systemctl reload` を実行すると、前のバージョンは SIGHUP で停止します。
  exit 0 で停止するため、`Restart=on-failure` でも再起動しません。
- エンジンごとの選択に対応していない以前のバージョンから入れ替えるときは、管理プロセス、プロキシ、ログ送信プロセスを同じビルドにそろえます。
  手順と入れ替えの順序は、[運用リファレンス](../operations/operator-reference.ja.md) の「バージョンの更新」を参照してください。
- 証明書と鍵だけを読み込み直させるとき（SIGUSR2）は、次のように送ります。

  ```bash
  sudo systemctl kill -s SIGUSR2 --kill-whom=main tukuyomi-core.service
  ```

- ルールの世代の切り替え（SIGUSR1）は、次のように送ります。

  ```bash
  sudo systemctl kill -s SIGUSR1 --kill-whom=main tukuyomi-core.service
  ```

  SIGUSR1 はエンジンを 1 つずつ順に、エンジンごとの選択中の世代へ切り替えます。
  選択中の世代があるのに稼働していないエンジンは、起動します（[運用リファレンス](../operations/operator-reference.ja.md) の「SIGUSR1（世代の切り替え）」）。

- ログのディレクトリ、キャプチャのディレクトリ、制御ソケットを置くディレクトリ、管理データの保存先、managed ストアは、`ReadWritePaths` の中に置きます（上の例では `/var/lib/tukuyomi-core` の下）。
  別の場所に置く場合は、`ReadWritePaths` に追加してください。
- ポート 80・443 で待ち受けるには、`CAP_NET_BIND_SERVICE` が必要です。`http3` を使うときは、UDP のポート 443 も同じです。
  ambient ケーパビリティは検査プロセスにも引き継がれますが、検査プロセスは起動時にすべてのケーパビリティを破棄します。
  ソケットユニットからソケットを渡すときは（下の「ソケットユニット」）、プロキシは TCP のリスナーを自分ではバインドしません。
- `http3` を使うときは、再起動と停止で QUIC の接続も終わります。UDP のソケットは、新しいプロセスへ引き継ぎません。
- `LimitNOFILE` は、受け付ける接続（`max_conns`）とアップストリームへの接続を合わせた数より大きくします。
  接続ごとにファイルディスクリプターを使います。
- 設定のエラーなどで起動が拒否されると、`Restart=on-failure` により `RestartSec` ごとに再起動します。
  設定を変更する前に、`config check` で検証してください。
- `InaccessiblePaths=-/etc/tukuyomi-core/records-db.dsn` は、ログ送信プロセスの接続文字列のファイルを隠す行です。
  プロキシはこのファイルを読みません。ただし、どのサービスも同じ OS ユーザーで動くので、プロキシのプロセスが乗っ取られると、読まれるおそれがあります。
  先頭の `-` があるので、ログ送信プロセスを使わないときも、この行で困ることはありません。

### ソケットユニット

ソケットユニットを使うと、待ち受けのソケットを systemd が開いて持ち続け、プロキシは起動のときにそれを受け取って使います（ソケットアクティベーション）。
プロキシを再起動しても、ソケットは閉じません。
古いプロキシが止まってから新しいプロキシが起動するまでの間に届いた接続は、ソケットの待ち行列で待ち、新しいプロキシの準備ができると受け付けられます。
新しい接続は拒否されません。
ソケットユニットは省略できます。
使わないときは、プロキシがリスナーを自分でバインドするので、古いプロキシがリスナーを閉じてから新しいプロキシが待ち受けを始めるまで、接続は拒否されます。

再起動では、切れる接続と、失われる状態があります（下の「それでも切れるもの」）。
更新に影響が無い、という意味ではありません。

`proxy.listeners` のアドレスを書いたソケットユニットを置きます（ここでは `tukuyomi-core.socket`）。

```ini
[Unit]
Description=tukuyomi-core WAF listening sockets

[Socket]
ListenStream=0.0.0.0:80
ListenStream=0.0.0.0:443

[Install]
WantedBy=sockets.target
```

次に、プロキシのユニットの `[Unit]` に 2 行を足し、設定の `proxy` に `"socket_activation": true` を書きます（[運用リファレンス](../operations/operator-reference.ja.md) の `proxy.socket_activation`）。
ユニットのほかの部分は、上のとおりです。

```ini
[Unit]
Requires=tukuyomi-core.socket
After=network-online.target tukuyomi-core.socket
```

- `Requires=` は必要です。
  systemd は、サービスをソケットユニットに依存させません。
  書かないと、ソケットが無いままサービスが起動することがあり、そのときプロキシは起動を拒否します（`start: passed sockets refused: proxy.socket_activation is true, and no socket is passed`）。
  書いておくと、ソケットユニットの停止と再起動が、サービスの停止と再起動にもなります。
- `ListenStream=`: リスナーごとに 1 つ、`proxy.listeners` に書いたとおりのアドレスで書きます。
  プロキシは、ソケットとリスナーを、アドレスで 1 対 1 に突き合わせます。
  `0.0.0.0:80` と `[::]:80` は別のアドレスです。
  ポートだけの `ListenStream=443` は `[::]:443` になり、IPv4 のクライアントも受けるかどうかは `BindIPv6Only=` で決まります。
  `[::]` のリスナーには、`both` も `ipv6-only` も使えます。
  ソケットとリスナーが合わないときは、合わないアドレスを出して停止します（運用リファレンスの `proxy.socket_activation`）。
- `FileDescriptorName=`: プロキシは読みません。名前を付けたいときに書けますが、動作は変わりません。
- `FreeBind=yes`: ホストの IP アドレスを書いた `ListenStream=` には、これを付けると、そのアドレスがインターフェースに付く前にソケットを開けます。`0.0.0.0` と `[::]` には要りません。
- `Backlog=`: 省略します。省略したときの待ち行列の長さは、ホストの `net.core.somaxconn`（普通は 4096）です。
  自分でバインドするプロキシが求める長さは 128 です。
  プロキシが止まっている間に届いた接続は、この待ち行列で待ちます。
  いっぱいになると、システムは新しい接続の試みを捨て、クライアントは約 1 秒後にやり直します。拒否にはなりません。
  長さは、1 秒あたりの新しい接続の数に、止まっている秒数を掛けた数を目安にしてください。
- `NoDelay=` と `KeepAlive=`: 省略します。
  プロキシは、受け付けた接続ごとに `TCP_NODELAY` を設定します。クライアントの接続に keep-alive のプローブは設定しません。
- `Accept=`: 既定の `no` のままにします。`yes` にすると、接続ごとにサービスを起動して、接続済みのソケットを渡し、プロキシは起動を拒否します。
  `SocketProtocol=` に `mptcp` は指定しないでください。TCP でないソケットも受け付けません。
- `Service=`: ソケットユニットとサービスのユニットの名前が同じなので、要りません。
- `TriggerLimitIntervalSec=` と `TriggerLimitBurst=`: 既定のままにします（2 秒に 20 回）。
  サービスが動いていないときに届いた接続は、サービスを起動します。
  上限を超えると、systemd はソケットユニットを failed にし、起動し直すまで新しい接続を拒否します。
  起動に失敗し続けても上限に届かないように、`RestartSec` は例のままにしてください。
- 監視用のリスナー（`status`）、制御ソケット、`http3` の UDP のソケットは、ソケットユニットに入れません。プロキシが自分でバインドします。
  管理プロセス、ログ送信プロセス、通知プロセスはソケットを受け取らないので、ソケットユニットを付けないでください。
- このとき、プロキシは TCP のリスナーをバインドしないので、そのために `CAP_NET_BIND_SERVICE` は要りません。
  `http3` のリスナーが無く、監視用のリスナー、管理プロセス、ほかのアドレスがどれも 1024 以上のポートなら、`AmbientCapabilities` は書かなくてもかまいません。`CapabilityBoundingSet` は、行を消さずに、値を空にして `CapabilityBoundingSet=` と書きます。プロキシからすべてのケーパビリティが外れます（`systemd.exec(5)`）。

運用は次のようにします。

- 更新するときは、実行ファイルを入れ替え、`config check` で設定を検証して、サービスのユニットを再起動します。

  ```bash
  sudo systemctl restart tukuyomi-core.service
  ```

  このとき、ソケットユニットは再起動しません。
  ソケットユニットを再起動するとソケットが閉じて、待っていた接続が捨てられます。`Requires=` により、サービスも再起動します。
- `systemctl stop tukuyomi-core.service` だけでは、ソケットユニットは動いたままなので、次の接続でサービスがまた起動します（`systemctl` が警告を出します）。
  両方を止めるときは、2 つのユニットを指定します。

  ```bash
  sudo systemctl stop tukuyomi-core.socket tukuyomi-core.service
  ```
- アドレスを変えるときは、`ListenStream=` と `proxy.listeners` を一緒に変え、`systemctl daemon-reload` を実行して、ソケットユニットを再起動します。
  `socket_activation` が `true` の間は、設定のリロード（SIGHUP）ではリスナーの追加、削除、アドレスの変更ができません（`proxy.listeners cannot change while running` で拒否します）。
  ソケットユニットの再起動の間は、ソケットユニットを使わない再起動と同じように、接続を拒否します。
  アドレスを複数のソケットユニットに分け、ほかのユニットをサービスの `Sockets=` に並べることもできます（`systemd.socket(5)` と `systemd.service(5)`）。
- 起動に失敗しても、ソケットは開いたままです。
  接続したクライアントは待ち行列で待ち、`Restart=on-failure` でサービスがもう一度起動するまで、拒否されません。
  リスナーへの TCP 接続ができるかどうかだけを見るロードバランサーは、プロキシが止まっていても、リスナーを正常と見ます。
  代わりに、監視用のリスナーの `/readyz` を見てください（上の「systemd」）。

### それでも切れるもの

再起動の間も、新しい接続は拒否されません。
一方で、再起動には次の影響が残ります。

- 新しい接続は、古いプロキシが受け付けを止めてから、新しいプロキシの準備ができるまで待ちます。
  待ちの長さは、古いプロキシが止まるまでの時間と、新しいプロキシが起動するまでの時間（名前解決と検査プロセスの起動を含みます）の合計です。
  古いプロキシが止まるまでは、処理中のリクエストが無ければ短く、あれば `stop_wait_ms` までかかります（[運用リファレンス](../operations/operator-reference.ja.md) の「停止」）。
- 古いプロキシが受け付けていても、停止が始まった後に最初のリクエストを送ってきた接続には、503 を返して閉じます。
- `max_conns` をすべて使っているときは、リスナーごとに 1 本だけ、接続を受け付けたうえで、空きが出るまで待たせています。この接続は、プロキシが止まるときにリセットされます。
- 処理中のリクエストは、`stop_wait_ms` まで終わるのを待ちます。
  WebSocket のトンネル、`stream` のあるルートの応答、そのときまだ開いているものは、打ち切られます。
- `http3` の QUIC の接続は切れ、再起動の間は UDP のソケットが閉じます。その間、クライアントは TCP を使います。
- 監視用のリスナー（`status`）と制御ソケットは、再起動の間は閉じるので、そこへの確認は拒否されます。
- プロキシがメモリに持っていたものは失われます。
  レート制限の表、アップストリームのサーバーの失敗の数・drain・重み、sticky の Cookie の鍵、メトリクス、検査プロセスの状態です。

### ソケットユニットへの切り替え

自分でバインドするプロキシ（0.5.1 以前）から切り替える手順です。
古いプロキシは、ソケットを引き継げません。
そのため、この最初の切り替えでは、短い間、接続を拒否します。これ以降の更新では拒否しません。

1. 実行ファイルを、すべて新しいものに入れ替えます（運用リファレンスの「バージョンの更新」）。
   動いているプロキシは、古いファイルのまま動き続けます。
2. 今の設定を、新しい `config check` で検証します。
3. ソケットユニットを置き、プロキシのユニットに 2 行を足して、`systemctl daemon-reload` を実行します。
   ソケットユニットは、起動時に開始するように `systemctl enable tukuyomi-core.socket` で有効にします（これでは起動しません）。何も止まりません。
4. 設定の `proxy` に `"socket_activation": true` を足し、`config check` で検証します。
   古いプロキシに `systemctl reload` を実行してはいけません。古いプロキシは、新しい設定キーを未知のキーとして拒否します。
5. 切り替えます。
   接続を拒否するのは、古いプロキシがリスナーを閉じてから、ソケットユニットがソケットを開くまでの間です。
   リスナーを閉じるのは、古いプロキシが停止で最初にすることです。
   この間を短くするには、systemd に、古いプロキシの停止を待たずに指示し（`--no-block`）、すぐにソケットユニットを起動します。
   古いプロキシがまだアドレスを持っている間は開けないので、成功するまで繰り返してください。

   ```bash
   sudo systemctl stop --no-block tukuyomi-core.service
   sudo systemctl start tukuyomi-core.socket
   sudo systemctl start tukuyomi-core.service
   ```

   3 つ目のコマンドが、新しいプロキシを起動します。古いプロキシの停止が終わるのを待ち、そのあと新しいプロキシの準備ができるまで待ちます。
   古いプロキシの停止には `systemctl kill` を使わないでください。シグナルを送るだけで、systemd がプロセスの終了を知るまでユニットは動いたままです。動いているユニットへの `start` は何もしないので、クライアントの接続が無いと、新しいプロキシは起動しません。
   簡単な手順は、`systemctl stop tukuyomi-core.service`、`systemctl start tukuyomi-core.socket`、`systemctl start tukuyomi-core.service` の順です。ただし、古いプロキシが止まるまでの間、接続を拒否します。
6. `ss -ltnp` で、待ち受けのソケットを持つのが systemd であることを確かめ、`/readyz` と `start: listening` の行で、プロキシの準備ができたことを確かめます。

ソケットユニットを使わない状態へ戻すには、次のようにします。

1. 2 つのユニットを止めます（`systemctl stop tukuyomi-core.service tukuyomi-core.socket`）。ここから接続を拒否します。
2. 前の設定ファイル（`socket_activation` が無いもの）に戻します。前のプロキシは、この設定キーを未知のキーとして拒否します（exit 2）。
3. プロキシのユニットから 2 行を外し、`systemctl disable tukuyomi-core.socket` と `systemctl daemon-reload` を実行します。前のプロキシは、ソケットが渡されると起動を拒否します（`a descriptor above 2 is not close-on-exec`）。
4. 前の実行ファイルに戻し、サービスのユニットを起動します。待ち受けを始めるまでは、そのプロキシの再起動と同じように、接続を拒否します。ルールストアなどは、運用リファレンスの「前のバージョンへの切り戻し」のとおりに戻します。

### 管理プロセスのユニット

管理プロセスはプロキシとは別のユニットで動かします。
実行ファイル、設定ファイル、OS ユーザーはプロキシと同じです。
ユニットの例を次に示します。

```ini
# tukuyomi-core-admin.service
[Unit]
Description=tukuyomi-core admin
After=network.target

[Service]
Type=notify
User=tukuyomi
Group=tukuyomi
ExecStart=/opt/tukuyomi-core/bin/tukuyomi-proxy admin /etc/tukuyomi-core/config.json
KillMode=mixed
KillSignal=SIGTERM
TimeoutStopSec=60
LogRateLimitIntervalSec=0
Restart=on-failure
RestartSec=5
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
ReadWritePaths=/var/lib/tukuyomi-core
InaccessiblePaths=-/etc/tukuyomi-core/records-db.dsn
InaccessiblePaths=-/var/lib/tukuyomi-core/acme
InaccessiblePaths=-/var/lib/tukuyomi-core/tls
InaccessiblePaths=-/var/lib/tukuyomi-core/challenges
IPAddressDeny=any
IPAddressAllow=localhost
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6

[Install]
WantedBy=multi-user.target
```

- `Type=notify` にします。
  管理プロセスはリスナーをバインドした後に `READY=1` を送り、停止の始めに `STOPPING=1` を送ります。
- `KillMode=mixed` にします。
  管理プロセスはルールのインポートの事前検証で検査プロセスを起動します。
  停止の SIGTERM がメインプロセスにだけ届けば、管理プロセスは実行中の事前検証を終えて、検査プロセスと作業ディレクトリを片付けます。
- 停止のシグナル（SIGTERM、SIGINT、SIGHUP）を受けると、管理プロセスはリスナーを閉じ、処理中のリクエストを最大 10 秒待ちます。
  `TimeoutStopSec` はこの 10 秒より長くします。
  インポートの事前検証が実行中の場合に備えて、その検査プロセスを停止する時間（`proxy.stop_inspect_ms` と `kernel.kill_grace_ms`）も加えておきます。
- `LogRateLimitIntervalSec=0` を指定します。
  監査ログは標準エラー（ジャーナル）にも出るため、journald のレート制限で失われないようにします。
- 検査プロセスの実行ファイル（`kernel.inspector`）と作業ディレクトリ（`kernel.tmp_root`）は、プロキシと同じものを使います。
  ModSecurity の世代では、実行ファイルは `kernel.engines` の方を使います。
  インポートの事前検証で起動する検査プロセスも、プロキシの場合と同じく、Landlock と seccomp のフィルターで自身の権限を制限します。
- 管理プロセスは `admin.listen` のループバックアドレスで、平文の HTTP で待ち受けます。
  1024 以上のポートなら、`AmbientCapabilities` は不要です。
- 管理プロセス自身の動作設定は、起動時の設定で決まり、プロキシと違って SIGHUP でリロードしません。`GET /api/config` と、managed 設定の検証や変更のときは、設定ファイルを読み直します。
  管理プロセスにとって、SIGHUP は停止のシグナルです。
  設定を変更したら、`config check` で検証してから `systemctl restart` で再起動します。`ExecReload` は置きません。
- プロキシが動作していなくても管理プロセスは起動しますが、その間は、世代の切り替えも managed 設定の反映も依頼できません。
- 外部から使う場合は、プロキシの TLS リスナーのルートから、`admin.listen` のアドレスへ転送します。
  `admin.listen` はアップストリームのサーバーに指定できます。
  `managed` のある設定では、ルートではなく `admin.route` で転送し、`admin.listen` はアップストリームのサーバーには指定できません（[運用リファレンス](../operations/operator-reference.ja.md) の「`admin`」）。
  ルートの書き方は、[管理リファレンス](../operations/admin-reference.ja.md) の「外部からの利用」を参照してください。
  画面と API の使い方は、同じ文書を参照してください。
- ログはジャーナルに入ります。監査ログは、管理データの保存先の `audit/` にも書かれます。
- 管理プロセスのユニットも、同じ行（`InaccessiblePaths=-/etc/tukuyomi-core/records-db.dsn`）で、ログ送信プロセスの接続文字列のファイルを隠します。管理プロセスは、このファイルを読みません。アカウントの鍵、TLS の鍵、チャレンジのディレクトリ（`/var/lib/tukuyomi-core/acme`、`tls`、`challenges`）も隠します。管理プロセスは、どれも読み書きしません。`IPAddressDeny=any` と `IPAddressAllow=localhost` で、自分のホスト以外のアドレスには接続できなくします。管理プロセスが待ち受けるのはループバックのアドレスだけで（`admin.listen`。設定は、それ以外を拒否します）、プロキシへは Unix ソケットで届くので、必要なのは `localhost`（127.0.0.0/8 と ::1）だけです。`RestrictAddressFamilies` で、Unix と IP のソケットだけを残します。鍵のファイルを別の場所に置いているときは、その場所を隠してください。どのユニットも同じ OS ユーザーで動くので、乗っ取られた管理プロセスにも、ユニットが残す権限はあります（「管理画面のためのソケットのユニット」）。

### ログ送信プロセスのユニット

ログを DB へ送る場合は、ログ送信プロセスをプロキシとは別のユニットで動かします。
設定ファイルと OS ユーザーはプロキシと同じです。
ユニットの例を次に示します。

```ini
# tukuyomi-core-records-ship.service
[Unit]
Description=tukuyomi-core records shipper
After=network-online.target
Wants=network-online.target

[Service]
Type=notify
User=tukuyomi
Group=tukuyomi
ExecStart=/opt/tukuyomi-core/bin/tukuyomi-records-ship /etc/tukuyomi-core/config.json
KillSignal=SIGTERM
TimeoutStopSec=150
Restart=on-failure
RestartSec=5
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
ReadWritePaths=/var/lib/tukuyomi-core
InaccessiblePaths=-/run/tukuyomi-core-remote

[Install]
WantedBy=multi-user.target
```

- `Type=notify` にします。
  ログ送信プロセスは起動時の検証を終えた後に `READY=1` を送り、停止の始めに `STOPPING=1` を送ります。
  DB には `READY=1` の後に接続します。
  DB に接続できないときは待ってから再試行するので、DB のユニットの後に並べる必要はありません。
- `TimeoutStopSec` は長めにします。
  停止のシグナルは DB の呼び出しが終わるまで処理されないため、停止までに長いと 1〜2 分かかります。
  それより短くて SIGKILL になった場合でも、行と位置は同じトランザクションで DB に入るため、次の起動では続きから送ります。
- ログのディレクトリは、`ReadWritePaths` の中に置きます。ログ送信プロセスがこのディレクトリに `ship.state` を書くためです。
- DB がログインを拒否すると、ログ送信プロセスは exit 1 で終了し、`Restart=on-failure` により `RestartSec` ごとに再起動します。
  接続文字列を直すまで、これを繰り返します。
- DB サーバーの証明書を独自の認証局で発行したときは、その認証局の証明書を入れたファイルを `Environment=SSL_CERT_FILE=<path>` で渡します。
- 設定ファイルと接続文字列のファイルは起動時に 1 回だけ読み、プロキシと違って SIGHUP でリロードしません。
  ログ送信プロセスにとって、SIGHUP は停止のシグナルです。
  変更したら、`systemctl restart` で再起動します。`ExecReload` は置きません。
- ログ送信プロセスはプロキシと同じ設定ファイルを読み、未知の設定キーを含む設定ファイルは受け付けません。
  設定に新しい設定キー（`managed`、`host_policies`、`expose_waf_debug_headers`、`block_response`、`upstream_error_response`、`reputation_store`、`reputation`、`notifications`、`kernel.default_engine`、`kernel.response_queue`、`proxy.inspect_response_body`、`proxy.inspect_response_wait_ms`、ルートの `inspect_response`、アップストリームの `engine`・`balance`・`health`・`sticky`、リスナーの `proxy_protocol` など）を書く前に、ログ送信プロセスの実行ファイルをプロキシと同じビルドのものに入れ替えてください。
  前のビルドのままだと、ログ送信プロセスは次の起動で設定を受け付けず、起動しません（[運用リファレンス](../operations/operator-reference.ja.md) の「ログ送信プロセスの起動」）。
- プロキシが動作していなくても、ログ送信プロセスは起動し、ファイルにあるログを送ります。
  プロキシは `required` のルートへのリクエストを拒否して、ログ送信プロセスが動作していないこと（`ship.state` が 90 秒より古いこと）を示します。
- ログ送信プロセスのログは、ジャーナルに入ります。

### 検索プロセスのユニット

管理画面から DB のログを検索する場合は、検索プロセスを、ほかのユニットとは別のユニットで動かします。
実行ファイルはログ送信プロセスと同じで、その `search` コマンドです。設定ファイルと OS ユーザーはプロキシと同じです。
先に、設定に `records.search` を書きます（DB のユーザーと接続文字列も含めて、[運用リファレンス](../operations/operator-reference.ja.md) の「DB のログの検索」）。
ディレクトリを作り、このユニットと、ほかのユニットに足す行（下）を入れ、サービスを再起動してから、このユニットを起動します。
ユニットの例を次に示します。

```ini
# tukuyomi-core-search.service
[Unit]
Description=tukuyomi-core log search
After=network-online.target
Wants=network-online.target

[Service]
Type=notify
User=tukuyomi
Group=tukuyomi
ExecStart=/opt/tukuyomi-core/bin/tukuyomi-records-ship search /etc/tukuyomi-core/config.json
KillSignal=SIGTERM
TimeoutStopSec=30
Restart=on-failure
RestartSec=5
UMask=0077
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
CapabilityBoundingSet=
AmbientCapabilities=
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
ReadWritePaths=/var/lib/tukuyomi-search
InaccessiblePaths=-/var/lib/tukuyomi-core
InaccessiblePaths=-/etc/tukuyomi-core/records-db.dsn
InaccessiblePaths=-/etc/tukuyomi-core/country.mmdb
InaccessiblePaths=-/etc/tukuyomi-notifications
InaccessiblePaths=-/var/lib/tukuyomi-notifications
InaccessiblePaths=-/etc/tukuyomi-reputation
InaccessiblePaths=-/var/lib/tukuyomi-reputation

[Install]
WantedBy=multi-user.target
```

- `Type=notify` にします。
  検索プロセスは、起動時の検証を終えた後に `READY=1` を送り、停止の始めに `STOPPING=1` を送ります。
  起動のときは DB に接続しないので、DB のユニットの後に並べる必要はありません。
  `TimeoutStopSec=30` で足ります。動作中の検索には、終わるまで 10 秒までの時間があります。
- 書き込む場所は、ソケットのディレクトリ（`records.search.socket` のディレクトリ）の `ReadWritePaths` だけです。
  ユニットを起動する前に、ディレクトリを作っておきます（所有者はサービスの OS ユーザー、権限は 0700。上の「OS ユーザーとディレクトリ」）。
  無いと、プロセスが動く前に、systemd が `ReadWritePaths` の準備に失敗することがあります。
  プロセスが動いて、ディレクトリを使えなかったときは、`records-search: search socket refused: <reason>` の行を出して、exit 1 で終わります。
- `InaccessiblePaths=` の行は、検索プロセスが読まない場所を隠します。
  プロキシのディレクトリ（`/var/lib/tukuyomi-core`）、ログ送信プロセスの接続文字列のファイル（書き込める DB のユーザーのもの）、国のデータベース、通知とレピュテーションリストの更新のファイルとストアです（使っていなければ、あっても害はありません）。
  検索プロセスは `/etc/tukuyomi-core/config.json` と、自分の接続文字列のファイルを読むので、隠さないでください。構成に合わせて、行を変えてください。
  行がファイルを隠すのは、そのユニットのファイルシステムの中だけです。プロセスの `/proc` を通る道は、実行ファイルの権限（0711。上の「実行ファイルの置き方」）が閉じるので、実行ファイルはそこに書いたとおりに置いてください。
  検索用の接続文字列のファイル（`records.search.db_dsn_file`。例では `/etc/tukuyomi-search/records.dsn`）は、このユニットだけが読める場所に置きます。ほかのユニットからは、次の表の行で隠します。
- `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6` は、プロセス自身が使うもの（`NOTIFY_SOCKET`、ソケット、DB への接続）です。
  DB にだけ接続させたいときは、`IPAddressDeny=any` と `IPAddressAllow=<DB のアドレス>`（このホストの DB なら `localhost`）を足します。これらの行は Unix ドメインソケットには効きません。
- `User=` は、プロキシと管理プロセスと同じ OS ユーザーです。ソケットは、0700 のディレクトリの中の 0600 なので、使えるのはその OS ユーザーだけです。検索プロセスは root では動きません。
- `ExecReload` は置きません。検索プロセスにとって、SIGHUP は停止のシグナルで、設定も接続文字列も読み直しません。
  変更したら、`systemctl restart` で再起動します。
- 検索プロセスはプロキシと同じ設定ファイルを読み、未知の設定キーを含む設定ファイルは受け付けません。
  `records.search` を書く前に、ログ送信プロセスの実行ファイルをプロキシと同じビルドのものに入れ替えてください。
- プロキシや DB が動作していなくても、検索プロセスは起動します。DB に接続できないことは、その検索への答えで、止まる理由ではありません。
- ログは、ジャーナルに入り、1 行が 1 件の JSON です。クライアントのアドレスも、リクエストの値も入りません。書くのは、プロセスと DB のことと、検索ごとの、使った条件の名前と返した件数です（[運用リファレンス](../operations/operator-reference.ja.md) の「検索プロセスの起動」）。

検索の接続文字列とソケットは、ほかのユニットから隠します。
使っているユニットの `[Service]` に、次の行を足し、`sudo systemctl daemon-reload` を実行して、動いているサービスのうち、変えたものを再起動してください。ユニットの次の起動から効きます。
接続文字列を読めるプロセスは、DB のすべてのログを読めますし、ソケットに接続できるプロセスは、それを頼めます。ソケットに届くのは、管理プロセスだけにします。下の行と、実行ファイルの権限の両方が必要です。

| ユニット | 足す行 |
|---|---|
| `tukuyomi-core.service` | `InaccessiblePaths=-/etc/tukuyomi-search` と `InaccessiblePaths=-/var/lib/tukuyomi-search` |
| `tukuyomi-core-admin.service` | `InaccessiblePaths=-/etc/tukuyomi-search` |
| `tukuyomi-core-records-ship.service`、`tukuyomi-core-acme.service`、`tukuyomi-core-notifications.service`、`tukuyomi-core-reputation.service` | `tukuyomi-core.service` と同じ |

- 管理プロセスはソケットに届く必要があるので、そのユニットでは `/var/lib/tukuyomi-search` を隠さないでください。
  `ProtectSystem=strict` で、そのユニットではこのディレクトリが読み取り専用になりますが、その中のソケットへの接続はできます。
- プロキシと管理プロセスが読み書きするファイルは `/var/lib/tukuyomi-core` にあり、検索のソケットのディレクトリはその下に置きません（検索のユニットは `/var/lib/tukuyomi-core` を隠します）。

### 証明書の更新のタイマー

`acme renew` を毎日実行する例を次に示します。

```ini
# tukuyomi-core-acme.service
[Unit]
Description=tukuyomi-core certificate renewal (ACME)
After=network-online.target tukuyomi-core.service
Wants=network-online.target

[Service]
Type=oneshot
User=tukuyomi
Group=tukuyomi
ExecStart=/opt/tukuyomi-core/bin/tukuyomi-proxy acme renew /etc/tukuyomi-core/config.json
ExecStopPost=+/bin/systemctl kill --kill-whom=main -s SIGUSR2 tukuyomi-core.service
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
ReadWritePaths=/var/lib/tukuyomi-core
InaccessiblePaths=-/run/tukuyomi-core-remote
```

```ini
# tukuyomi-core-acme.timer
[Unit]
Description=Daily tukuyomi-core certificate renewal

[Timer]
OnCalendar=daily
RandomizedDelaySec=1h
Persistent=true

[Install]
WantedBy=timers.target
```

- コマンドが証明書を書いても、動作中のプロキシはそのことを検知しません。
  このユニットはコマンドの後に SIGUSR2 を送り、プロキシに新しい証明書を読み込ませます。
  - `systemctl reload` を使わないのは、SIGHUP では設定ファイルの全体を読み込むためです。
    タイマーが実行されたときに編集途中の設定を読み込まないように、証明書と鍵だけを読み込む SIGUSR2 を送ります。
- `ExecStopPost` は、コマンドが失敗しても実行されます。
  証明書が 1 つでも `failed` になると、コマンドは exit 1 で終わります。`failed` の証明書のファイルは前のまま残ります。
  その場合も SIGUSR2 は送られるので、更新できたほかの証明書は使われ始めます。
  SIGUSR2 を受けたプロキシは、読み込んだ証明書がすべて検証に通るときだけ入れ替えるので、失敗したときに SIGUSR2 を送っても問題はありません。
- `ExecStopPost` の先頭の `+` は、`systemctl kill` を root で実行するための指定です。
  コマンドそのものは、サービスの OS ユーザーで実行されます。
- `ExecStartPost=+` で SIGUSR2 を送っているユニットは、その行を上の `ExecStopPost=+` の行に変更し、`systemctl daemon-reload` を実行してください。
  `ExecStartPost` はコマンドが exit 0 で終わったときだけ実行されるので、証明書が 1 つ `failed` になるだけで、更新できたほかの証明書も次に SIGUSR2 か SIGHUP を送るまで使われません。
- 同じ設定の 2 つの `acme renew` は、ロック（`acme.challenge_dir` のファイル `.lock`）で分けます。ロックは、チャレンジのファイルを最初に書く直前に取ります。バージョンを付けた実行（運用者の実行や、管理画面が頼んだ実行）がロックを持たれていると、その証明書は `acme renew: <place>: another acme renew is running` で終わります。タイマーの実行は、1 秒おきに最大 60 秒まで取り直すので、運用者の実行がタイマーの時刻と重なっても、次の日まで待たずに済みます。systemd のタイマーは重なりません。このロックは 0.5.1 には無いので、更新の間は、古いコマンドと新しいコマンドを同時に実行しないでください。
- ACME のサイトについて、ホストの組み合わせを変更したバージョンを managed 設定で反映したときは、タイマーを待たずに `systemctl start tukuyomi-core-acme.service` でこのサービスを実行してください（[運用リファレンス](../operations/operator-reference.ja.md) の「ACME のサイト」）。
- 初回の発行の手順は、[運用リファレンス](../operations/operator-reference.ja.md) の「ACME」を参照してください。

### 通知のユニット

通知を使うときは、通知プロセスを、プロキシとは別のユニットで動かします。同じ実行ファイルの `notify` コマンドで、プロキシと同じ設定ファイルと OS ユーザーを使います。
[運用リファレンス](../operations/operator-reference.ja.md) の「通知」の「始め方」にある順に進めてください。先にディレクトリを作り、このユニットとほかのユニットに足す行を置いて、サービスを再起動します。そのあとでファイルを置き、このユニットを起動します。試験を送る前に、ホストの送信の規則を確認してください（同じ節の「設置の条件」）。ユニットの例を次に示します。

```ini
# tukuyomi-core-notifications.service
[Unit]
Description=tukuyomi-core notifications
After=network-online.target tukuyomi-core.service
Wants=network-online.target

[Service]
Type=notify
User=tukuyomi
Group=tukuyomi
ExecStart=/opt/tukuyomi-core/bin/tukuyomi-proxy notify /etc/tukuyomi-core/config.json
KillSignal=SIGTERM
TimeoutStartSec=30
TimeoutStopSec=15
Restart=on-failure
RestartSec=5
UMask=0077
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
CapabilityBoundingSet=
AmbientCapabilities=
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
ReadWritePaths=/var/lib/tukuyomi-notifications
InaccessiblePaths=-/var/lib/tukuyomi-core
InaccessiblePaths=-/etc/tukuyomi-core/records-db.dsn
InaccessiblePaths=-/etc/tukuyomi-core/country.mmdb
InaccessiblePaths=-/etc/tukuyomi-reputation
InaccessiblePaths=-/var/lib/tukuyomi-reputation
InaccessiblePaths=-/run/tukuyomi-core-remote

[Install]
WantedBy=multi-user.target
```

- `Type=notify` にします。通知プロセスは、最初の状態のファイルを書いた後に `READY=1` を、停止を始めるときに `STOPPING=1` を送ります。停止には長くても約 10 秒かかるので、`TimeoutStopSec=15` で足ります。
- `After=` は、両方のサービスを起動するとき（ブートのときなど）の順序を決めます。プロキシの準備ができる前に、通知プロセスが `unreadable` を通知しないようにするためです。`Requires=` と `PartOf=` は付けません。プロキシが停止するとき、通知プロセスは、それを通知するために動き続ける必要があります。
- `User=` は、プロキシと管理プロセスと同じ OS ユーザーにします。管理プロセスが状態のファイルを読み、ファイルの所有者を検証するためです。別のユーザーだと、`GET /api/notifications` が 503 になります。通知プロセスは root では動きません。
- `ExecReload` は書きません。通知プロセスにとって SIGHUP は停止のシグナルで、設定もファイルも読み直しません。変更したら、`systemctl restart` で再起動します。
- `Restart=on-failure` と `RestartSec=5` は、ログ送信プロセスのユニットと同じです。解消しないエラー（ディレクトリを使えない、別のプロセスがロックを持っている、ファイルを使えない、設定のエラー）があると、5 秒ごとに再起動し、そのたびに同じ行をジャーナルに書きます。原因はジャーナルで確認してください。
- 書き込める場所は、`notifications.dir` のディレクトリだけです（`ReadWritePaths`）。ほかのサービスを再起動し、ユニットを起動する前に、そのディレクトリを作ります（所有者はサービスの OS ユーザー、権限は 0700）。ディレクトリが無いと、プロセスが動く前に、systemd が `ReadWritePaths` を用意できずに失敗することがあります。プロセスが動いてもディレクトリを使えないときは、`notifications: the notifications directory cannot be used` を出して exit 1 で終了します。
- `InaccessiblePaths=` の行は、通知プロセスが読まない場所を隠します。プロキシのディレクトリ（`/var/lib/tukuyomi-core`）、DSN のファイル、国のデータベース、レピュテーションリストの更新のファイルとストア（`/etc/tukuyomi-reputation` と `/var/lib/tukuyomi-reputation`。リストを取得しなくても、害はありません）です。このユニットを、リストの更新より後に足すとき、この 2 行が、リストの URL を守ります。`/etc/tukuyomi-core/config.json` は読むので、隠さないでください。行は、自分の配置に合わせて変えます。
- `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6` は、プロセス自身が使うもの（`NOTIFY_SOCKET`、監視用のリスナー、送信先）です。
- このユニットは、ホスト自身の公開アドレスへの接続を止めません。ホストの送信の規則を設定してください（[運用リファレンス](../operations/operator-reference.ja.md) の「通知」の「設置の条件」）。
- ログはジャーナルに、1 行ずつの JSON で出ます。

URL と鍵を、ほかのサービスから隠します。上の 4 つのユニットのうち使っているものの `[Service]` に、次の行を足します（証明書の更新は、タイマーではなく `tukuyomi-core-acme.service` に足します）。次に `sudo systemctl daemon-reload` を実行し、変更した動作中のサービスを再起動します。行は、ユニットの次の起動から有効になります。`tukuyomi-core-acme.service` は再起動の必要はありませんが、変更前に始まった実行は、そのままファイルを読めます。その実行が終わるのを待ってから、URL と鍵を置いてください。次の実行からは、足した行が有効です。

| ユニット | 足す行 |
|---|---|
| `tukuyomi-core.service` | `InaccessiblePaths=-/etc/tukuyomi-notifications` と `InaccessiblePaths=-/var/lib/tukuyomi-notifications` |
| `tukuyomi-core-admin.service` | `InaccessiblePaths=-/etc/tukuyomi-notifications` と `ReadOnlyPaths=-/var/lib/tukuyomi-notifications` |
| `tukuyomi-core-records-ship.service` | `tukuyomi-core.service` と同じ |
| `tukuyomi-core-acme.service` | `tukuyomi-core.service` と同じ |

- 管理プロセスは状態のファイルを読むので、そのユニットでは、状態のディレクトリに `InaccessiblePaths` を使わないでください。API が 503 になります。`ReadOnlyPaths` は、そのユニットの中で対象を読み取り専用にします。`ProtectSystem=strict` でも読むことはできます。
- 通知の CA のファイルを、ほかのユニット（アップストリームの CA や ACME の CA）と共有するときは、隠すディレクトリの外で、サービスのユーザーが読めて変更できない場所に置きます。

### レピュテーションリストの更新のタイマー

IP レピュテーションのリストを配布元から取るとき（`reputation_store.feed`）は、`reputation fetch` を timer から実行します。サービスは、同じ実行ファイルの短時間のコマンドで、プロキシと同じ設定ファイルと OS ユーザーを使います。
[運用リファレンス](../operations/operator-reference.ja.md) の「IP レピュテーション」の「リストの取得」を、そこにある順に進めてください。
timer を有効にする前に、配布元の利用条件、更新頻度、取得回数の制限を確認し、最小の間隔を守ってください。1 日 1 回実行する例を次に示します。

```ini
# tukuyomi-core-reputation.service
[Unit]
Description=tukuyomi-core reputation list update
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
User=tukuyomi
Group=tukuyomi
ExecStart=/opt/tukuyomi-core/bin/tukuyomi-proxy reputation fetch /etc/tukuyomi-core/config.json
TimeoutStartSec=60
TimeoutStopSec=10
UMask=0077
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
CapabilityBoundingSet=
AmbientCapabilities=
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
ReadWritePaths=/var/lib/tukuyomi-reputation
InaccessiblePaths=-/var/lib/tukuyomi-core
InaccessiblePaths=-/etc/tukuyomi-core/records-db.dsn
InaccessiblePaths=-/etc/tukuyomi-core/country.mmdb
InaccessiblePaths=-/etc/tukuyomi-notifications
InaccessiblePaths=-/var/lib/tukuyomi-notifications
InaccessiblePaths=-/run/tukuyomi-core-remote
```

```ini
# tukuyomi-core-reputation.timer
[Unit]
Description=Daily tukuyomi-core reputation list update

[Timer]
OnCalendar=daily
RandomizedDelaySec=1h
Persistent=true

[Install]
WantedBy=timers.target
```

- `Type=oneshot` にします。サービスには、`Restart=`、`ExecReload=`、`ExecStopPost=`、`RemainAfterExit=` を付けません。コマンドは 1 回だけ試し、次の試行は timer の次の実行です。プロキシにシグナルを送らず、プロキシが動いている必要もありません。新しいリストは、プロキシが 1 秒ほどで自分で取り込みます。
- `ReadWritePaths` は、ストア（`reputation_store.dir`）を、`ProtectSystem=strict` の書き込みの制限の例外にします。コマンドは、そこに書き込めます。ディレクトリの所有者と権限は変えません。最初の実行の前に、そのディレクトリを作ります（所有者はサービスの OS ユーザー、権限は 0700）。ディレクトリが無いと、コマンドが動く前に、systemd が `ReadWritePaths` を用意できずに失敗することがあります。
- `InaccessiblePaths=` の行は、コマンドが読まない場所を隠します。`/var/lib/tukuyomi-core`（ルール、ログ、管理データ、TLS の鍵、制御ソケット）、DSN のファイル、国のデータベース、通知のファイルと状態です。コマンドは `/etc/tukuyomi-core/config.json` と `feed` の 2 つのファイルを読むので、隠さないでください。行は、自分の配置に合わせて変えます。ストアは、例のように `/var/lib/tukuyomi-core` の外に置いてください。このユニットは、そのディレクトリを隠すためです。
- `ProtectSystem=strict` が制限するのは書き込みで、読み取りではありません。ほかの場所に別の秘密を置いているときは、その場所も隠してください。`RestrictAddressFamilies` は、アドレスもポートも制限しません。ホストの送信の規則を設定してください（[運用リファレンス](../operations/operator-reference.ja.md) の「IP レピュテーション」の「リストの取得」）。`AF_UNIX` は、システムの名前解決がローカルのソケットを使うことがあるので、例では残してあります。ホストに必要なものを確認してください。
- 例の timer は 1 日 1 回です。停止の後の実行（`Persistent=true`）、ランダムな遅れ、手動の実行があるので、24 時間を最小の間隔として守るものではありません。配布元が最小の間隔を指定しているときは、それより長い間隔にします。
- `max_age_ms` の既定は 24 時間なので、1 日 1 回取得するリストは、次の実行の前に、しばらく古いとみなされることがあります。例では 48 時間にしています。配布元の更新頻度と、許せる古さから決めてください。
- 最初の取得は `sudo systemctl start tukuyomi-core-reputation.service` で行い、結果を確認してから、timer を有効にします（`sudo systemctl enable --now tukuyomi-core-reputation.timer`）。
- `feed`、URL のファイル、CA のファイル、ユニットを変えるときは、timer を止め（`sudo systemctl disable --now tukuyomi-core-reputation.timer`）、実行中のサービスが終わるのを待ちます。`reputation_store` の変更には、プロキシと管理プロセスの再起動が必要です（リロードは拒否されます）。
- ログは journal に出ます。結果の 2 行と、失敗したときの `reputation fetch:` で始まる 1 行です。

URL のファイルとストアを、ほかのサービスから隠します。下のユニットのうち使っているものの `[Service]` に、次の行を足します。あとから足すユニットも、すでに使っている機能のファイルを、同じように隠します。通知のユニットの例には、下の表の `tukuyomi-core-notifications.service` の 2 行が入っています（上の「通知のユニット」）。取得を使わなくても、害はありません。`sudo systemctl daemon-reload` を実行し、変更した動作中のサービス（通知プロセスも）を再起動します。変更前に始まった `tukuyomi-core-acme.service` の実行は、そのままファイルを読めるので、終わるのを待ってから、URL のファイルを置いてください。

| ユニット | 足す行 |
|---|---|
| `tukuyomi-core.service` | `InaccessiblePaths=-/etc/tukuyomi-reputation` と `ReadOnlyPaths=-/var/lib/tukuyomi-reputation` |
| `tukuyomi-core-admin.service` | `tukuyomi-core.service` と同じ |
| `tukuyomi-core-records-ship.service` | `InaccessiblePaths=-/etc/tukuyomi-reputation` と `InaccessiblePaths=-/var/lib/tukuyomi-reputation` |
| `tukuyomi-core-acme.service` | `tukuyomi-core-records-ship.service` と同じ |
| `tukuyomi-core-notifications.service` | `tukuyomi-core-records-ship.service` と同じ（「通知のユニット」の例には、すでに入っています。前に作ったユニットには足してください） |

- プロキシはストアを読み、管理プロセスはリストの状態を出すために読みます。`ReadOnlyPaths` は、そのユニットの中で対象を読み取り専用にします。ファイルの所有者と権限は変えません。`ProtectSystem=strict` でも読むことはでき、2 つとも、そこには何も書きません。この 2 つのユニットでは、ストアを `InaccessiblePaths` で隠さないでください。どちらも、ストアを読む必要があります。ファイルの権限だけでは、同じ OS ユーザーで動くほかのサービスから URL のファイルを守れません。設定のパスの検査も、別のプロセスが読むのを防げません。隠すのは表の行で、`/proc` を通る道は、実行ファイルの権限が閉じます（上の「実行ファイルの置き方」）。
- `feed` の CA のファイルを、ほかのユニット（アップストリームの CA、ACME の CA、通知の CA）と共有するときは、隠すディレクトリの外で、サービスのユーザーが読めて変更できない場所に置きます。

管理画面のためのソケットのユニットを使うときは、そのディレクトリも、管理プロセスのユニット以外のユニットから隠します。プロキシ、ログ送信プロセス、通知プロセス、証明書の更新、レピュテーションリストの更新に、`InaccessiblePaths=-/run/tukuyomi-core-remote` を足します（例には、この行があります。下の「管理画面のためのソケットのユニット」を参照）。

### 管理画面のためのソケットのユニット

管理画面からは、managed 設定のバージョンを反映する前にそのバージョンの証明書を発行すること、レピュテーションリストを取得・インポートすることができます。
管理プロセスは、これらを自分では行いません。
管理プロセスには、ホストの外へ出る手段も、ACME のアカウントの鍵も、証明書の鍵も、リストの URL もありません。
代わりに、systemd のソケットのユニットに頼みます。
systemd は、接続のたびにサービスのインスタンスを 1 つ起動し、その接続をインスタンスの標準入力・標準出力・標準エラーにします。
インスタンスの中のコマンド（`acme serve`、`reputation serve`）が作業をします。
コマンドは、手で実行するときと同じように、依頼、設定、保管場所をもう一度検証します。
画面には、コマンドが書いた内容が出ます。

使うには、`admin` オブジェクトに、それぞれのユニットのソケットのパスを書きます（[運用リファレンス](../operations/operator-reference.ja.md) の「`admin`」を参照）。
証明書の発行には `acme_socket`、リストの取得とインポートには `reputation_socket` を使います。
どちらも省略できます。読むのは管理プロセスだけです。
キーを書かないと、管理画面にはそのボタンが出ず、ホストで実行するコマンドが表示されます。
`admin` を変える設定のリロードは、プロキシが断ります。変更したら、プロキシと管理プロセスを再起動します。

証明書の発行のユニットです。

```ini
# tukuyomi-core-acme-issue.socket
[Unit]
Description=tukuyomi-core: the admin screen asks for certificates

[Socket]
ListenStream=/run/tukuyomi-core-remote/acme.sock
SocketUser=tukuyomi
SocketGroup=tukuyomi
SocketMode=0600
Accept=yes
MaxConnections=1
TriggerLimitIntervalSec=0

[Install]
WantedBy=sockets.target
```

```ini
# tukuyomi-core-acme-issue@.service
[Unit]
Description=tukuyomi-core certificate issue for the admin screen (%i)
After=network-online.target
Wants=network-online.target
CollectMode=inactive-or-failed

[Service]
Type=oneshot
User=tukuyomi
Group=tukuyomi
ExecStart=/opt/tukuyomi-core/bin/tukuyomi-proxy acme serve /etc/tukuyomi-core/config.json
ExecStopPost=+/bin/systemctl kill --kill-whom=main -s SIGUSR2 tukuyomi-core.service
StandardInput=socket
StandardOutput=socket
StandardError=journal
TimeoutStartSec=700
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ReadWritePaths=/var/lib/tukuyomi-core/managed
ReadWritePaths=/var/lib/tukuyomi-core/acme
ReadWritePaths=/var/lib/tukuyomi-core/challenges
InaccessiblePaths=-/var/lib/tukuyomi-core/admin
InaccessiblePaths=-/var/lib/tukuyomi-core/records
InaccessiblePaths=-/var/lib/tukuyomi-core/capture
InaccessiblePaths=-/var/lib/tukuyomi-core/control
InaccessiblePaths=-/var/lib/tukuyomi-core/tls
InaccessiblePaths=-/etc/tukuyomi-core/records-db.dsn
InaccessiblePaths=-/etc/tukuyomi-reputation
InaccessiblePaths=-/var/lib/tukuyomi-reputation
InaccessiblePaths=-/etc/tukuyomi-notifications
InaccessiblePaths=-/var/lib/tukuyomi-notifications
InaccessiblePaths=-/etc/tukuyomi-search
InaccessiblePaths=-/var/lib/tukuyomi-search
InaccessiblePaths=-/run/tukuyomi-core-remote
```

レピュテーションリストの取得とインポートのユニットです。

```ini
# tukuyomi-core-reputation-serve.socket
[Unit]
Description=tukuyomi-core: the admin screen asks for the reputation list

[Socket]
ListenStream=/run/tukuyomi-core-remote/reputation.sock
SocketUser=tukuyomi
SocketGroup=tukuyomi
SocketMode=0600
Accept=yes
MaxConnections=1
TriggerLimitIntervalSec=0

[Install]
WantedBy=sockets.target
```

```ini
# tukuyomi-core-reputation-serve@.service
[Unit]
Description=tukuyomi-core reputation list for the admin screen (%i)
After=network-online.target
Wants=network-online.target
CollectMode=inactive-or-failed

[Service]
Type=oneshot
User=tukuyomi
Group=tukuyomi
ExecStart=/opt/tukuyomi-core/bin/tukuyomi-proxy reputation serve /etc/tukuyomi-core/config.json
StandardInput=socket
StandardOutput=socket
StandardError=journal
TimeoutStartSec=90
TimeoutStopSec=10
UMask=0077
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
CapabilityBoundingSet=
AmbientCapabilities=
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
ReadWritePaths=/var/lib/tukuyomi-reputation
InaccessiblePaths=-/var/lib/tukuyomi-core
InaccessiblePaths=-/etc/tukuyomi-core/records-db.dsn
InaccessiblePaths=-/etc/tukuyomi-core/country.mmdb
InaccessiblePaths=-/etc/tukuyomi-notifications
InaccessiblePaths=-/var/lib/tukuyomi-notifications
InaccessiblePaths=-/etc/tukuyomi-search
InaccessiblePaths=-/var/lib/tukuyomi-search
InaccessiblePaths=-/run/tukuyomi-core-remote
```

- 設定の `admin` には、`"acme_socket": "/run/tukuyomi-core-remote/acme.sock"` と `"reputation_socket": "/run/tukuyomi-core-remote/reputation.sock"` を書きます。
  どちらのパスも、制御ソケット、もう一方のパス、設定の作業ディレクトリ（ルールの保管場所、ログのディレクトリ、管理プロセスの保管場所、制御ソケットのディレクトリ、managed 設定の保管場所、チャレンジのディレクトリ、レピュテーションリストの保管場所など）の中と同じにはできません。
  `/run/tukuyomi-core-remote` はソケットのユニットが作り、root が所有して、だれでも読めます。ただし、ソケットそのものはサービスの OS ユーザーが所有し、権限が 0600 なので、ほかのユーザーは接続できません。
  管理プロセスとこれらのユニットは、同じ OS ユーザーで動かします。
- ソケットのディレクトリ `/run/tukuyomi-core-remote` は、root が所有し、サービスの OS ユーザーが書き込めないようにします。そのユーザーのプロセスが、ここにファイルを作れる、または置き換えられると、管理プロセスの前に自分のソケットを置いたり、ソケットを消したりできてしまうためです。ソケットのユニットは、パスのディレクトリを、root の所有で権限 0755（`DirectoryMode=`）で自分で作るので、このために何かをする必要はありません。ソケットのユニットが起動する前を含めて、起動のたびにディレクトリがあるようにし、ほかの権限で作られていないことを確かめるには、ファイル `/etc/tmpfiles.d/tukuyomi-core-remote.conf` を作り、`d /run/tukuyomi-core-remote 0755 root root -` の行を書きます。中のソケットのファイルは、サービスの OS ユーザーが所有し、権限は 0600 です。
- このディレクトリは、管理プロセスのユニット以外のすべてのユニットから隠します。プロキシ、ログ送信プロセス、通知プロセス、証明書の更新、レピュテーションリストの更新、上の 2 つのユニットの例に、`InaccessiblePaths=-/run/tukuyomi-core-remote` の行があります。検索のプロセスを使っているときは、そのユニットにも足してください。どれも同じ OS ユーザーで動くので、乗っ取られたプロキシがソケットに接続できると、証明書の発行や `import ... force` を頼めてしまうためです。先頭の `-` で、まだ無いパスは、systemd が飛ばします。上の tmpfiles の行があれば、どのユニットよりも先にディレクトリができます。上の 2 つのユニットは、検索のプロセスの場所と DSN のファイルがある `/var/lib/tukuyomi-search` と `/etc/tukuyomi-search` も、同じように隠します。
- `Accept=yes` は、接続のたびに systemd がサービスのインスタンスを 1 つ起動する指定です。
  `MaxConnections=1` で、同時に動くのは 1 つだけになります。2 つ目の接続は、systemd がすぐに閉じ、画面には「ユニットが接続を断った」と出ます。
  コマンドも、同時に 2 つ動くことを断ります。
- `TriggerLimitIntervalSec=0` は、ソケットのユニットの起動の制限を切る指定です。デフォルトの制限のままだと、短い間に何回か起動しただけで、ソケットのユニットが失敗の状態になり、`systemctl reset-failed` をするまで戻りません。管理プロセスが持つのは、取得を始めてから 1 分の制限だけで、コマンドにも独自の制限があるので（ロック、CA が誤りとしたホストの記録、リストを置いてから 10 分。運用リファレンスの「ACME のサイト」と「IP レピュテーション」を参照）、systemd の制限は要りません。失敗した取得に対する制限は、この 1 分だけです。
- `StandardInput=socket` と `StandardOutput=socket` で、接続がコマンドの標準入力と標準出力になり、`StandardError=journal` で標準エラーは journal に送られます。コマンドは、答えのどの行も、その両方に書きます。管理画面にはコマンドが書いた内容が出て、journal にも残ります（`journalctl -u 'tukuyomi-core-acme-issue@*'`）。画面がほかの実行を表示したあとでも、失敗を読めます。`StandardError=socket` にしてはいけません。どの行も 2 回届きます。サービスの終了コードは、接続からは分かりません。そのため、コマンドが最後の行に `exit 0`、`exit 1`、`exit 2` のどれかを書き、管理プロセスは、その行が無い答えを失敗として扱います。
- コマンドの引数は `serve` です。標準入力から依頼を 1 つ読みます（128 バイトまでの 1 行です。発行では managed 設定のバージョンの名前、インポートでは、その後ろにリストが続きます）。
  5 秒以内に来なければ、断ります。決まった形以外は、exit 2 で断ります。
  依頼には、パス、URL、ホストは入りません。リストの取得先は、設定が指すファイルにだけあります。
- `CollectMode=inactive-or-failed` は、失敗したインスタンスを systemd が片付ける指定です。無いと、失敗したインスタンスが残り、同じ相手からの次の接続が断られることがあります。
- `ExecStopPost=+...` は、証明書の更新のタイマーと同じです。反映中のバージョンの証明書が新しくなったときに、プロキシに読み込ませます。まだ反映していないバージョンのときは、何も起きません。
- 発行のユニットの `TimeoutStartSec` は、`acme.timeout_ms`（最大 600 秒）より長くします。取得は 30 秒以内、インポートは数秒で終わります。
- 発行のサービスは、必要なものにだけ書きます。`/var/lib/tukuyomi-core` の全体ではなく、managed ストア、アカウントの鍵のディレクトリ、チャレンジのディレクトリだけを `ReadWritePaths` に書きます。`InaccessiblePaths` の行は、バージョンを指定した実行が読まない、管理データの保存先（セッション、トークン、監査ログ）、ログ、キャプチャ、制御ソケット、TLS の鍵を隠します。TLS のファイルやアカウントの鍵を別の場所に置いたときは、行を合わせてください。レピュテーションのサービスが書くのは、リストの保管場所だけです。コマンドが読まないファイルを隠す行は、ほかのユニットと同じように残します。
- 管理プロセスのユニットには、`ReadOnlyPaths=-/var/lib/tukuyomi-reputation` を残します。保管場所に書くのは、管理プロセスではなく、ユニットの中のコマンドです。管理プロセスのユニットには、`IPAddressDeny=any` と `IPAddressAllow=localhost` もあり、アカウントの鍵（`/var/lib/tukuyomi-core/acme`）、TLS の鍵（`/var/lib/tukuyomi-core/tls`）、チャレンジのディレクトリを隠します。管理プロセスは、どれも読み書きしません（読むのは managed ストアで、そこには発行した証明書のチェーンがありますが、鍵は、あるかどうかを見るだけです）。この行があるので、乗っ取られた管理プロセスは、自分のホスト以外のアドレスに接続できず、アカウントの鍵、TLS の鍵、チャレンジを見られません。管理プロセスのコードも、これを守ります。managed ストアには、管理プロセスがバージョンを書くので、書き込みを許したままです。同じ OS ユーザーで動く、乗っ取られたプロセスにできることは、このユニットが残す権限の中で、managed ストア（サイトの発行済みの証明書の鍵があります）、ルールの保管場所、管理データの保存先の読み書きと、2 つのソケットのユニットが受け付けるあらゆる依頼（`import ... force` を含みます）です。

画面を使う前に、ユニットを確かめます。

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now tukuyomi-core-acme-issue.socket tukuyomi-core-reputation-serve.socket
systemctl status tukuyomi-core-acme-issue.socket tukuyomi-core-reputation-serve.socket
# どちらも「active (listening)」になります。コマンドが受け付けない依頼を送ると、コマンドが動くことが分かり、何も変わりません。
sudo -u tukuyomi python3 -c '
import socket
s = socket.socket(socket.AF_UNIX)
s.connect("/run/tukuyomi-core-remote/reputation.sock")
s.sendall(b"x\n")
s.shutdown(socket.SHUT_WR)
print(s.makefile().read(), end="")
'
```

答えは、`reputation: the request is not one that this command takes` と `exit 2` です。
発行のユニットは、もう一方のソケットのパスで確かめます。

ユニットが無い、または動かないときは、管理画面に「ユニットに届きませんでした」と、その理由が出ます。

| 理由 | 意味 | 確かめること |
|---|---|---|
| `missing` | そのパスにソケットがありません。 | ソケットのユニットが入っていて、有効で、`active (listening)` であること。起動の回数の制限に当たったソケットのユニットは `failed` になり、ソケットがなくなります。`systemctl reset-failed` をして、起動し直します。設定のパスが `ListenStream` と同じであること。 |
| `denied` | 管理プロセスがソケットを使えません。 | `SocketUser`、`SocketGroup`、`SocketMode`、管理プロセスの OS ユーザー。 |
| `busy` | ユニットが、何も言わずに接続を閉じました。 | 別の実行が続いている（`MaxConnections=1`）か、起動の回数の制限に当たっています。 |
| `timeout` | 時間内に答えがありません。 | インスタンスがまだ動いている場合があります。`systemctl list-units 'tukuyomi-core-*@*'` で見ます。 |
| `cut` | 答えが途中で切れたか、決まった形ではありません。 | サービスに 3 つの `Standard...=socket` の行があること。コマンドが強制終了されていないこと。 |

コマンドが失敗したときは、それも結果のひとつです。画面には、コマンドが書いた内容と、`failed`（exit 1）または `refused`（exit 2）が出ます。

## 検査プロセスの権限の制限

検査プロセスは起動時に次の順で自身の権限を制限します。

1. ルールの世代を読みます。
   読めなければ、exit 11 で終了します。
   別のエンジンの世代のマニフェストもこの検査プロセスでは読めないので、同じく exit 11 で終了します。
   - Coraza の検査プロセスは、この後はファイルを読みません。
   - ModSecurity の検査プロセスは、起動ごとの一時ディレクトリの中に、検証したファイルをコピーします。
     コピーできなければ、exit 14 で終了します。
     制限をかけた後は、ルールをこのコピーから組み立て、このコピーだけを読みます。
2. Landlock のルールセットを組み立てます。
   - 起動ごとの一時ディレクトリの外のファイルに触れられなくします。一時ディレクトリは作業ディレクトリの中に作ります。
     作業ディレクトリの中のほかのディレクトリにも触れられません。
   - 一時ディレクトリの中で許可するのは、ファイルの作成・書き込み・読み込み・切り詰め・削除だけです。
     ディレクトリの作成と一覧、一時ディレクトリの外へのリネーム、プログラムの実行はできません。
   - Linux 6.7 以上（ABI 4 以上）では、TCP のバインドと接続も禁止します。
   - Linux 6.12 以上（ABI 6 以上）では、抽象名前空間の Unix ドメインソケット（abstract socket。ファイルのパスではなく名前で指すもの）への接続と、検査プロセスの外のプロセス（たとえばプロキシ）へのシグナルの送信も禁止します。
     Go の検査プロセスがシグナルを禁止するのは、ある条件を満たすときだけです（表の下を参照してください）。
3. ケーパビリティを破棄します。
   ambient を空にし、effective・permitted・inheritable を 0 にします。
4. `no_new_privs` を設定します。
5. seccomp のフィルターをかけます。
   - `socket`、`socketpair`、`io_uring_setup` は `EPERM` で失敗します。
     これ以降、検査プロセスは、TCP、UDP、Unix ドメイン、MPTCP のどの種類のソケットも、新しく作れません。
     `io_uring_setup` も拒否するのは、io_uring のリングが `socket` を呼ばずにソケットを作れるためです。
     MPTCP のソケットも `socket` で作るので、検査プロセスのために `net.mptcp.enabled=0` にする必要はありません。
   - CPU の標準の ABI 以外でシステムコールが呼ばれると（x86_64 では、32 ビットの互換 ABI と x32 ABI）、プロセスを強制終了します。別の ABI のシステムコール番号を使って、上の一覧をすり抜けられないようにするためです。
   - ほかのシステムコールは許可します。
6. 最後に Landlock を有効にします。
   この時点から、2 の制限が効きます。

どの制限も、プロセスのすべてのスレッドに元に戻せない形でかけます。
2 から 6 のどれかが失敗すると、検査プロセスは起動しません（exit 14）。
この後、検査プロセスはルールをその世代のエンジン（Coraza か ModSecurity）で検証して組み立て、リクエストの受け付けを始めます。
ルールの検証や組み立てに失敗したときは、exit 11 で終了します。
ModSecurity の検査プロセスは、ライブラリの準備ができないなど、環境に問題があるときは exit 14 で終了します。

Linux のバージョンごとに制限できる範囲は、Landlock の ABI バージョンで決まります（どのバージョンで制限したかは、外からは分かりません）。
seccomp のフィルターは、検査プロセスが起動するどの Linux でも同じです。

| 制限するもの | 必要なもの |
|---|---|
| 一時ディレクトリの外のファイルへのアクセスと、プログラムの実行 | Linux 5.13 以上（Landlock の ABI 1 以上） |
| 一時ディレクトリの外のファイルの切り詰め | Linux 6.2 以上（ABI 3 以上） |
| TCP のバインドと接続 | Linux 6.7 以上（ABI 4 以上） |
| 一時ディレクトリの外のデバイスファイルへの ioctl | Linux 6.10 以上（ABI 5 以上） |
| 抽象名前空間の Unix ドメインソケットへの接続 | Linux 6.12 以上（ABI 6 以上） |
| 検査プロセスの外のプロセスへのシグナルの送信 | Linux 6.12 以上（ABI 6 以上）。Go の検査プロセスは、Landlock の erratum 2 の修正が入った Linux カーネルも必要です（下を参照してください） |
| 新しいソケットを作ること（TCP、UDP、Unix ドメイン、MPTCP のどれも。io_uring 経由も含む） | seccomp のフィルターを使える Linux カーネルと環境（使えないと検査プロセスは起動しません） |

Landlock のシグナルの制限には、erratum 2 という既知の不具合があります。プロセスのスレッドを 1 つずつ制限すると、スレッドどうしがシグナルを送り合えなくなることがあります。
Go の検査プロセスは多くのスレッドで動き、スレッドを 1 つずつ制限するため、Linux カーネルが不具合を修正済みと答えたときだけ、シグナルを制限します。
修正済みと答えない Linux カーネルや、問い合わせに答えられない Linux カーネルでも、Go の検査プロセスは起動し、ほかの制限はすべてかけます。
ModSecurity の検査プロセスは 1 つのスレッドで動くので、ABI 6 以上のどの Linux カーネルでもシグナルを制限します。
シグナルの制限がかかったかどうかは、外からは分かりません。
修正が入った Linux のバージョンは、確認していません。

制限できないものもあります。

- シグナルの制限がかからない Linux（上の表を参照してください）では、検査プロセスは、同じ OS ユーザーで動くほかのプロセス（たとえばプロキシ）にシグナルを送れます。
- リクエストを通すかどうかは検査プロセスの答えで決まるため、乗っ取られた検査プロセスは、プロキシにすべてのリクエストを拒否させられます。
  この制限では防げず、検査プロセスが使う CPU とメモリも抑えられません。
- 検査プロセスは、起動されたときに受け取ったファイルディスクリプター（特に、プロキシとの接続であるファイルディスクリプター 0）を持ち続けます。
- System V IPC と POSIX メッセージキューは制限しません。この製品は、どちらも使いません。

プロキシ側にはこの制限をかけません。
プロキシは設定・ルールストア・証明書と鍵を読み、リスナーとアップストリームへの接続を持ちます。
管理プロセスも、自身にはこの制限をかけません。
インポートの事前検証で起動する検査プロセスだけが、上の制限をかけます。

## 起動前の検証

プロキシの起動、事前検証で検査プロセスを起動する `rules import`、管理プロセスのコマンド（`admin <config>`、`admin bootstrap`、`admin reset`）では、`/proc` を読んで次の条件も検証し、満たさなければ拒否します。

- SIGCHLD を無視していないこと。
  検査カーネルは子プロセスの終了を自分で待ちます。
- 2 より大きいファイルディスクリプターが、すべて close-on-exec であること。
  検査プロセスに不要なディスクリプターを渡さないためです。

systemd から起動する場合は、どちらの条件も満たされます。
ソケットユニットがプロキシにソケットを渡すときは、プロキシがこの検証の前に、そのソケットに close-on-exec を設定します。
`config check` とほかのコマンドは、root でないことだけを検証します。
