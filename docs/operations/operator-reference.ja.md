[English](operator-reference.md) | [日本語](operator-reference.ja.md)

# 運用リファレンス

この文書は、現在の実装について、運用に必要な事項をまとめたリファレンスです。
対象は、コマンド、シグナル、設定ファイルの設定キー、ルールセットの扱い、managed 設定、リクエストの処理、アクセス制御とレート制限、ログ、監視です。
書くのは、プロキシから見えるものだけです。

配置と systemd の例は、[ビルドと配置](../build/binary-deployment.ja.md) を参照してください。
管理プロセス（`admin` コマンド）の設定と API は、[管理リファレンス](admin-reference.ja.md) にあります。

この文書に出てくるパスと名前（`/etc/tukuyomi-core/config.json`、OS ユーザー `tukuyomi`、`example.com` など）は、どれも例です。

## コマンド

コマンドはどれも `tukuyomi-proxy` という 1 つの実行ファイルで実行します。
設定ファイルは絶対パスで渡してください。
`.`・`..`・空の要素・末尾の `/` を含むパスは受け付けません。

root ではどのコマンドも実行できません。
プロセスの 4 つのユーザー ID（real、effective、saved、file system）のどれかが 0 なら、`host check refused` の行を出して拒否します（exit 1）。
コマンドはサービスの OS ユーザーで実行してください（例: `sudo -u tukuyomi ...`）。

### 起動

```text
tukuyomi-proxy <config>
```

- 起動は次の順に進みます。
  1. 起動前の検証（root でないこと、SIGCHLD、ファイルディスクリプター）
  2. 設定ファイル（`managed` があれば、managed ストアの選択中のバージョンと、それが指すファイルも含みます。`geo` があれば、国のデータベースも読み込んで検証します）
  3. アップストリームのサーバーの名前解決と、アップストリームの CA のファイル
  4. TLS のリスナーの証明書と鍵
  5. ルールストアと、エンジンごとの選択中の世代
  6. ログファイルを開く（設定に `records` があるとき）
  7. 監視用のリスナーのバインド（設定に `status` があるとき）
  8. 制御ソケットのバインド（設定に `admin` があるとき）
  9. 検査カーネルの起動と、検査プロセスの準備（起動するエンジンごと）
  10. リスナーのバインド
- 起動するのは、選択中の世代があり、設定に検査プロセスがあるエンジンのすべてです。
  起動の順は、デフォルトのエンジンが先で、ほかのエンジンは名前の順です。
  - デフォルトのエンジンとアップストリームのエンジンには、選択中の世代が必要です。
    無ければ、`start: rules store refused: no generation is chosen` の行を出して停止します（exit 1）。
  - デフォルトのエンジンに選択中の世代が無く、ほかのエンジンにはあるときは、`start: rules store refused: no generation is chosen for kernel.default_engine, but one is chosen for another engine` の行を出して停止します（exit 1）。
    `kernel.default_engine` を書くか、デフォルトのエンジンの世代を選択してください。
  - どのアップストリームも使わないエンジンも、選択中の世代があれば起動します（下の「検査エンジンの選択」）。
- ログファイルは検査プロセスより前に開きます。
  開けなければ、`start: record file refused: ...` の行を出し、検査プロセスを起動せずに停止します（exit 1）。
- 監視用のリスナーと制御ソケットも検査プロセスより前にバインドします。
  バインドできなければ、検査プロセスを起動せずに停止します（exit 1）。
  制御ソケットのときは、`start: control socket refused: ...` の行が出ます。
- リスナーは、起動するエンジンの検査カーネルがすべて準備できてから、すべてバインドします。
  1 つでもバインドできなければ、どのリスナーも使わずに停止します。
- シグナルの処理が有効になるのは 6 の後です。
  それより前に届いたシグナルは、どれもプロキシをそのまま終了させます。
  6 より前の段階には名前解決があり、これには最長で `resolve_timeout_ms` かかります。
- 準備ができると `start: the kernel is ready` の行が、リスナーが待ち受けを始めると `start: listening` の行が、ログに出ます。
  どちらも `line` のログです（下の「ログ」）。
- 環境変数 `NOTIFY_SOCKET` があれば、すべてのリスナーをバインドした後に `READY=1` を送ります（下の「systemd への通知」）。
- 終了コードは次のとおりです。

| 終了コード | 意味 |
|---|---|
| 0 | シグナルで停止し、検査カーネルの停止（検査プロセスの終了と作業ディレクトリの削除）まで確認できたとき |
| 1 | それ以外の終了です。root での起動、起動前の検証の失敗、名前解決できないアップストリームの名前、使えない CA のファイル、受け付けない証明書や鍵、受け付けないルールストアや世代、選択中の世代が無いデフォルトのエンジンやアップストリームのエンジン、受け付けない managed ストアやバージョン、開けないログファイル、バインドできない監視用のリスナーや制御ソケットを含みます。これらの場合は何も起動していません |
| 2 | 引数のエラー、または設定ファイルを受け付けなかったとき |

### `config check`

```text
tukuyomi-proxy config check <config>
```

プロキシを起動せずに、設定ファイルなどを検証するコマンドです。

- 選択中の世代と検査カーネルの設定まで、起動と同じ検証を実行します。
  対象は上の 2〜5 と、検査カーネルの設定の値です。
  起動前の検証（上の 1）のうち、検証するのは root でないことだけです。
  - 通れば、標準出力に `accepted` の 1 行が出て、exit 0 になります。
  - ほかの行は標準エラーに出て、`config check:` で始まります。
    引数のエラーのときだけは `config:` で始まり、使い方の行が続きます。
  - 終了コードは起動と同じです。
  - 検査カーネルの設定は、選択中の世代があるエンジンごとに検証します。
    検査カーネルの設定を作れない世代があると、`config check: rules generation refused: <reason>` の行を出して exit 1 になります。
    このビルドに含まれる検査エンジンは、`coraza` と `modsecurity` です。
    `modsecurity` を使えるのは、設定の `kernel.engines` に検査プロセスがあるときだけです（下の「`kernel`」の `engines`）。
  - デフォルトのエンジンやアップストリームのエンジンに選択中の世代が無いときは、起動のときと同じ文で受け付けません。
    出る行は `config check: rules store refused: no generation is chosen` か `config check: rules store refused: no generation is chosen for kernel.default_engine, but one is chosen for another engine` で、どちらも exit 1 になります。
  - デフォルトのエンジンかアップストリームのエンジンが `modsecurity` で、設定に `kernel.engines` が無いときは、設定ファイルかバージョンを受け付けません。
    どのアップストリームも使わないエンジンで設定に検査プロセスが無いものは、選択中の世代があっても検証も起動もしません。
  - 検知のみの世代を選択しているエンジンへ向かうアップストリームがあれば、そのアップストリームごとに `config check: upstream <name>: engine <engine>, mode detect` の行を出します。
- `managed` があれば、managed ストアの選択中のバージョン（`current`）を起動のときと同じように読み込んで検証し、`config check: managed version <version>` の行を出します。
  選択中のバージョンが無ければ、`config check: managed store refused: no managed version is chosen` の行を出して exit 1 になります（下の「managed 設定」）。
  読んでいる間は、そのバージョンの削除を拒否します。
- `geo` があれば、国のデータベースも起動のときと同じように読み込んで検証します（「アクセス制御とレート制限」の `geo`）。
- 次のものは検証しません。
  - SIGCHLD とファイルディスクリプター（上の 1 のうち、root でないこと以外）
  - 作業ディレクトリ（`kernel.tmp_root`。検査プロセスを起動するときに検証します）
  - 検査プロセスの実行ファイルが起動できること、Landlock と seccomp のフィルターが使えること
  - 世代のエンジン（Coraza か ModSecurity）でルールを組み立てられること（起動のときに検証します。ルールは `rules import` が事前検証してから世代にします）
  - ログファイルを開けること（上の 6）
  - リスナーと監視用のリスナーのポート、制御ソケットをバインドできること
  - systemd の設定
  - 動作中のプロキシが設定のリロードで拒否する理由（動作中に変更できない設定キーが変わっていること、アップストリームのエンジンが稼働していないこと、新しいリスナーをバインドできないこと。下の「SIGHUP（設定のリロード）」）
- このコマンドが書き込むのは、目印だけです。
  起動のときと同じく、起動するエンジンごとに、選択中の世代を使うことを示す目印をルールストアの `using/` に作ります。目印がすでにあるときは作りません。
  目印のロックはコマンドが終了すると解除されます。
- このコマンドはサービスの OS ユーザーで実行してください。
  別の OS ユーザーで実行すると、ルールストアと managed ストアの所有者の検証や、鍵のファイルの読み込みで設定を受け付けません。

### `rules`

```text
tukuyomi-proxy rules import <config> [--crs <dir>] [--crs-off <name>]... [--rules <file>]... [--data <file>]... [--rules-before <file>]... [--routes <file>] [--engine <name>] [--accept-block] [--detect-only | --block]
tukuyomi-proxy rules import <config> --base <fingerprint> [--crs <dir> [--crs-off <name>]...] [--put <path>=<file>]... [--remove <path>]... [--load <path>]... [--routes <file>] [--engine <name>] [--accept-block] [--detect-only | --block]
tukuyomi-proxy rules activate <config> <fingerprint>
tukuyomi-proxy rules deactivate <config> <engine>
tukuyomi-proxy rules remove <config> <fingerprint>
tukuyomi-proxy rules list <config>
```

どれも短時間で終わるコマンドで、動作中のプロキシとは別のプロセスです。
動作中のプロキシはこれらのコマンドによる変更を検知しません。
新しい世代を使わせるには、プロキシに SIGUSR1 を送ります（下の「シグナル」）。
管理プロセスの API は、世代を選択した後、続けて動作中のプロキシに切り替えを依頼します。
API は、[管理リファレンス](admin-reference.ja.md) を、依頼の仕組みは下の「制御ソケット」を参照してください。

| コマンド | すること | 標準出力 |
|---|---|---|
| `import` | 入力（`--base` を付けたときは、元になる世代）からルールセットを作ってルールストアに置き、事前検証に通ったら世代にします。世代の選択はしません | `<fingerprint> created`、`<fingerprint> already exists`、`<fingerprint> recreated, the stored copy was broken` |
| `activate` | 世代を選択します。選択できるのは、世代のエンジンごとに 1 つです（下の「エンジンごとの選択中の世代」）。選択した世代は、後で起動するプロキシと、SIGUSR1 を受けたプロキシが使います。世代のエンジンが使えないときは、選択せずに拒否します（exit 2） | `<fingerprint> current` |
| `deactivate` | エンジンの選択中の世代を解除します。次に起動するプロキシはそのエンジンを起動しません。動作中のプロキシは起動したエンジンを止めません。デフォルトのエンジンと、アップストリームが使っているエンジンは、解除せずに拒否します（exit 1。下の「エンジンごとの選択中の世代」） | `<fingerprint> deactivated`（解除した世代） |
| `remove` | どのエンジンでも選択中でなく、どのプロキシも使っていない世代を削除します | `<fingerprint> removed` |
| `list` | 世代の一覧を出します | 世代ごとに、フィンガープリント、作成時刻（エポックからの秒数）、モード、エンジンを出します。モードは `block`・`detect` で、マニフェストが読めなければ `unknown` です。エンジンは `coraza`・`modsecurity` で、マニフェストが読めなければ `unknown` です。検査除外のルート（bypass）があれば、`routes` とその数も出ます。エンジンごとの選択中の世代には `current` が付きます。2 つのエンジンの世代が選択中なら、2 行に付きます。選択中の世代を決められないとき（ファイルを読めない、内容が正しくない、`current` と `current.<engine>` が食い違う）は、世代の行をすべて出した後、標準エラーに `rules list: <reason>` の行を出して exit 1 になります |

`import` の入力は次のとおりです。

| オプション | 内容 |
|---|---|
| `--crs <dir>` | `scripts/fetch-crs.sh` でダウンロードした CRS のディレクトリ。中に置けるのは、`crs-setup.conf`（と、任意で `crs-setup.conf.example`）と、`rules/` の `.conf`・`.data`・`.example` だけです。ほかのもの（隠しファイル、`plugins` などのディレクトリ、ほかの拡張子、シンボリックリンク）があれば受け付けません |
| `--crs-off <name>` | `crs/rules/` の `.conf` のうち、読み込まないもの。何度でも指定できます。`--crs` が必要です |
| `--rules <file>` | 運用者のルールのファイル。何度でも指定でき、CRS の後に、指定した順に読み込みます |
| `--data <file>` | 運用者のルールが読むデータのファイル。ルールセットには入りますが、ルールとしては読み込みません |
| `--rules-before <file>` | CRS のルールより前に読み込む、運用者のルールのファイル。`crs/crs-setup.conf` の直後に、指定した順に読み込みます（下の「CRS の前に読むルール」）。何度でも指定できます。`--crs` が必要です |
| `--routes <file>` | 検査除外のルート（bypass）のファイル（下の「検査除外のルート」）。`--base` を付けたときは、元の世代のルートを置き換えます。`[]` だけのファイルを渡すと、ルートの無い世代になります |
| `--engine <name>` | 世代の検査エンジンの名前で、`coraza` か `modsecurity`（小文字）です。省略すると、設定の `kernel.default_engine` に書いたエンジンになります。`kernel.default_engine` を書いていなければ `coraza` になります。`--base` と一緒に書くこともでき、省略すると元の世代のエンジンのままです。これ以外の名前は、何も置かずに受け付けません（exit 2）。設定の `kernel.engines` に検査プロセスが無いときの `modsecurity` も同じです |
| `--accept-block` | 事前検証のリクエストがブロックされても、事前検証を失敗にしません。事前検証のすべてのリクエストのブロックを受け入れるので、リクエストとルールを示す `rules import: accepted a block:` の行をすべて確かめてください。検査できなかったことは受け入れません |
| `--detect-only` | 検知のみの世代にします（下の「検知のみのモード」）。`--base` を付けたときは、これか `--block` を付けない限り、元の世代のモードのままです |
| `--block` | ブロックする世代にします。`--detect-only` を付けない `import` は、もともとブロックする世代を作ります。`--base` と一緒に使うと、検知のみの世代からブロックする世代を作れます。`--detect-only` とは一緒に指定できません |
| `--base <fingerprint>` | ファイルではなく、このフィンガープリントの世代からルールセットを作ります（下の「元の世代から世代を作る」） |
| `--put <path>=<file>` | `--base` と一緒に使います。`<file>` の内容を、ルールセットの `<path>` として入れます。何度でも指定できます |
| `--remove <path>` | `--base` と一緒に使います。ルールのファイル `<path>` をルールセットから外します。何度でも指定できます |
| `--load <path>` | `--base` と一緒に使います。読み込む順に並べるファイルを 1 つ指定します。読み込むファイルごとに、読み込む順に 1 回ずつ指定します |

オプションのパスは、カレントディレクトリからの相対パスでも指定できます。

- 読み込む順は、`crs/crs-setup.conf`、`--rules-before` のファイル（指定した順）、`crs/rules/` の `.conf`（名前のバイト順）、運用者のルールのファイル（指定した順）です。
- `--rules`・`--rules-before`・`--data` のファイルは、ディレクトリの部分を除いた名前で、ルールセットの `rules/<name>` に入ります。
  - 名前は 1〜128 文字の英数字・`.`・`_`・`-` で、`.` で始まる名前は使えません。
  - 同じ名前は、`--rules`・`--rules-before`・`--data` をまたいでも受け付けません。
  - 入力のファイルがシンボリックリンクのときと、`--crs` のディレクトリがシンボリックリンクのときも受け付けません。
- 1 つのファイルは 2 MiB まで、ルールセット全体は 128 ファイル・8 MiB までです。
  ディレクトリは 1024 項目まで調べます。
  マニフェストは 64 KiB までで、この中にファイルの一覧と検査除外のルートが入ります。
- ルールが読めるファイル（`@pmFromFile` など）はルールセットの中のファイルだけです。
  ルールには、そのファイルをルールセットの中のパス（`rules/<name>` など）で書きます。
- 事前検証では、検査プロセスを 1 つ起動し、決まったリクエストを検査します。
  どちらの世代でも、`GET /`、フォームのボディ `a=b` を持つ `POST /`、JSON のボディ `{"a":"b"}` を持つ `POST /` の 3 つを検査します。
  Coraza の世代では、さらに XML のボディ `<a>b</a>` を持つ `POST /` を検査します。
  - 検査プロセスが `ready_wait` 以内に準備でき、どのリクエストも `inspect_wait` 以内に許可され、検査プロセスが正常に終了すれば、事前検証に通ります。
  - ブロックする世代では、事前検証のリクエストが 1 つでもブロックされると失敗にします。
    `--accept-block` を付けたときは、ブロックされても失敗にしません。
    検知のみの世代では、ルールに一致しても失敗にしません。
  - 事前検証は、インポートのたびに行います。`--base` を付けて元の世代から作るときも同じです。
    Coraza のブロックする世代では、XML を断る自分のルールや、`application/xml` を許可しない CRS の設定が、事前検証の XML のリクエストもブロックします（下の「0.3.0 からの更新」）。
  - 事前検証で分かるのは、ルールセットで検査プロセスが起動し、決まったリクエストを検査できることです。ルールが正しいかどうかは分かりません。
- 事前検証の間に SIGINT（Ctrl-C）か SIGTERM を受けると、事前検証を止めます。
  検査プロセスと作業ディレクトリを片付けて、世代を作らずに終了します。
  事前検証が終わった後は、この 2 つのシグナルではコマンドは止まりません。
- `import` は検査プロセスを起動するので、起動前の検証（[ビルドと配置](../build/binary-deployment.ja.md) の「起動前の検証」）も実行します。

#### CRS の前に読むルール

ルールはフェーズの順に動き、同じフェーズの中では読み込んだ順に動きます。
`--rules` のファイルは CRS の後に読み込むので、そのファイルのフェーズ 1 のルールが動くとき、CRS のフェーズ 1 のルールはもう動いた後です。
`--rules` のファイルから外せるのは、後のフェーズで動く CRS のルールだけです（`ctl:ruleRemoveById` など）。
フェーズ 1 のルールは外せません。
CRS がフェーズ 1 で読む値（たとえばパラノイアレベル）は、`--rules` のファイルの `setvar` では間に合いません。
CRS のフェーズ 1 のルールには、911100（許可していないリクエストメソッド）、920350（`Host` が IP アドレス）、パラノイアレベル 2 以上の 920200（`Range` の欄が多すぎる）などがあります。

`--rules-before` のファイルは CRS のルールより前に読み込むので、その中のルールは、CRS のフェーズ 1 のルールにも、後のフェーズのルールにも効きます。
CRS のフェーズ 1 のルールを一部のリクエストだけ外したいときや、パスごとにパラノイアレベルを決めたいときに使います。

```text
SecRule REQUEST_URI "@beginsWith /legacy/" \
    "id:1000201,phase:1,pass,nolog,ctl:ruleRemoveById=911100"
```

ルール ID は、ほかのルールが使っていない番号にします（検査プロセスが使う ID は、下の「検査プロセスが追加する設定とルール」にあります）。
検査プロセスが受け付けないものは、これらのファイルでも受け付けません。

ルールを読み込むときに決める除外（`SecRuleRemoveById 911100` など）は、CRS の後に読み込むファイル（`--rules`）に書きます。
CRS の後に置くと、ModSecurity でも Coraza でも効きます。
CRS の前に置くと、ModSecurity では効きますが、Coraza では効かないので、置かないでください。

管理 API は、この位置のファイルを `rules_before` で受け取ります（[管理リファレンス](admin-reference.ja.md)）。
「ルールのインポート」の画面には、このファイルの欄「CRS の前に読むルール」があります。
「ルールの編集」の画面でも、別の世代から作る世代に、このファイルを入れられます（[管理リファレンス](admin-reference.ja.md)）。

#### 元の世代から世代を作る

`--base <fingerprint>` を付けると、ルールストアにある世代から新しい世代を作ります。
ファイルを全部集め直さずに一部だけを変えられ、指定しなかったファイルは、元の世代のファイルを、マニフェストと照らして確かめてから使います。
CRS はホストから読み直さないので、変更で CRS のバージョンが動くことはありません。
元にできるのは、選択中かどうかを問わず、どのエンジンのものでもルールストアにある世代です。
ルールストアに無い世代を指定すると、`rules import: the base generation is not in the store` を出して exit 1 になります。
`--base` は、`--rules`・`--data`・`--rules-before` と一緒には指定できません。
世代のファイルの中身は、管理 API で読めます（`GET /api/generations/<fingerprint>/file`、operator 以上。[管理リファレンス](admin-reference.ja.md)）。
作り方は 2 つあります。

編集は、`--crs` を付けない作り方です。

- `--put <path>=<file>` は、最初の `=` より後のファイルの内容を、ルールセットの `<path>` として入れます。
  元の世代に同じ名前のファイルがあれば、置き換えても、読み込む順の位置は変わりません。
  元の世代に無い名前のファイルは、ルールセットには入りますが、`--load` で読み込む順の全体を書かない限り読み込みません（`--data` と同じです）。
  `<path>` に書けるのは、`rules/<name>`（名前は 1 つで、名前の決まりは上のとおり）と、元の世代にある `crs/crs-setup.conf` だけです。
  CRS の `.conf` と `.data`、ほかのディレクトリを含むパスは入れられません。
- `--remove <path>` は、元の世代の `rules/<name>` のファイルを、ルールセットと読み込む順から外します。
  CRS のファイルは外せません。
- `--load <path>` は、読み込む順の全体を指定します。ファイルごとに 1 回ずつ付けます。
  付けないときは、元の世代の読み込む順から、外したファイルを除いたものになります。
  手で作った世代など、元の読み込む順が下の形でないときは、`--load` を付けない編集は受け付けません。
  CRS の `.conf` を読み込む順から外すと、ルールセットには残り、読み込まなくなります。
  もう一度読み込むには、名前の順の位置に書き戻します。
- 読み込む順は、`import` が作る形でなければなりません。
  先頭が `crs/crs-setup.conf`（読み込むときだけ）、次に CRS の前に読むルールのファイル、次に `crs/rules/` の `.conf`（名前のバイト順）、最後に CRS の後に読むルールのファイルです。
  CRS の `.conf` の順を入れ替えたもの、CRS のファイルの間に入れたルールのファイル、`crs/crs-setup.conf`・`crs/rules/<name>.conf`・`rules/<name>` のどれでもないパスは受け付けません。
  CRS のルールは、読み込む順を前提にしています（最初のファイルが、後のファイルが読む値を用意し、ブロックを決めるルールは最後にあります）。
  順を変えた世代は、同じルールならブロックするリクエストを通すことがあり、事前検証ではそれが分かりません。
  読み込む順に CRS の `.conf` が無いときは、ルールのファイルをどの順に並べてもかまいません。
- `--routes <file>` は元の世代のルートを置き換え、`--detect-only` と `--block` はモードを決めます。指定しなかったものは、元の世代のままです。
- 何も変わらなければ、元の世代と同じ世代になります。事前検証は実行し、出力は `<fingerprint> already exists` です。

CRS のバージョンを上げるには、`--base` と `--crs` を一緒に付けます。
`crs/rules/` の `.conf` と `.data` を CRS のディレクトリのものに替え、そのほかは元の世代のままにします。
`crs/crs-setup.conf`、運用者のルールのファイルとその読み込む順の位置、モード、ルートは変わりません。

- `--crs-off` は、新しい CRS の `.conf` のうち、読み込まないものを指定します。そのファイルもルールセットには残ります。
  元の世代が読み込んでいなかった `.conf` は、`--crs-off` で指定しない限り、読み込むようになります。
  新しい CRS の `.conf` にない名前は受け付けません。
  `--crs-off` で作った世代には、外したファイルがルールセットに無いので、外した名前が残っていません。外したい名前は毎回書いてください。
- 元の世代には、`crs/crs-setup.conf` が必要です。
  また、上の形の読み込む順に、CRS の `.conf` が 1 つ以上必要です。
- `--put`・`--remove`・`--load`・`--routes`・`--detect-only`・`--block` は一緒に指定できません（exit 2）。その変更は、もう 1 回のインポートで行います。
- `crs/crs-setup.conf` は、運用者の設定が入っているので、元の世代のものを残します。
  CRS のディレクトリのファイルと違うときは、世代を作った後で、標準エラーに `rules import: crs-setup.conf is the one of the base; the file in the CRS directory differs` を出します。
  新しいファイルの設定を引き継ぐときは、直したファイルを `--put crs/crs-setup.conf=<file>` で入れてください。

終了コードは次のとおりです。

- 0: 成功
- 1: それ以外の終了です。受け付けないルールストアや入力、ルールストアに無い `--base` の世代、失敗した事前検証、使用中のルールストア、`list` でマニフェストが読めない世代（一覧は最後まで出します）や選択中の世代を決められないルールストア、設定が使っているエンジンや選択中の世代が無いエンジンの `deactivate`、root での実行を含みます
- 2: 引数のエラー（`--base` の無い `--put` など、一緒に指定できないオプションを含みます）、受け付けない設定ファイル（`deactivate` では、`managed` の選択中のバージョンも含みます）、または使えないエンジン（`import` と `activate`）

選択中の世代が無いルールストアの `list` は、exit 0 です。

### `managed`

```text
tukuyomi-proxy managed import <config> <document>
tukuyomi-proxy managed activate <config> <version>
tukuyomi-proxy managed remove <config> <version>
tukuyomi-proxy managed list <config>
```

managed 設定のバージョン（下の「managed 設定」）を扱うコマンドです。
どれも短時間で終わり、動作中のプロキシとは別のプロセスで動きます。
これらのコマンドはプロキシに依頼をしません。
動作中のプロキシは次の SIGHUP（`systemctl reload`）か起動のときに、選択中のバージョンを読み込みます。
管理プロセスによる反映では、制御ソケットでプロキシに設定をリロードさせてから、バージョンを選択します（下の「managed 設定」の「反映」）。

設定ファイルには `managed` が必要です。
`<version>` は、バージョンの SHA-256（64 桁の小文字の 16 進数）です。

| コマンド | すること | 標準出力 |
|---|---|---|
| `import` | 文書からバージョンを作り、managed ストアに置きます。文書が指すファイルを読み、プロキシと同じように検証して、`files/` に置きます。バージョンの選択はしません | `<version> created`、`<version> existing`、`<version> recreated, the stored copy was broken` |
| `activate` | 起動のうち、ルールストアより前の段階を実行します（設定ファイルとバージョン、アップストリームの名前解決と CA のファイル、証明書）。次に、バージョンのアップストリームが使うエンジンに選択中の世代があることをルールストアで確認します。通ったときだけ、バージョンを選択します（`current` を変更します）。選択中の世代が無いエンジンを使うアップストリームがあれば、`managed activate: rules store refused: no generation is chosen for the engine of an upstream (upstream <name>)` の行を出し、選択せずに拒否します（exit 1）。`import` はこの確認をしません | `<version> current` |
| `remove` | 選択中でも使用中でもないバージョンを削除します。どのバージョンも指さなくなったファイルと、ACME のサイトの証明書も片付けます。ロールバックの先かどうかは調べません | `<version> removed` |
| `list` | バージョンの一覧を出します | バージョン、ファイルの更新時刻（エポックからの秒数）。選択中のバージョンには `current` が付きます |

- `import` の文書のパスは、カレントディレクトリからの相対パスでも指定できます。
  文書の形は、下の「managed ストアとバージョン」を参照してください。
- `import` と `activate` は、国のデータベースも読み込んで検証します。
  `remove` と `list` が読み込むのは、設定ファイルだけです。
- `import`・`activate`・`remove` は、managed ストアのロックを取得します。
  管理プロセスの反映の間など、ほかのプロセスがロックを持っていれば、待たずに拒否します（`the managed store is in use by another command`）。
- ACME のサイトの証明書がまだ無いとき、`activate` は `managed activate: tls certificate not issued yet (site <name>)` の行を出します。拒否はしません。
- `activate` で選択したバージョンは、動作中のプロキシには次の SIGHUP まで効きません。
  すぐに `systemctl reload` を実行し、`reload: configuration replaced <sha256> managed <version>` の行が出ることを確認してください（下の「managed 設定」の「反映」）。
- `remove` が片付けをすべては終えられなかったときは、標準エラーに `managed remove: the files that no version names were not cleaned up` の行を出し、exit 0 で終了します。
  バージョンは削除済みで、残ったものは次の削除でまた片付けます。
- 結果の行のほかは標準エラーに出て、コマンドの名前で始まります（`managed import: document refused: <reason>` など）。
  文書に書かれたパスは、0x20〜0x7e の範囲の外のバイトを `\xNN` にして出力します。

終了コードは次のとおりです。

- 0: 成功
- 1: それ以外の終了です。受け付けない managed ストア・文書・ファイル、使用中の managed ストア、`activate` で名前解決できない名前や使えないファイル、`activate` が受け付けないバージョン、`remove` が拒否したバージョン、`list` で `current` が読めないか `current` が指すバージョンが無い managed ストア、root での実行を含みます
- 2: 引数のエラーか、受け付けない設定ファイル（`managed` の無い設定ファイルを含みます）

### `acme renew`

```text
tukuyomi-proxy acme renew <config>
```

- `acme` を持つ証明書を設定の順に調べます。
  `managed` のある設定では、管理画面のルート、バージョンのサイトの順です（下の「ACME のサイト」）。
  次のどれかに当てはまる証明書は、更新が必要とみなし、新しい鍵で注文し直します。
  - 証明書か鍵のファイルが読めない
  - 鍵が証明書に合わない
  - 証明書がすべてのホストを含まない
  - 有効期間の終わりまでが `renew_before_days` 日より短い（ちょうどその日数のときは、短いとみなしません）
- 更新が必要ない証明書は、`valid` になります。
- 更新が必要な証明書が 1 つでもあれば、アカウントの鍵を読み込むか作成します。
  続けて、CA にアカウントを作成するか、既存のアカウントを見つけます。
  アカウントは、CA の利用規約に同意し、`contact_email` を連絡先にして作成します。
- コマンド全体にかけられる時間は、CA の応答と待ち時間を含めて `timeout_ms` までです。
  時間が尽きたときは、まだ更新できていない証明書が、その後のものも含めて `failed` になります。
  更新が必要ない証明書は、`valid` のままです。
- 結果は `acme` を持つ証明書ごとに、標準出力に 1 行ずつ出ます。
  - `managed` の無い設定では、`<listener>.<certificate> renewed|valid|failed` の形です。
    リスナーと証明書の番号は、どちらも 1 から数えます。
    リスナーの番号は `proxy.listeners` の並びの位置で、TLS でないリスナーも数えます。
  - `managed` のある設定では、`admin route renewed|valid|failed`、`site <name> renewed|valid|failed` の形です。
  - `failed` の証明書は、ファイルを前のまま残します。
- `managed` と `acme` のある設定でも、管理画面のルートにもバージョンのサイトにも `acme` を持つ証明書が 1 つも無いことがあります。
  そのときは結果の行を出さず、標準エラーに 1 行出して exit 0 で終了します。
- `managed` のある設定では、`current` のバージョンを読み込みます。
  コマンドが終了するまで、そのバージョンの削除は拒否されます。
  managed ストアのロックは取得しません。
- CA から受け取ったもののうち、標準エラーに出すのは、エラーの文書（problem document）の `type` だけです。
- SIGINT と SIGTERM を受けると、チャレンジのファイルを削除して、すぐに終了します。
- 動作中のプロキシは新しい証明書を検知しません。
  新しい証明書を使わせるには、コマンドの後にプロキシへ SIGUSR2 を送ります（`systemctl kill -s SIGUSR2 --kill-whom=main tukuyomi-core.service`）。
- 終了コードは次のとおりです。
  - 0: すべてが `renewed` か `valid`（`managed` のある設定で、`acme` を持つ証明書が無いときも 0 です）
  - 1: 1 つでも `failed` がある、停止された、実行できない、root で実行した
  - 2: 引数のエラー、受け付けない設定ファイル（`managed` のある設定では、プロキシが起動しない managed ストア・`current`・バージョンも含みます）、`acme` の無い設定ファイル

手順は、下の「ACME」を参照してください。

### `admin`（管理プロセスのコマンド）

```text
tukuyomi-proxy admin <config>
tukuyomi-proxy admin bootstrap <config> <name>
tukuyomi-proxy admin reset <config> <name>
```

- 管理プロセスを動かすコマンド（`admin <config>`）と、管理プロセスの短時間で終わるコマンド（`bootstrap`・`reset`）です。
  設定ファイルに `admin` が必要です。
  設定キー、API、コマンドの内容は、[管理リファレンス](admin-reference.ja.md) を参照してください。
- 管理プロセスは動作中のプロキシとは別のプロセスです。
  管理プロセスがプロキシに依頼できるのは、状態の問い合わせ、アップストリームとそのサーバーの状態の問い合わせ、世代の切り替え、managed 設定のバージョンを指定した設定のリロード、アップストリームのサーバー 1 台への操作（drain、重み、失敗の数の消去）だけです（下の「制御ソケット」）。
- 起動前の検証も、root で実行できないことも、プロキシと同じです（`host check refused`）。
- `admin <config>` で動作中の管理プロセスは、ログを JSON で標準エラーに出します。systemd では、ジャーナルに入ります。
  `bootstrap` と `reset` は、人が読むための文を行で出します。
- 終了コードは、0 が成功、1 がそれ以外の終了です。
  2 は引数のエラー、受け付けない設定ファイル、`admin` の無い設定ファイルです。

## シグナル

動作中のプロキシには、シグナルで停止や設定のリロードなどを指示します。
シグナルはプロキシのメインプロセスだけに送ってください。
検査プロセスは SIGUSR1・SIGUSR2 を無視しますが、SIGTERM・SIGINT・SIGHUP が届くと終了します。

systemd では、`systemctl reload` か `systemctl kill --kill-whom=main` を使います。
`systemctl reload` を使えるのは、ユニットの `ExecReload` が `config check` の後にメインプロセスへ SIGHUP を送る形になっているときです。

| シグナル | すること |
|---|---|
| SIGTERM、SIGINT | 停止します（下の「停止」） |
| SIGHUP | 設定ファイルをリロードし、停止せずに新しい設定に切り替えます |
| SIGUSR1 | エンジンを 1 つずつ、ルールストアでそのエンジンの選択中の世代に切り替えます。選択中の世代があって稼働していないエンジンは、起動します |
| SIGUSR2 | すべての TLS のリスナーについて、証明書と鍵のファイルを再読み込みします。`managed` のある設定では、`admin.route` の証明書と、managed ストアのサイトの証明書を再読み込みします |

以前のバージョンは SIGHUP を受けると停止します。
そのような以前のバージョンから入れ替えるときは、新しい実行ファイルを入れてから、ユニットを変更してください（[ビルドと配置](../build/binary-deployment.ja.md) の「systemd」）。

### SIGHUP（設定のリロード）

- 起動のときと同じパスの設定ファイルを別のスレッドで読み込みます。
  `managed` があれば、その時点の選択中のバージョン（`current`）も一緒に読み込みます。
- 起動と同じ検証で、起動の段階のうちルールストアより前の段階を実行します。
  対象は、設定ファイルとバージョン、アップストリームのサーバーの名前解決と `ca_file`、リスナーの証明書と鍵、ACME のチャレンジ、`geo` の国のデータベースです。
  このときのログの行は `reload:` で始まります。
- 制御ソケットの `reload` の依頼でも、同じ手順で設定をリロードします。
  `current` の代わりに、依頼で指定されたバージョンを読み込みます（下の「制御ソケット」）。
  リロードは一度に 1 つだけです。
- 検証がすべて通り、動作中に変更できない設定キー（下）がどれも起動のときと同じなら、新しい設定に一度に切り替えます。
  最後に、`reload: configuration replaced <sha256>` の行を出します。
  `managed` のある設定では、`reload: configuration replaced <sha256> managed <version>` になります。
  どのファイルとバージョンが効いているかは、この値で確認できます。
- どこかで拒否したときは、何も変更せずに理由の行を出します。
  理由の行は `reload: configuration refused: <reason>`、`reload: upstream refused: <reason>`、`reload: tls refused: <reason>` などです。
  `managed` のある設定では、`reload: managed store refused: <reason>`・`reload: managed version refused: <reason>` などもあります。
  拒否の行に、ファイルの値は出しません。
- 新しい設定のアップストリームのエンジンが稼働していないときや準備ができていないときも、何も変更せずに拒否します。
  拒否の行は `reload: configuration refused: the engine of an upstream is not ready (upstream <name>)` で、`<name>` はそのアップストリームの名前です。
  リロードは検査プロセスを起動しません。
  そのエンジンは先に SIGUSR1 で起動しておいてください（下の「SIGUSR1（世代の切り替え）」と「エンジンごとの選択中の世代」）。
  制御ソケットの `reload` の依頼では、この拒否は `reason` が `fixed` になります。
- 切り替えても拒否しても、`tukuyomi_config_reloads_total` に数えます（`replaced`、`refused`）。
  制御ソケットの `reload` で始めたリロードも、同じように数えます。
- 動作中に変更できるのは、次のものです。
  - `proxy` の設定キーと、リスナー（追加、削除、並べ替え、TLS と証明書、`http2`、`http3`、`redirect`、`proxy_protocol`）。
    `proxy` の設定キーのうち、下の変更できない設定キーは除きます。
  - `forward`（アップストリームとルート）。
    `managed` のある設定では、バージョンのサイト、アップストリーム、ルート、デフォルトのアップストリームがこれに当たります。
    アップストリームのサーバーの名前は、リロードのたびに名前解決をやり直します。
    アップストリームの `engine` は、変更後のエンジンが稼働していれば変更できます。
  - アップストリームの `ca_file`、リスナーの証明書と鍵、ACME のチャレンジ
  - 全体の `access`・`rate_limit`、`host_policies`、`expose_waf_debug_headers`、`block_response`、`upstream_error_response`、`geo`（国のデータベースを読み込みます）
  - 管理画面のルートの証明書と `access`
  - `records.keep`
- 動作中に変更できない設定キーは、`proxy.max_conns`、`max_buffered_bytes`、`drive_slice_ms`、`ready_wait_ms`、`stop_inspect_ms`、`stop_wait_ms`、`records`（`keep` を除くすべてと、有無）、`status`、`admin`、`admin.route.host`、`rules.store`、`managed`（有無と `dir`）、`kernel`（`default_engine` を含むすべて）です。
  どれかが起動のときと違えば、設定の全体を拒否します（`reload: configuration refused: <key> cannot change while running`）。
  これらを変更するときは、再起動してください。
  - `records`・`status`・`admin`・`rules.store`・`managed`・`kernel` を変更できないのは、管理プロセスとログ送信プロセスも、起動のときに同じファイルからこれらを読み込むためです。
    プロキシだけが変更すると、値が一致しなくなります。
    `admin.route.host` を変更できないのは、管理プロセスが起動のときに読み込む `admin.origin` と合わせて使うためです。
- 接続の扱いは次のとおりです。
  - 切り替えた後に受け付けた接続は、新しい設定を使います。
    開いている接続は受け付けたときの設定を使い続け、リクエストを拒否せずに次のように閉じます。
  - HTTP/1.1: 応答した後で次のリクエストを待っている接続は、すぐに閉じます。
    応答の途中の接続は、その応答に `Connection: close` を付けて閉じます。
    受け付けたばかりの接続と、次のリクエストのヘッダー部を受信している途中の接続は、そのリクエストに応答してから閉じます。
  - HTTP/2: `GOAWAY` を送り、開いているストリームが終了してから閉じます。
  - HTTP/3: 処理中のリクエストが無い接続は、すぐに閉じます。
    処理中のリクエストがある接続には `GOAWAY` を送り、クライアントがそれらの応答を受け取ってから閉じます（応答ごとに、書き終えてから最長 `response_idle_ms` 待ちます。下の `proxy.listeners` の `http3`）。
  - WebSocket のトンネルとルートの `stream` の応答は、前の設定のまま、それぞれのタイムアウトまで続きます。
- リスナーの扱いは次のとおりです。
  - 切り替える前に、新しい設定のアドレスのうち今は待ち受けていないものをすべてバインドします。
    1 つでもバインドできなければ、全体を拒否します（`reload: configuration refused: listener <number> cannot be bound`）。
    番号は新しい設定の中の位置で、1 から数えます。
  - 新しい設定にも残るアドレスは同じソケットのまま新しい並びの位置へ移ります。そのアドレスへの接続は拒否しません。
  - 無くなったアドレスは切り替えた後に閉じます。
    そこでまだ始まっていない接続（システムのバックログにあるもの、接続のスロットを待っているもの）は切断されます。
    開いている接続は上のとおり続きます。
  - 今待ち受けているアドレスと重なるアドレスはバインドできないので、全体を拒否します。
    たとえば、`0.0.0.0:8080` で待ち受けているときの `127.0.0.1:8080`（逆も同じ）や、`127.0.0.1:8080` で待ち受けているときの `[::ffff:127.0.0.1]:8080` です。
    このように変更するときは、削除するリロードと追加するリロードに分けるか、再起動してください。
  - ログの `listener` は、その接続を受け付けたときの設定での番号です。
    並びを変更した後は、同じ番号が別のリスナーを指すことがあります。
  - `http3` のあるリスナーは UDP のソケットも持ち、次のように扱います。
    - 今は待ち受けていない UDP のアドレスは、切り替える前に、TCP のアドレスの後でバインドします。
      1 つでもバインドできなければ、全体を拒否します（`reload: configuration refused: listener <number> cannot be bound (udp)`）。
      システムが乱数を返さず、QUIC に必要な鍵を作れないときも、同じように拒否します（`reload: configuration refused: the keys of QUIC cannot be made`）。
    - 新しい設定にも `http3` を付けて残るアドレスは、UDP のソケットをそのまま使い続け、そのアドレスへの新しい接続の試みも拒否しません。
      開いている QUIC の接続は上のとおりに閉じ、切り替えた後に始まる接続は、新しい設定を使います。
    - 無くなったアドレスの UDP のソケットと、`http3` が無くなったアドレスの UDP のソケットは、QUIC の接続がすべて終わるまで開いたままにし、その間の新しい接続の試みは拒否します。
      ハンドシェイクの途中の接続は続けます。
      それまでに同じアドレスで `http3` のあるリスナーが戻ったときは、同じソケットを再び使います。
- 持ち越すものと、作り直すものは次のとおりです。
  - レート制限のテーブルは、テーブルごとに持ち越します（下の「レート制限（`rate_limit`）」と「ホストごとの設定（`host_policies`）」）。
    全体のテーブルが続くのは、新旧の両方に全体の `rate_limit` があり、`keys`・`rate`・`burst` がどれも同じときです。`exempt_cidrs` は新しい値を使います。
    どれかが違うか片方に無ければ、新しいテーブルで 0 から数え、`reload: rate limit table started anew` の行を出します。
  - アップストリームのサーバーの失敗の数は、サーバーごとに持ち越します。サーバーを除外しているかどうかも、一緒に持ち越します（下の「`forward`」）。
    - 前と同じサーバーとは、同じ名前のアップストリームにあり、アドレスが前と同じサーバーです。
      同じアドレスを 2 回以上書いたときは、そのアドレスのサーバーの中での位置で見分けます。
      IPv4 を IPv6 の形で書いたアドレスは、IPv4 のアドレスとみなします。
      名前解決で並びが変わっても、同じアドレスのサーバーは失敗の数を引き継ぎます。
    - 前と同じサーバーを持ち越すのは、`max_fails` と `fail_timeout_ms` が前と同じで、`tls` も同じときです。
      `tls` が同じとは、どちらにも無いか、どちらにもあって、同じ名前で検証し、同じ内容の `ca_file` を使うことです（比べるのは中身で、パスではありません）。
    - 除外していたサーバーを持ち越したときは、残りの時間だけ除外を続けます（除外するのは `max_fails` が 1 以上のサーバーだけです）。ファイルの内容とバージョンが前と同じでも同じです。
      `fail_timeout_ms` が過ぎるか、プロキシを再起動すると、またそのサーバーを使います。
    - それ以外のサーバーは、0 から数えます。
      前の設定にもあって、今は 0 から数えるサーバーがあるアップストリームごとに、`reload: upstream <name>: failure counts started anew, servers <number>` の行を 1 つ出します。
      `<number>` は、そのようなサーバーの数です。そのようなサーバーが無いアップストリームには、行を出しません。
      前の設定に無かったサーバー（追加したサーバーと、追加した、または名前を変更したアップストリームのサーバー）は 0 から数え、`<number>` には入れません。
  - サーバーで処理中のリクエストの数（下の「`forward`」の `balance`）は、前と同じサーバーなら、失敗の数を持ち越すかどうかにかかわらず持ち越します。
    リロードの前に始まって、後に終わるリクエストは、新しい設定の数から引きます。
  - 運用者が設定した drain と重みの上書き（下の「制御ソケット」）も、前と同じサーバーなら、ほかの設定が変わっていても持ち越します。
    重みの上書きは、設定ファイルの `weight` が変わっても、そのまま効きます。
    前と同じサーバーが新しい設定に無いとき（サーバーを消した、アップストリームの名前を変えた、アドレスが変わった）は、持ち越さずに捨てます。
    捨てたアップストリームごとに、`reload: upstream <name>: drain and weight overrides dropped, servers <number>` の行を 1 つ出します。
    `<number>` は、drain か重みの上書きがあったサーバーの数です。
    あとのリロードで同じアドレスのサーバーが戻っても（ロールバックなど）、drain と重みの上書きは戻りません。
  - アップストリームのヘルスチェックの結果（下の `health`）は、前と同じサーバーなら持ち越します。
    持ち越すのは、アップストリームの `health` が、設定キーのすべてで前と同じで、サーバーへの接続の仕方も前と同じときです。
    接続の仕方が同じとは、どちらにも `tls` が無いか、どちらにもあって、同じ名前で検証し、同じ内容の `ca_file` を使うことです。
    持ち越したサーバーは、正常か異常かがそのまま続き、次のヘルスチェックは最後のヘルスチェックから `interval_ms` 後です。
    それ以外のサーバー（アップストリームの `health` が違う、`health` を外した、`tls` が変わった、新しく追加した）は、正常で未確認として始めます。
    最初のヘルスチェックは、リロードから 0〜`interval_ms` の間に行います。
    新しい設定にもあるアップストリームのうち、ヘルスチェックの状態を持ち越さず、異常と判定していたサーバーがあったものについて、`reload: upstream <name>: health state started anew, servers <number>` の行を 1 つずつ出します。
    `<number>` は、そのようなサーバーの数です。前の設定に無かったサーバーは入れません。
    新しい設定に無いアップストリームについては、この行を出しません。
    前の設定のためのヘルスチェックはリロードで終わり、新しい設定のためのヘルスチェックが始まります。
    拒否したリロードは、ヘルスチェックをそのままにします。
  - `sticky` のあるアップストリームのクッキーに署名する鍵（下の「`forward`」の `sticky`）は、プロキシが起動するときに作り、リロードでは変えません。
    クッキーは、アップストリームの名前、サーバーのアドレスとポート、同じアドレスの中での位置でサーバーを指すので、クライアントが持つクッキーは、前と同じサーバーについては、リロードの後も使えます。再起動すると、鍵が新しくなります。
  - アップストリームごとの失敗の合計、アップストリームへの待機中の接続、リスナーの TLS のセッションは作り直します。
    `tukuyomi_upstream_failures_total` は、除外を続けるサーバーがあっても、0 から数え直します。
  - ルールの世代には触れません。
    稼働中の世代はそのままで、ルールストアも読み込みません。世代を切り替えるのは SIGUSR1 です。
    エンジンも起動せず、新しい設定のアップストリームが使うエンジンの準備ができていることだけを確認します（上の拒否）。
- ファイルの内容とバージョンが前と同じでも、上のとおりに持ち越しと作り直しをして、待っている接続を閉じます。
- リロードの途中に受けた SIGHUP は、`reload: a configuration reload is in progress, ignored` の行を出すだけです。
  シグナルの処理が有効になってからリスナーをバインドするまでの間と、停止の間に受けた SIGHUP も、行を 1 つ出すだけです。
  リロードの途中に制御ソケットで受け付けた `reload` の依頼には、`busy`（`reload under way`）で応答します。
- リロードの途中に SIGUSR2 を受けたときは、リロードが終わった後に、その時点の設定の証明書を読み込みます。切り替えたときも、拒否したときも同じです。
  `reload: SIGUSR2` の行はそのときに出ます。
- リロードの途中に停止が始まったら、リロードは破棄します。
- SIGHUP の処理が有効になる前（起動の 6 より前）に届いた SIGHUP は、ほかのシグナルと同じく、プロキシを終了させます。

### SIGUSR1（世代の切り替え）

- プロキシはエンジンごとにルールストアを読み込み、選択中の世代が稼働中の世代と違うエンジンを切り替えます。
  切り替えはデフォルトのエンジンが先で、ほかは名前の順に 1 つずつ行います。1 つの切り替えが終わってから次のエンジンを始めます。
  - 切り替えでは、選択中の世代で新しい検査カーネルと検査プロセスを起動します。
    新しい方の準備ができたら、そのエンジンの新しいリクエストをそちらへ振り向けます。
  - 古い方は持っているリクエストを `stop_inspect` まで検査してから停止します。
  - 新しい方が起動に失敗するか、`ready_wait` 以内に準備できなければ、切り替えは失敗です。
    `reload: generation <fingerprint> failed to start: <reason>` の行を出し、古い方がそのまま検査を続けます。
  - 新しい検査プロセスは、そのエンジンの実行ファイルで起動します（Coraza は `kernel.inspector`、ModSecurity は `kernel.engines`）。
  - 選択中の世代のエンジンが使えないときは、切り替えずに `reload: rules store refused: <reason>` の行を出し、古い方がそのまま検査を続けます。
    `rules activate` と管理プロセスは、そのような世代を選択しません。
- 選択中の世代があって稼働していないエンジンは同じ切り替えで起動します。
  起動に失敗したときは、稼働していないままです。
  - 選択中の世代が稼働中の世代と同じエンジンは、`reload: generation <fingerprint> is already running` の行を出して、次のエンジンへ進みます。
  - 稼働していないエンジンに選択中の世代が無いときは、何もしません（行も出しません）。
  - 稼働しているエンジンに選択中の世代が無いとき（`rules deactivate` の後など）は、`reload: rules store refused: no generation is chosen` の行を出し、`tukuyomi_rules_switches_total` の `refused` に数えます。
    そのエンジンは稼働し続けます。
- 準備の後に検査カーネルが失敗すると、プロキシ全体が停止します。
  SIGUSR1 で起動したエンジンも、どのアップストリームも使わないエンジンも同じです（下の「`kernel`」と「検査エンジンの選択」）。
- 検査除外のルートのテーブルはエンジンごとにあります。
  新しい世代がリクエストを受け付け始めるときに、そのエンジンのテーブルも一緒に入れ替わります。
- 切り替えの間は、そのエンジンの検査プロセスが 1 つ増えます。
  切り替えはプロキシ全体で同時に 1 つだけなので、増えるのは 1 つまでです。
  メモリの目安は、下の「検査エンジンの選択」を参照してください。
- シグナルの処理が有効になってからリスナーをバインドするまでの間、切り替えの途中、停止の間に受けた SIGUSR1 は、ログに行を 1 つ出すだけで何もしません。
  切り替えの途中に受けたときの行は `reload: a switch is in progress, ignored` です。
  先の SIGUSR1 でまだ切り替えていないエンジンがあるときは、途中の切り替えが終わってから続けます。
- 世代を使っている間、プロキシはエンジンごとに稼働中の世代の目印（ルールストアの `using/<fingerprint>`）に共有ロックを持ちます。
  このロックがあるため、`rules remove` は使用中の世代を削除できません。
- 管理プロセスは制御ソケットでも、エンジンを指定して同じ切り替えを依頼できます（下の「制御ソケット」）。
  切り替えの手順と `tukuyomi_rules_switches_total` の数え方は、SIGUSR1 と同じです。

### SIGUSR2（証明書の再読み込み）

- 再読み込みしたすべての証明書と鍵が検証に通ったときだけ、まとめて入れ替えます。
  検証の内容は、下の `proxy.listeners` の `cert_file`・`key_file` を参照してください。
  新しいものを使うのは、入れ替えた後に始まるハンドシェイクからです。QUIC のハンドシェイクも同じです。開いている接続はそれまでのものを使い続けます。
- `managed` のある設定では、`admin.route` の `cert_file`・`key_file` と、managed ストアのサイトの証明書を再読み込みします。
  ACME のサイトでは、`acme/` にあるその時点のファイルを読み込みます。
  この設定のリスナーには、`certificates` がありません。
- 1 つでも検証に通らなければ、どれも入れ替えません。どれが通らなかったかは、ログの行に出ます。
- `acme` を持つ証明書のファイルが無いことは、入れ替えを拒否する理由になりません。
  そのような証明書は、ログに行を出してハンドシェイクの対象から外します。ファイルができた後の SIGUSR2 で使い始めます。
  動作中にファイルを削除してから SIGUSR2 を送ったときも、その証明書はハンドシェイクの対象から外れ、そのホストへの接続は失敗します。
- アップストリームの CA のファイルは、SIGUSR2 では再読み込みしません。SIGHUP でリロードします。
- 証明書と鍵だけを再読み込みさせたいとき（ACME の更新の後など）は、SIGHUP ではなく SIGUSR2 を送ってください。
  SIGHUP は設定ファイルの全体を読み込むので、書きかけの設定を読み込んでしまうことがあります。
- シグナルの処理が有効になってからリスナーをバインドするまでの間と、停止の間に受けた SIGUSR2 は、ログに行を 1 つ出すだけです。SIGUSR1 とは関係しません。

### リロードしないもの

次のものは起動のときに読み込み、プロキシを再起動するまでそのままです。

- 上の「SIGHUP（設定のリロード）」にある、動作中に変更できない設定キー（`records` の保存先とサイズ、`status`、`admin` の制御ソケットのパス、`admin.route.host`、`rules.store`、`managed`、`kernel` など）
- 管理プロセスとログ送信プロセスは設定をリロードしません。
  どちらも SIGHUP を受けると停止します。
  設定を変更したら、この 2 つも再起動してください（[管理リファレンス](admin-reference.ja.md)、下の「ログ送信プロセス」）。

## 停止

ここでは、最初の停止の理由（シグナル、起動かドライバーの失敗）が起きた時刻を t0 とします。
停止は次の順に進みます。

1. リスナーを閉じ、新しいリクエストを拒否します。
   制御ソケットも閉じて、そのファイルを削除します。応答を待っていたクライアントは、応答を受け取りません。
   次のリクエストを待っている接続は閉じます。
   `http3` のあるリスナーの UDP のソケットは、QUIC の接続がすべて終わるまで開いたままにし、その間の新しい接続の試みは拒否します。
   処理中のリクエストが無い QUIC の接続は、すぐに閉じます。
   あるものには `GOAWAY` を送り、クライアントが応答を受け取ってから閉じます（応答ごとに、書き終えてから最長 `response_idle_ms` 待ちます。下の `proxy.listeners` の `http3`）。
   `/readyz` は 503 `stopping` になります。
   `NOTIFY_SOCKET` があれば、`STOPPING=1` を送ります。
2. 検査は `t0 + stop_inspect` までに終えます。
3. 接続の終了は `t0 + stop_wait` まで待ち、残った接続は打ち切ります。
   WebSocket のトンネルは停止が始まっても終了しないので、このときに打ち切られます。
   この後に監視用のリスナーを閉じます。
4. 起動しているエンジンの検査カーネルがすべて終了するのを `t0 + stop_wait + kill_grace` まで待ちます。
5. ログを最長 200 ms 書き出して、終了します。

最後に `stop: kernel ..., engine <engine>, bye ..., exit_confirmed ..., dir_removed ..., held_left ..., waiting_left ..., results ..., retired_clean ...` の行が出ます。
検査カーネルの終了が確認できなかったときは、代わりに `stop: the driver stopped: ...` か `stop: the driver gave no end` が出ます。

- その前に、起動しているエンジンごとに、`driver: stop, engine <engine>, records <count>, held <count>, waiting <count>` の行が出ます。
- `stop: kernel` の行は 1 つだけです。
  `bye`・`exit_confirmed`・`dir_removed` などは、起動しているエンジンのうち、名前の順で最初のエンジンの値です。
  `engine` には、そのエンジンの名前が出ます。
  ほかのエンジンと、切り替えで前に停止した検査カーネルの結果は、`retired_clean` にまとめて出ます。
- `bye true` は、検査プロセスが終了の通知を送ってから終了したことを示します。
- 終了コードが 0 になるのは、停止の理由が失敗でなく、停止したすべての検査カーネルで検査プロセスの終了と作業ディレクトリの削除が確認できたときだけです。
  この検査カーネルには、ほかのエンジンのものと、切り替えで前に停止したものも含みます。

## 設定ファイル

### 全体の構成

最上位の設定キーをすべて示します。`managed` のある設定ファイルには、`access`・`rate_limit`・`host_policies`・`expose_waf_debug_headers`・`block_response`・`upstream_error_response` は書けません（下の説明）。

```text
{"proxy": {..}, "forward": {..}, "kernel": {..}, "rules": {"store": {..}}, "acme": {..}, "status": {..}, "records": {..}, "access": {..}, "rate_limit": {..}, "host_policies": [..], "expose_waf_debug_headers": true, "block_response": {..}, "upstream_error_response": {..}, "geo": {..}, "admin": {..}, "managed": {..}}
```

- `acme`、`status`、`records`、`access`、`rate_limit`、`host_policies`、`expose_waf_debug_headers`、`block_response`、`upstream_error_response`、`geo`、`admin`、`managed` は省略できます（下のそれぞれの節）。

- 設定ファイルは UTF-8 の JSON で、1 つのオブジェクトです。大きさは 256 KiB までです。
- 省略できると書いていない設定キーに、デフォルト値はありません。必ず書いてください。
  省略できる設定キーを省略したときにどうなるかは、それぞれの設定キーの説明を参照してください。
- 未知の設定キー、同じ設定キーの重複、型が違う値、オブジェクトの代わりの配列は受け付けません。
  省略できる設定キーに `null` を書くことも受け付けません。
  省略するか、値を書いてください。
- 受け付けないときのメッセージはエラーの種類ごとに決まった英語の 1 文で、ファイルの値は含みません。
  - 形のエラー（JSON でない、設定キーが無い・未知・重複、型の違い）は、どの設定キーかを示しません。
  - 値の範囲や値どうしの関係のエラーは、違反した決まりの設定キーを名前で示します（例: `max_conns is out of range`）。
  - 値は決まった順に検証し、最初に違反した決まりを返します。
- 設定の中のパスはどれも絶対パスで書き、`.`・`..`・空の要素・末尾の `/` は含めません。
- 時間は、名前が `_ms` で終わる設定キーに、ミリ秒の整数で書きます。
- バイト数の設定キーでは、1 KiB は 1024、1 MiB は 1048576 です。
- `acme` を書くかどうかは、`managed` の有無で変わります。
  - `managed` の無い設定ファイルでは、`acme` を持つ証明書があるときだけ書き、そのときは省略できません。
  - `managed` のある設定ファイルでは、`acme` を持つ管理画面のルートの証明書があれば必ず書き、無くても書けます。
    ACME のサイトはバージョンの中にあるためです（下の「ACME のサイト」）。
- `geo` は、国の指定（全体の `access`、`host_policies` の `access`、ルートの `access` の `deny_countries`・`allow_countries`）が 1 つでもあるときは、必ず書きます。
  `managed` のある設定では、バージョンの国の指定にも必要です。
- `managed` のある設定ファイルでは、`forward` は `resolve_timeout_ms` だけになります。
  TLS のリスナーの `certificates`、全体の `access`・`rate_limit`、`host_policies`、`expose_waf_debug_headers`、`block_response`、`upstream_error_response` も書けません。書くと受け付けません（`expose_waf_debug_headers` は `false` でも受け付けません）。
  これらはバージョンに書きます。
  `admin` があれば、`admin.route` が必要です（下の「managed 設定」）。

### 例

次の例は、TLS のリスナー（HTTP/2、HTTP/3、ACME の証明書）、https へのリダイレクトのリスナー、1 つのアップストリーム、ログファイル、レート制限を持つ設定です。

```json
{
  "proxy": {
    "listeners": [
      {"address": "0.0.0.0:80", "redirect": {"https_port": 443}},
      {
        "address": "0.0.0.0:443",
        "tls": {
          "min_version": "1.2",
          "certificates": [
            {
              "cert_file": "/var/lib/tukuyomi-core/tls/www.pem",
              "key_file": "/var/lib/tukuyomi-core/tls/www.key",
              "hosts": ["www.example.com"],
              "acme": {"renew_before_days": 30}
            }
          ],
          "http2": {
            "max_streams": 128,
            "stream_window": 65535,
            "connection_window": 262144,
            "max_header_list": 32768,
            "send_buffer": 16384
          },
          "http3": {
            "max_streams": 128,
            "stream_window": 65535,
            "connection_window": 262144,
            "max_header_list": 32768,
            "send_buffer": 16384,
            "idle_timeout_ms": 30000,
            "max_unvalidated_handshakes": 64,
            "alt_svc_max_age_ms": 86400000
          }
        }
      }
    ],
    "max_conns": 256,
    "max_head_bytes": 8192,
    "max_body": 104857600,
    "inspect_body": 16384,
    "max_body_wire": 209715200,
    "max_buffered_bytes": 33554432,
    "upstream_max_headers": 100,
    "upstream_max_head_bytes": 16384,
    "upstream_head_wire": 65536,
    "drive_slice_ms": 1,
    "ready_wait_ms": 30000,
    "head_read_ms": 10000,
    "body_read_ms": 10000,
    "inspect_wait_ms": 55000,
    "upstream_connect_ms": 2000,
    "upstream_header_ms": 30000,
    "request_total_ms": 60000,
    "response_idle_ms": 30000,
    "conn_total_ms": 3700000,
    "stop_inspect_ms": 10000,
    "stop_wait_ms": 20000,
    "keepalive_timeout_ms": 15000,
    "keepalive_requests": 1000,
    "keepalive_time_ms": 3600000,
    "lingering_time_ms": 30000,
    "lingering_timeout_ms": 5000,
    "lingering_bytes": 262144,
    "trusted_proxies": [],
    "upstream_keepalive": 32,
    "upstream_keepalive_timeout_ms": 30000,
    "upstream_keepalive_requests": 1000
  },
  "forward": {
    "resolve_timeout_ms": 5000,
    "upstreams": {
      "app": {
        "servers": [
          {"address": "127.0.0.1:8080", "weight": 1, "max_fails": 0, "fail_timeout_ms": 10000, "backup": false}
        ]
      }
    },
    "routes": [],
    "default_upstream": "app"
  },
  "acme": {
    "directory_url": "https://acme-staging-v02.api.letsencrypt.org/directory",
    "contact_email": "admin@example.com",
    "account_key_file": "/var/lib/tukuyomi-core/acme/account.key",
    "challenge_dir": "/var/lib/tukuyomi-core/challenges",
    "ca_file": "/etc/tukuyomi-core/acme-roots.pem",
    "timeout_ms": 300000
  },
  "kernel": {
    "inspector": "/opt/tukuyomi-core/bin/tukuyomi-inspector",
    "tmp_root": "/var/lib/tukuyomi-core/tmp",
    "gomaxprocs": 1,
    "gomemlimit": 268435456,
    "slots": 2,
    "wait_queue": 62,
    "records": 64,
    "discard_limit": 8,
    "tick_ms": 20,
    "hello_wait_ms": 20000,
    "frame_io_ms": 1000,
    "verdict_wait_ms": 3000,
    "wait_deadline_ms": 5000,
    "closed_wait_ms": 3000,
    "stop_after_ms": 5000,
    "drain_wait_ms": 3000,
    "exit_wait_ms": 3000,
    "kill_grace_ms": 2000,
    "restarts": 3,
    "restart_window_ms": 60000
  },
  "rules": {
    "store": {"kind": "file", "dir": "/var/lib/tukuyomi-core/store"}
  },
  "records": {
    "dir": "/var/lib/tukuyomi-core/records",
    "file_bytes": 16777216,
    "files": 8
  },
  "rate_limit": {
    "rate": 50,
    "burst": 100,
    "keys": 65536,
    "exempt_cidrs": ["192.0.2.0/24"]
  }
}
```

省略できる設定キーのうち、この例に入れたのは `acme`、`records`、`rate_limit` だけです。
ほかの設定キーは、下のそれぞれの節を参照してください。
値は動かすときの目安です。受け付ける範囲は下の表にあります。

### `proxy`: 接続とサイズ

| 設定キー | 範囲 | 意味 |
|---|---|---|
| `listeners` | 1〜8 個 | リスナー（下の `proxy.listeners`） |
| `max_conns` | 1〜65536 | 同時に持つクライアントの接続の数。すべてのリスナーを合わせて数えます。`http3` のあるリスナーの QUIC の接続も数えます。枠が残っていないときは、新しい QUIC の接続を待たせずにすぐ拒否します（下の `http3`） |
| `max_head_bytes` | 1024〜32768 | リクエストのヘッダー部の上限（バイト数）。超えると 431 です。リクエストラインの終わりが現れないまま上限に達したときは、414 です |
| `max_body` | 1 KiB〜4 GiB | リクエストのボディの上限（伸長した後の長さ）。超えると 413 です。検査するルートの gzip のボディは、`inspect_body` までです（下の「リクエストボディの上限と検査する長さ」）。検査除外のルートの gzip のボディは伸長しないので、送られたままの長さで数えます |
| `inspect_body` | 1 KiB〜1 MiB、かつ `max_body` 以下 | ボディの先頭から検査するバイト数。これより長いボディは、残りを検査せずに流します |
| `max_body_wire` | `max_body` 〜 `2 × max_body + 4 MiB` | chunked のボディの、回線上のバイト数の上限（チャンクのサイズ行と区切りを含みます）。超えると 413 です |
| `max_buffered_bytes` | `2 × inspect_body + 24 KiB + 32 KiB` 〜 4 GiB | リクエストがバッファリングするバイトの予算の合計（下の「リクエストボディの上限と検査する長さ」）。尽きると 503 です |
| `upstream_max_headers` | 1〜1024 | アップストリームが返す応答で、ヘッダー部に含まれるフィールド数の上限 |
| `upstream_max_head_bytes` | 8192〜1 MiB | アップストリームが返す応答の、ヘッダー部の上限（バイト数）。アップストリームとの接続で使う読み取りバッファーのサイズにもなります |
| `upstream_head_wire` | `2 × upstream_max_head_bytes` 〜 4 MiB | アップストリームから、最後の応答のヘッダー部までに読み込むバイト数の上限（1xx を含みます） |
| `trusted_proxies` | 0〜256 個のネットワーク | `X-Forwarded-For` を信頼する相手（下の「クライアントのアドレス」）。空なら、接続の相手がいつもクライアントです。ホスト部が 0 の `address/prefix` で書きます。`10.1.2.3/24` や、プレフィックスの無いアドレスは受け付けません |
| `upstream_keepalive` | 0〜1024 | アップストリームごとの、再利用を待つ接続の数。アップストリームのサーバーすべてを合わせて数えます。0 なら、応答の後に閉じます |
| `upstream_keepalive_requests` | 1〜1000000 | アップストリームへの 1 本の接続で送るリクエストの数の上限 |
| `keepalive_requests` | 1〜1000000 | クライアントの 1 本の接続で受け付けるリクエストの数の上限。最後のリクエストの応答で、接続を閉じます。HTTP/2 と HTTP/3 では目安です（下の `http2` と `http3`） |
| `lingering_bytes` | 1〜4 MiB | 接続を閉じる前に、読み込んで捨てるバイト数の上限。HTTP/3 では使いません |

### `proxy`: 時間

範囲はどれも 1 ms〜3600 s ですが、`keepalive_timeout_ms` は 0 も指定でき、`conn_total_ms` は 24 時間まで指定できます。

| 設定キー | 意味 |
|---|---|
| `drive_slice_ms` | 検査のドライバーが、仕事のあるエンジンの検査カーネルを 1 回に動かす時間。仕事の無いエンジンの検査カーネルは、最短のステップ（1 ms）で動かします。新しいリクエストは動かす回と回の間に受け付けます。ほかのリクエストがあるとき、新しいリクエストが待つ最長の時間の目安は、この時間に仕事のあるエンジンの数を掛けた時間です。推奨値は 1 です |
| `ready_wait_ms` | 検査カーネルの準備を待つ時間（起動、世代の切り替え、`rules import` の事前検証） |
| `head_read_ms` | リクエストのヘッダー部を読み終える時間。接続の最初のヘッダー部は `accept` から数えます（TLS のハンドシェイクと、`proxy_protocol` のあるリスナーの PROXY protocol のヘッダーを含みます）。2 つ目以降のヘッダー部は、その最初のバイトから数えます。HTTP/2 のヘッダーブロックは、`HEADERS` フレームの最初のバイトから数えます。HTTP/3 では、QUIC のハンドシェイクと、リクエストが 1 つも来ていない接続を、`accept` から数えます。リクエストのストリームの `HEADERS` フレームは、プロキシがそのストリームを受け取った時点から数えます（下の `http3`） |
| `body_read_ms` | ボディの先頭（`inspect_body` まで、またはボディ全体）を読み終える時間。ヘッダー部の終わりから数えます。それより長いボディの残りでは、読み込みと読み込みの間がこの時間を超えると切断します。HTTP/3 では、`content-length: 0` のある `HEADERS` フレームの後に、ストリームの終わりを待つ時間にもなります（下の `http3`） |
| `inspect_wait_ms` | リクエストが検査の結果を待つ時間 |
| `upstream_connect_ms` | アップストリームへの接続を作る時間（TLS のハンドシェイクを含みます） |
| `upstream_header_ms` | リクエストをアップストリームへ送り始めてから、応答のヘッダー部を受信するまでの時間。送信の時間を含みます。ボディを流すリクエストでは、最後の断片をアップストリームの接続へ渡したときから数えます |
| `request_total_ms` | リクエストの始めから応答のヘッダー部までにかかる時間の上限。ボディを受信する時間と検査の時間も含みます。応答のボディを流す時間は含みません。接続の最初のリクエストは `accept` から数えます（TLS のハンドシェイクを含みます）。2 つ目以降のリクエストは、最初のバイトと前の応答のうち、遅い方から数えます。HTTP/2 ではヘッダーブロックを読み終えた時点から、HTTP/3 ではプロキシがそのリクエストのストリームを受け取った時点から数えます |
| `response_idle_ms` | アップストリームへの接続で通信が無くてよい時間と、クライアントが受信しない時間の上限。応答のボディの間だけでなく、アップストリームの応答のヘッダー部を待つ間にも効きます。ボディを流すリクエストでは、応答のヘッダー部が来るまでは効きません。ボディをバッファリングするリクエストでは、ヘッダー部を待つ間にもこの上限があるため、`upstream_header_ms` をこれより長くしても効きません |
| `conn_total_ms` | クライアントの 1 本の接続が続く時間の上限（`accept` から数えます）。これを超えて続けられるのは、`stream` を持つルートの応答だけです |
| `stop_inspect_ms` | 停止のときに、検査を終えるまでの時間（上の「停止」） |
| `stop_wait_ms` | 停止のときに、接続の終了を待つ時間 |
| `keepalive_timeout_ms` | 応答の後に、次のリクエストを待つ時間。0 なら、応答のたびに閉じます。HTTP/3 では、最後のリクエストが終わってから数え、`idle_timeout_ms` の方が短ければ、先にそちらで閉じます（下の `http3`） |
| `keepalive_time_ms` | 接続を再利用できる時間（`accept` から数えます）。この時間を過ぎてから応答するリクエストでは、その応答で接続を閉じます。HTTP/2 と HTTP/3 では目安です（下の `http2` と `http3`） |
| `lingering_time_ms` | 接続を閉じる前に、クライアントがまだ送るものを読み込んで捨てる時間の上限。HTTP/3 では使いません |
| `lingering_timeout_ms` | 接続を閉じる前に、次の読み込みを待つ時間の上限。HTTP/2 では、`GOAWAY` の後にクライアントを待つ時間と、ストリームの無い接続を残す時間にもなります。HTTP/3 では使いません |
| `upstream_keepalive_timeout_ms` | アップストリームへの接続が、再利用を待つ時間 |

### `proxy.listeners`

1 つのリスナーは `{"address", "tls"?, "redirect"?, "proxy_protocol"?}` です。

- `address`: IP リテラルとポート（IPv6 は `[..]:port`）です。ポート 0 は受け付けません。
- `tls` も `redirect` も無いとき: 通常のリスナーです。HTTP で受け付け、アップストリームへ転送します。
- `tls` があるとき: TLS を終端してから、通常のリスナーと同じことをします。
- `redirect` があるとき: すべてのリクエストに、https へのリダイレクト（308）か 404 で応答し、何も転送しません。
  全体の `access` と `rate_limit`、ホストごとの設定に拒否されたクライアントには、403 か 429 で応答します（下の「アクセス制御とレート制限」）。
- `tls` と `redirect` は一緒に書けません。
- `proxy_protocol` があるとき: ロードバランサーの接続だけを受け付けるリスナーです。
  ロードバランサーは、接続ごとの先頭に PROXY protocol のヘッダーを付けます（下の「PROXY protocol（`proxy_protocol`）」）。
  通常のリスナー、`tls`、`redirect` のどれとも一緒に書けます。
  なお、`http3` のある `tls` とは一緒に書けません（下の `http3`）。
- リスナーどうしには、次の決まりがあります。
  - 通常のリスナーか `tls` のリスナーが、少なくとも 1 つ必要です。
  - `redirect` のリスナーがあるなら、`tls` のリスナーも必要です。
  - 2 つのリスナーに、同じアドレスは書けません。
    片方が `0.0.0.0` や `::` で、もう片方と同じポートのものも書けません。

`tls` は `{"min_version", "certificates", "http2"?, "http3"?}` です。
`managed` のある設定ファイルでは、`{"min_version", "http2"?, "http3"?}` になり、`certificates` を書くと受け付けません（`a tls listener has certificates while the configuration has managed`）。
この場合、証明書は managed 設定のバージョンのサイトと `admin.route` に書きます（下の「managed 設定」）。

| 設定キー | 範囲 | 意味 |
|---|---|---|
| `min_version` | `"1.2"`、`"1.3"` | 受け付ける TLS の最も古いバージョン。TLS 1.3 はいつも受け付けます。QUIC は、いつも TLS 1.3 を使います（下の `http3`） |
| `certificates` | 1〜16 個 | `{"cert_file", "key_file", "hosts", "acme"?}` |
| `cert_file`、`key_file` | 絶対パス、3840 バイトまで | 証明書のチェーンと秘密鍵のファイル。読み込むのは、起動のとき、SIGHUP と制御ソケットの `reload` によるリロードのとき、SIGUSR2 による再読み込みのときです |
| `hosts` | 1〜64 個 | 証明書に含まれる名前（小文字の英字・数字・`-`・`.`）か、`*.` と名前。IP リテラルは書けません。1 つのリスナーの中で、同じホストは 1 回だけ書けます |
| `acme` | `{"renew_before_days"}`（1〜60） | `acme renew` で発行・更新する証明書であることを示す設定。ホストに `*.` は書けません。ファイルは起動のときに無くてもかまいません |
| `http2` | オブジェクト | HTTP/2 を受け付けます（下の `http2`）。無ければ、HTTP/1.1 だけを受け付けます |
| `http3` | オブジェクト | リスナーの UDP のポートで、QUIC の上の HTTP/3 を受け付けます（下の `http3`）。無ければ、UDP のソケットを開きません |

- `cert_file` と `key_file` は、読み込むたびに次を検証します（起動のとき、SIGHUP と制御ソケットの `reload` によるリロード、SIGUSR2 による再読み込み）。
  - どちらも 1 MiB までの通常のファイルです。
  - 証明書のファイルは PEM の証明書を 1〜10 枚持ち、先頭がホストの証明書です。
    鍵のファイルは鍵をちょうど 1 つ持ちます。
  - 鍵が先頭の証明書と対になり、先頭の証明書が `hosts` のすべてを含みます。
  - 有効期間は検証しません。
- ハンドシェイクでは、クライアントが送ったサーバー名をもとに、`hosts` から証明書を選びます。
  名前で書いたホストが、ワイルドカードより先に一致します。
  サーバー名の無いハンドシェイクと、合うホストの無いハンドシェイクは失敗します。
- `*.` と名前は、名前の前のちょうど 1 つのラベルに一致します（`*.a.example` は `www.a.example` に一致し、`a.example` と `x.y.a.example` には一致しません）。
  英字の大小は区別しません。
- TLS の接続のリクエストでは、`Host` がハンドシェイクで使った証明書のホストに入っていなければ、421 で応答します。
  この検証は、全体の `access` と `rate_limit`、ホストごとの設定の後、ルートを選ぶ前に行います。

`http2` の 5 つの設定キーは、すべて書きます。

| 設定キー | 範囲 | 意味 |
|---|---|---|
| `max_streams` | 1〜256 | クライアントが同時に開けるストリームの数 |
| `stream_window` | 65535〜1 MiB | ストリームの受信ウィンドウ |
| `connection_window` | 65535〜4 MiB | 接続の受信ウィンドウ |
| `max_header_list` | 1 KiB〜`4 × max_head_bytes` | リクエストのヘッダーフィールドを展開した後のサイズ |
| `send_buffer` | 1 KiB〜1 MiB | ストリームごとに、送信を待つ応答のバイト数 |

- 1 本の接続が保持できる量にも、上限があります。
  - `connection_window + max_streams × (send_buffer + 32 KiB)` は、16 MiB までです。
  - さらに、ストリームごとに `max_header_list` と `upstream_max_head_bytes` を加えても、16 MiB までです。
- この量は `max_buffered_bytes` には入りません。
  接続ごとにこれだけ持てるので、全体では `max_conns` 倍になります。
  たとえば、上の例の値では 1 本あたり約 12.3 MiB で、256 本なら約 3 GiB になる可能性があります。
  これらの値は `max_conns` と合わせて決めてください。
- HTTP/2 では、`keepalive_requests` と `keepalive_time_ms` は目安です。
  - クライアントが、接続を閉じる通知（`GOAWAY`）の前に同じ書き込みで送ったストリームは、受け付け済みになります。
  - `GOAWAY` の後も、`lingering_timeout_ms` の間は新しいストリームを受け付けます。
- HTTP/2 を扱うのは、TLS のリスナーで、クライアントがハンドシェイクで `h2` を選んだときだけです。
  平文の HTTP/2（h2c）は扱いません。
- プロキシは、`SETTINGS`（`SETTINGS_ENABLE_CONNECT_PROTOCOL`、RFC 8441）で、拡張 CONNECT を受け付けることを、いつもクライアントに伝えます。
  ブラウザーは、ホストへすでに HTTP/2 の接続を持っているときに、拡張 CONNECT で WebSocket を開きます。
  これに設定キーはありません。
  WebSocket を通すかどうかはルートが決め、通さないルートは 400 で応答します（下の「ストリーミング応答と WebSocket（`stream`）」）。
  拡張 CONNECT を使わない HTTP/2 のクライアントには、影響しません。
  HTTP/3 の接続でも、拡張 CONNECT を受け付けることを伝えます（下の `http3`）。

`http3` の 8 つの設定キーは、すべて書きます。
`http3` のあるリスナーは、リスナーのアドレスで UDP のソケットも開き、そこで HTTP/3（QUIC の上の HTTP）の接続を受け付けます。

| 設定キー | 範囲 | 意味 |
|---|---|---|
| `max_streams` | 1〜256 | クライアントが同時に開けるリクエストのストリームの数。これを超えてストリームを開いたクライアントの接続は、QUIC のエラーで閉じます |
| `stream_window` | 65535〜1 MiB | ストリームの受信ウィンドウ |
| `connection_window` | 65535〜4 MiB | 接続の受信ウィンドウ |
| `max_header_list` | 1 KiB〜`4 × max_head_bytes` | リクエストのヘッダーフィールドを展開した後のサイズ。プロキシはこのサイズを `SETTINGS` でクライアントに伝えます。これより大きい `HEADERS` フレームは読み込まず、431 で応答します |
| `send_buffer` | 1 KiB〜1 MiB | ストリームごとに、送信を待つ応答のバイト数 |
| `idle_timeout_ms` | 1 ms〜3600 s | クライアントから何も届かないまま接続を保つ時間。これを過ぎると、プロキシは接続を閉じます |
| `max_unvalidated_handshakes` | 0〜65535 | 送信元のアドレスを確かめていないクライアントとのハンドシェイクを、リスナーが同時に持てる数。これを使い切ったときは、新しいクライアントに Retry を送ります（下）。0 なら、新しいクライアントにはいつも Retry を送ります |
| `alt_svc_max_age_ms` | 1 s〜30 日、秒の倍数 | 応答の `Alt-Svc` ヘッダーを見たクライアントが、リスナーのポートで HTTP/3 を試し続けてよい時間（`Alt-Svc` ヘッダーの `ma`。ここではミリ秒で書きます） |

- 1 本の接続が保持できる量にも、`http2` と同じ上限があります。
  - `connection_window + max_streams × (send_buffer + 32 KiB)` は、16 MiB までです（`http3 windows and buffers can hold more than 16 MiB`）。
  - さらに、ストリームごとに `max_header_list` と `upstream_max_head_bytes` を加えても、16 MiB までです（`http3 streams with their fields and a response chunk can hold more than 16 MiB`）。
- この量は、`http2` と同じく `max_buffered_bytes` には入りません。
  接続ごとにこれだけ持てるので、全体では `max_conns` 倍になります。
  たとえば、上の例の値では 1 本あたり約 12.3 MiB で、256 本なら約 3 GiB になる可能性があります。
  これらの値は `max_conns` と合わせて決めてください。
- このほかに、次の 2 つの関係を検証し、どちらかが成り立たない設定は受け付けません。
  - `max_header_list` は、`4 × max_head_bytes` 以下です（`http3 max_header_list is above four times max_head_bytes`）。
  - すべてのリスナーの `max_unvalidated_handshakes` の合計は、`max_conns` より小さい必要があります（`http3 max_unvalidated_handshakes of the listeners add up to max_conns or more`）。
    送信元を確かめたクライアントと TCP の接続のために、`max_conns` の枠が少なくとも 1 つ残ります。
- `proxy_protocol` のあるリスナーには、`http3` を書けません。
  PROXY protocol は UDP を通らないためです（`a listener with proxy_protocol has tls http3`）。
- UDP と TLS は次のとおりです。
  - UDP のソケットは、リスナーと同じアドレスとポートを使います。
    リスナーどうしの決まり（上）は、UDP のアドレスにも、そのまま当てはまります。
    ファイアウォールと、プロキシの前にあるロードバランサーで、この UDP のポートを通してください（[ビルドと配置](../build/binary-deployment.ja.md) の「必要な環境」）。
  - 受け付ける QUIC のバージョンは、1 だけです。
    `min_version` が `"1.2"` でも、QUIC は TLS 1.3 だけを使います。ALPN は `h3` です。
    0-RTT（early data）は受け付けません。
  - 証明書は、TCP と同じように、サーバー名で選びます。合うホストの無いハンドシェイクは失敗します。
    `Host` が証明書のホストに入っていないリクエストには、TCP と同じように 421 で応答します。
    SIGUSR2 は、QUIC のハンドシェイクで使う証明書も入れ替えます。
- 接続とハンドシェイクは次のとおりです。
  - QUIC の接続は、TCP の接続と同じように、`max_conns` の枠を 1 つ使います。
    枠が残っていないとき、TCP の接続は待ちます。
    QUIC の接続の試みは待たせずに拒否し（CONNECTION_REFUSED）、`tukuyomi_quic_refusals_total` に数えます。
  - 最初のパケットに、プロキシが発行したトークンが無いクライアントは、送信元のアドレスをプロキシが確かめていないクライアントです。
    このようなクライアントは、ハンドシェイクの間、`max_unvalidated_handshakes` の枠を 1 つ使います。
    枠が残っていなければ、そのクライアントに Retry を送ります。
    クライアントは、Retry に入っているトークンを付けてやり直す必要があります。これで、クライアントが送信元のアドレスでパケットを受け取れることを確かめます。
    `max_unvalidated_handshakes` が 0 なら、新しいクライアントにはいつも Retry を送り、新しい接続のたびに往復が 1 回増えます。Retry は `tukuyomi_quic_retries_total` に数えます。
  - Retry と拒否は、ログに書きません。UDP のパケットの送信元のアドレスは偽装できるためです。
    失敗したハンドシェイクは、ログに書きます（下の表）。
    最初のパケットで失敗が分かり、クライアントのアドレスも確かめていないときは、ログに書かず、数えるだけです。たとえば、どの証明書にも無いサーバー名のときです。
- `Alt-Svc`: `http3` のある TLS のリスナーの応答は、TCP（HTTP/1.1 と HTTP/2）でも QUIC でも、`Alt-Svc` ヘッダーをちょうど 1 つ持ちます。
  値は `h3=":<port>"; ma=<seconds>` です（例: `h3=":443"; ma=86400`）。
  `<port>` はリスナーのポート、`<seconds>` は `alt_svc_max_age_ms` を秒にした値です。
  アップストリームの `Alt-Svc` ヘッダーと、ルートの `response_headers` で設定した `Alt-Svc` ヘッダーは、置き換えます。
  `http3` の無いリスナーは、アップストリームの `Alt-Svc` ヘッダーをそのまま通します。
  - `Alt-Svc` ヘッダーが付かない応答は、次の 2 つです。
    - HTTP/1.1 の接続の最初のリクエストで、ヘッダー部を拒否したときの応答（下の「ヘッダー部の検証」）
    - リクエストがプロキシの処理に届く前に、プロキシの HTTP/2 の実装が拒否したストリームへの応答（`max_header_list` を超えるヘッダーブロックや、`max_streams` を超えるストリームなど）
  - それ以外の応答には、ステータスコードにかかわらず付きます。421 や `HEAD` への応答にも付きます。
  - `Alt-Svc` ヘッダーのポートは、リスナーのポートです。
    クライアントがリスナーへ別のポートで届く構成（NAT や、ポートを付け替えるロードバランサー）では、HTTP/3 を使えません。
  - HTTP/3 の案内をやめるときは、先に `alt_svc_max_age_ms` を短くしてリロードします。
    前の `alt_svc_max_age_ms` と同じ時間がたってから、`http3` を外します。
    クライアントは最後に `Alt-Svc` ヘッダーを見てから、`ma` 秒の間 HTTP/3 を試し続けることがあるためです。
    `alt_svc_max_age_ms` に 0 は書けません。案内をやめるには、この手順にします。
- リクエストは次のとおりです。
  - リクエストのヘッダーフィールドは、HTTP/2 と同じように、HTTP/1.1 のヘッダー部の形に書き直し、下の「ヘッダー部の検証」の決まりで検証します。
    拒否するときは、そのストリームにだけ応答します。
    `max_header_list` より長い `HEADERS` フレームは、読み込まずに 431 で応答します。
    `head_read_ms` の間に `HEADERS` フレームがそろわないリクエストには、408 で応答します。
    フィールドが不正なリクエストは 400 です。
    フレームやヘッダーの圧縮（QPACK）にエラーがあれば、接続を閉じます。
  - アップストリームへは、いつも HTTP/1.1 で送ります。
    `priority` フィールドはそのままアップストリームへ渡します。
    プロキシが知らない種類のフレーム（優先度の更新を含みます）は、読み込んで捨てます。
  - `content-length` で宣言した長さより後ろに DATA フレームが来たときと、`content-length: 0` の後ろにペイロードのある DATA フレームが来たときは、400（`malformed body`）で応答します。
    `content-length: 0` を付けたまま、ストリームを終えず何も送らないリクエストには、`body_read_ms` が過ぎると 408（`body not received in time`）で応答します。
  - `content-length` が無く、ストリームの終わりが `HEADERS` フレームと一緒にプロキシへ届かなかったリクエストは、ボディのあるリクエストとして扱います。
    HTTP/2 で `HEADERS` フレームに END_STREAM が付かなかったときと同じです。
    ボディが空だったときは、アップストリームへ送るリクエストに `GET` でも `Content-Length: 0` が付くことがあります。
  - プロキシは、`SETTINGS`（`SETTINGS_ENABLE_CONNECT_PROTOCOL`、RFC 9220）で、拡張 CONNECT を受け付けることを、いつもクライアントに伝えます。
    HTTP/3 の接続では、クライアントは WebSocket を拡張 CONNECT で開けます。
    これに設定キーはありません。
    WebSocket を通すかどうかはルートが決めます（下の「ストリーミング応答と WebSocket（`stream`）」）。
    `:protocol` を受け付けるのは `CONNECT` のときだけです。
    拡張 CONNECT でない `CONNECT` は、400 で拒否します。
    0-RTT、データグラム、WebTransport は受け付けず、サーバープッシュもしません。
- 接続が続く時間は次のとおりです。
  - `keepalive_requests`・`keepalive_time_ms`・`keepalive_timeout_ms`・`conn_total_ms` は、QUIC の接続にも、TCP の接続と同じように当てはまります。
    `keepalive_requests` と `keepalive_time_ms` は目安です。クライアントが上限に達したストリームと同時に開いたストリームにも、応答します。
    `HEADERS` フレームが届く前に終わったストリームも、`keepalive_requests` に数えます。厳密な上限は `max_streams` です。
    `keepalive_requests` は、ブラウザーが並列に送るリクエストの数より十分に大きくしてください。
    値が小さいと、閉じかけの接続に届いた並列のリクエストの一部が、ブラウザーの側で失敗することがあります。
  - `head_read_ms` は、QUIC のハンドシェイクが終わるまでの時間で、`accept` から数えます。
    処理中のリクエストが無く、これまでに `HEADERS` フレームまで届いたリクエストも無い接続は、`accept` からこの時間が過ぎると閉じます。
    リクエストのストリームは、プロキシがそのストリームを受け取ってから、この時間の間に `HEADERS` フレームを送る必要があります。
    リクエストが来た後は、最後のリクエストが終わってから `keepalive_timeout_ms` が過ぎた時点で、処理中のリクエストが無い接続を閉じます。
  - `idle_timeout_ms` が `keepalive_timeout_ms` より短いときは、`idle_timeout_ms` で待機中の接続を閉じます。
    そうでないときは、`keepalive_timeout_ms` で閉じます。
    どちらで閉じたかは、`connection` のログの `reason`（`quic idle timeout` か `quic closed by the proxy`）で分かります。
  - プロキシは PING のパケットを送りません。
    クライアントが `idle_timeout_ms` の間何も送らない接続は、終了します。
    アップストリームの応答に `idle_timeout_ms` より長くかかり、その間クライアントが何も送らないと、リクエストは応答が無いまま終わります。
    `idle_timeout_ms` は、最も遅い応答より長くしてください。
    WebSocket のトンネルでも、どちらの向きにも `idle_timeout_ms` の間何も流れなければ、接続は終了します。同じ接続のほかのリクエストも終わります。
    ルートの `idle_ms`（最長 24 時間）は、`idle_timeout_ms`（最長 3600 秒）より長くできます。
    そのようなルートでは、`idle_timeout_ms` より短い間隔で、WebSocket にメッセージ（たとえば ping）を流してください。
  - クライアントは、応答の各部分（`HEADERS` フレームと、ボディの各断片）を、`response_idle_ms`（ルートに `stream` があれば、その `idle_ms`）以内に受け取る必要があります。
    受け取らないと、プロキシは接続を閉じます（`closed while the response was sent`）。
    応答を最後まで書き終えた後は、クライアントがそれを全部受け取るまで、最長で `response_idle_ms` の間、そのリクエストを処理中として数えます。この時間が過ぎると、処理中として数えるのをやめます。
    WebSocket のトンネルでは、クライアントへの書き込みが `response_idle_ms` の間進まなければ、そのトンネルだけが終わります（`tunnel` のログの `end` は `idle`）。
    接続は閉じません。
  - `stream` を持つルートの応答は、HTTP/1.1 や HTTP/2 と同じく、その接続の最後の応答になります。
    WebSocket のトンネルの 200 は、最後の応答になりません（下の「ストリーミング応答と WebSocket（`stream`）」）。
  - プロキシは、次のときに接続を閉じます。
    - リロードで設定が入れ替わったとき
    - 停止のとき
    - TCP の接続が `max_conns` の枠を待っていて、この接続に処理中のリクエストが無いとき
    - `keepalive_requests`・`keepalive_time_ms`・`keepalive_timeout_ms` に達したとき
    - `stream` を持つルートの応答が始まるとき
  - 接続の閉じ方は次のとおりです。
    - 処理中のリクエストが無い接続は、`GOAWAY` を送らずに、すぐに閉じます。
      接続を閉じた瞬間にクライアントが送ったリクエストが処理されたかどうかは、クライアントには分かりません。
    - 処理中のリクエストがある接続には、`GOAWAY` を 1 回だけ送ります。
      処理中のリクエストには応答し、クライアントがそれらの応答を受け取ってから、接続を閉じます（応答ごとに、書き終えてから最長 `response_idle_ms` 待ちます）。
      `GOAWAY` の後にクライアントが開いたストリームは、読み込まずに拒否します（`H3_REQUEST_REJECTED`）。クライアントはそのリクエストを別の接続で送り直せます。
      停止のときは、長くても `stop_wait_ms` まで待ちます。
- ログは次のとおりです。
  - リクエストの `request` のログは、`proto` が `h3` になります。
  - QUIC の接続が終わるときは、`connection` のログを 1 行出します。
    `streams` は、`HEADERS` フレームまで届いたリクエストのストリームの数です。`HEADERS` フレームが大きすぎて 431 で応答したストリームと、フレームが時間内に届かず 408 で応答したストリームも数えます。
    `HEADERS` フレームが届く前にクライアントが終えたストリームとリセットしたストリームは、数えません。
  - `connection` のログの `reason` は次のどれかです（下の「ほかのログ」も参照してください）。

| ログの `reason` | 場合 |
|---|---|
| `quic handshake failed` | ハンドシェイクに失敗した（どの証明書にも無いサーバー名など）。`tukuyomi_quic_handshake_failures_total` に数えます |
| `quic handshake not finished in time` | `accept` から `head_read_ms` の間に、ハンドシェイクが終わらなかった。`tukuyomi_quic_handshake_failures_total` に数えます |
| `quic closed by the client` | クライアントが接続を閉じた |
| `quic idle timeout` | `idle_timeout_ms` の間、クライアントから何も届かなかった |
| `quic closed by the proxy` | プロキシが接続を閉じた（上）。または、接続が使っているリスナーの UDP のソケットが閉じた |
| `quic connection error` | QUIC の層のエラー |
| `h3 protocol error` | HTTP/3 のフレーム、QPACK、ストリームのエラーで、プロキシが接続を閉じた |
| `connection time limit` | `conn_total_ms` が過ぎた |
| `closed while the response was sent` | クライアントが応答のどれかの部分を `response_idle_ms` の間に受け取らなかった |

- `http3` を書く前に、管理プロセス、プロキシ、ログ送信プロセスを同じリリースにそろえてください。
  以前のビルドは、`http3` を未知の設定キーとみなして、設定ファイルを受け付けません（`configuration has an unknown key`。下の「バージョンの更新」）。
- 制限: QUIC はプロキシのプロセスの中で処理します。
  QUIC を扱うコードが内部のロックを持ったまま panic すると、TCP の接続を含むプロキシのプロセス全体が止まることがあります。
  その場合は、`quic: a task panicked` の行も出ないことがあります。
  ユニットに `Restart=on-failure` があれば、systemd がプロキシを再起動します（[ビルドと配置](../build/binary-deployment.ja.md) の「systemd」）。

`redirect` は `{"https_port"}`（1〜65535）です。

- リダイレクト先は `https://<host>:<https_port><target>` で、`<target>` は受信したままです。
  `https_port` が 443 なら、ポートは書きません。
  `Host` に書かれたポートは使いません。
- リダイレクトするのは、`Host` がどれかの TLS のリスナーにある証明書のホストに入っていて、ルート（またはデフォルトのアップストリーム）がリクエストに一致するときだけです。
- `Host` が IP リテラルのとき、読めないとき、上の条件に当てはまらないときは、404 になります。
- ボディは読み込みません。
- 全体の `access` と `rate_limit`、ホストごとの設定に拒否されたクライアントには、リダイレクトも 404 も返さずに 403 か 429 で応答します（下の「アクセス制御とレート制限」）。
  この判定は、ACME のチャレンジの後、リダイレクトの前に行います。
  管理画面のルート（`admin.route`）のホストは、これらの判定をせずにリダイレクトします。
- ACME のチャレンジのリクエストには、リダイレクトより先に応答します（下の「ACME」）。

#### PROXY protocol（`proxy_protocol`）

`proxy_protocol` は `{"trusted_cidrs"}` です。
TCP のロードバランサー（AWS の Network Load Balancer など）が接続を送る先のリスナーに使います。
ロードバランサーは、作る接続ごとの先頭に PROXY protocol のヘッダーを書きます。
プロキシは、そのヘッダーの送信元のアドレスをクライアントのアドレスにします（下の「クライアントのアドレス」）。

```json
{"address": "10.0.1.10:443", "tls": {..}, "proxy_protocol": {"trusted_cidrs": ["10.0.0.0/20"]}}
```

最初に、次の点に注意してください。

- `trusted_cidrs` に入るホストは、どれでも好きなアドレスをクライアントとして名乗れます。
  プロキシは、ヘッダーの送信元のアドレスの中身を確認しません（未指定のアドレスやマルチキャストのアドレスも受け付けます）。
  クライアントのアドレスは、`access`、`rate_limit`、ログ、アップストリームへ送る `X-Forwarded-For` に使います。
  書くのはロードバランサーのネットワークだけにして、それより広くしないでください。
- ロードバランサーが、プロキシへの接続の送信元にクライアントのアドレスをそのまま使う設定だと、`trusted_cidrs` でロードバランサーとクライアントを見分けられません。
  AWS の Network Load Balancer では、インスタンス型のターゲットで client IP preservation が既定で on です。
  これを off にして、プロキシから見た相手がロードバランサーになるようにします。
  TCP と TLS のターゲットグループでは、on と off を切り替えられます。
- `/0`（`0.0.0.0/0` と `::/0`）のネットワークは受け付けません。これは書き間違いを防ぐだけの検査です。
  合わせてすべてのアドレスになる 2 つのネットワーク（`0.0.0.0/1` と `128.0.0.0/1` など）は受け付けますが、`/0` と同じ広さです。

| 設定キー | 範囲 | 意味 |
|---|---|---|
| `trusted_cidrs` | 1〜256 個 | ロードバランサーの接続が来るネットワーク。1 つずつ `trusted_proxies` と同じ形（ホスト部が 0 の `address/prefix`）で書きます。必ず書き、空の一覧は受け付けません |

リスナーは次のように動きます。

- ヘッダーは必須です。プロキシは、ヘッダーがあるかどうかを推測しません。
  信頼する相手の接続でも、先頭がヘッダーでなければ閉じます。
  このリスナーに届いた平文の HTTP のリクエストや TLS のハンドシェイクも、閉じます。
- `trusted_cidrs` に入らない相手の接続は、何も読まずに閉じます。相手が何を送っても、応答しません。
- バージョン 1（`PROXY TCP4 ...` か `PROXY TCP6 ...` の 1 行のテキスト）と、バージョン 2（バイナリ）を受け付けます。
  - TCP の IPv4 と IPv6 では、ヘッダーの送信元のアドレスとポートがクライアントです。ヘッダーの宛先は使いません。
    IPv4-mapped の IPv6 アドレスは、IPv4 のアドレスとして扱います。
  - バージョン 2 のコマンド LOCAL（ヘルスチェックなど、ロードバランサー自身が作った接続）、コマンド PROXY でファミリーが UNSPEC（アドレスなし）のもの、バージョン 1 の `PROXY UNKNOWN` は、アドレスを持たないので、接続してきた相手をクライアントとします。
  - コマンドが PROXY で、ファミリーが UDP か Unix ソケットのヘッダーは、閉じます。
    バージョンが 1 と 2 以外のものと、コマンドが LOCAL と PROXY 以外のものも、閉じます。
    コマンドが LOCAL のヘッダーは、ファミリーが何でも受け付けます。
  - バージョン 2 のアドレスの後ろにある TLV は、読み込んで使いません。
    チェックサム（タイプ `0x03`）も確認しません。
  - バージョン 2 のヘッダーは 4096 バイトまで、バージョン 1 のヘッダーは CRLF を含めて 107 バイトまでです。
    それより長いヘッダーと、形式が正確でないヘッダーは閉じます（バージョン 1 は、語の間の空白がちょうど 1 つで、数に先頭の 0 や符号が無く、アドレスにゾーンが無いものです）。
- プロキシが読むのはヘッダーだけで、その後ろは読みません。
  後ろは、クライアントの HTTP か TLS のハンドシェイクです。
  ヘッダーは 1 つだけ読みます。2 つ目のヘッダーは、クライアントの入力として扱います。
  HTTP では 400 になり、TLS ではハンドシェイクに失敗します。
- ヘッダーは、最初のヘッダー部の時間（`head_read_ms`）の中で読みます。時間は `accept` から数えます。
  ヘッダーに使った時間の分だけ、TLS のハンドシェイクと最初のヘッダー部が使える時間は短くなります。
- ヘッダーのために閉じた接続には、`connection` のログが 1 行出ます。
  `client` は接続してきた相手のアドレスです。ヘッダーの中身はログに書きません。
  この接続は `tukuyomi_proxy_protocol_refusals_total` にも数えます（下の「メトリクス（`/metrics`）」）。
  ログの `reason` は次のとおりです。

| ログの `reason` | メトリクスの `reason` | 場合 |
|---|---|---|
| `proxy protocol from an untrusted address` | `untrusted` | 相手が `trusted_cidrs` に入らない |
| `proxy protocol header is malformed` | `invalid` | 相手が最初に送ったものが、受け付けるヘッダーでない |
| `proxy protocol header not finished in time` | `timeout` | 時間内にヘッダーがそろわなかった |
| `connection closed before the proxy protocol header` | `closed` | ヘッダーがそろう前に、相手が接続を閉じた、または接続が失敗した |

- ロードバランサーのヘルスチェックが、ヘッダー（LOCAL、またはファミリーが UNSPEC の PROXY）だけを送って接続を閉じたときは、ヘッダーを断りません。
  ヘッダーは受け付けますが、その後ろに何も来ないためです。
  平文のリスナーでは、`reason` が `closed before the head was complete` の `connection` のログが 1 行出ます。
  `tls` のあるリスナーでは、`reason` が `tls handshake failed` の `connection` のログが 1 行出て、`tukuyomi_tls_handshake_failures_total` に数えます。
  どちらも `tukuyomi_proxy_protocol_refusals_total` には数えません。
  ヘルスチェックの間隔ごとに起きるので、数もログも間隔ごとに増えます。
- リクエストのログに、ロードバランサーのアドレスは残りません。
- `proxy_protocol` を持てるのは、`proxy.listeners` のリスナーだけです。
  監視用のリスナー（`status`）と管理プロセスのリスナーは、ヘッダーを読みません。
- `proxy_protocol` のあるリスナーには、`tls` の `http3` を書けません。PROXY protocol は UDP を通らないためです（上の `http3`）。
- AWS の Network Load Balancer のヘルスチェックのヘッダーが、LOCAL なのか、ファミリーが UNSPEC の PROXY なのかは、確認していません。
  AWS が文書にしておらず、実際のロードバランサーでは試していないためです。プロキシは、どちらも受け付けます。
- 設定のリロード（SIGHUP）で `proxy_protocol` を変えると、切り替えた後に受け付けた接続から効きます（上の「SIGHUP（設定のリロード）」）。
  ヘッダーが必須なので、プロキシの設定を変えてからロードバランサーの設定を変えるまでの間は、ロードバランサーの接続が閉じられます。
  この間をなくすには、新しいポートに `proxy_protocol` のあるリスナーを追加し、ロードバランサーの向き先を新しいポートに変えてから、古いリスナーを外します。
- `proxy_protocol` のある通常のリスナーとリダイレクトのリスナーでは、ACME のチャレンジで認証局が張る接続も、ロードバランサーを通って届く必要があります。
  ヘッダーの無い接続と、信頼しない相手の接続は閉じます（下の「ACME」）。

### `forward`

```text
{"resolve_timeout_ms", "upstreams": {"<name>": {..}}, "routes": [..], "default_upstream"}
```

`managed` のある設定ファイルでは、`forward` は `{"resolve_timeout_ms"}` だけです。
`upstreams`・`routes`・`default_upstream` を書くと受け付けません（`forward has upstreams, routes or default_upstream while the configuration has managed`）。
アップストリーム、ルート、デフォルトのアップストリームは、managed 設定のバージョンに同じ形で書きます（下の「managed 設定」）。

| 設定キー | 範囲 | 意味 |
|---|---|---|
| `resolve_timeout_ms` | 1 ms〜3600 s | アップストリームのサーバーの名前解決を終える時間。起動のときと、SIGHUP と制御ソケットの `reload` によるリロードのときに使います。制御ソケットの `reload` の依頼と、管理プロセスの反映が、応答を待つ時間にも効きます（下の「制御ソケット」と「managed 設定」の「反映」） |
| `upstreams` | 1〜64 個 | アップストリームの名前（1〜64 文字の英字・数字・`-`・`_`）から `{"servers", "tls"?, "engine"?, "balance"?, "hash_policy"?, "hash_key"?, "health"?, "sticky"?}` への対応 |
| `routes` | 0〜1024 個 | リクエストの `Host` とパスから、アップストリームを選ぶルート |
| `default_upstream` | アップストリームの名前か空の文字列 | どのルートにも一致しないリクエストのアップストリーム。空なら、そうしたリクエストは 404 になります |

サーバーは `{"address", "weight", "max_fails", "fail_timeout_ms", "backup"}` です。すべての設定キーを書きます。
1 つのアップストリームに、1〜64 個書けます。

| 設定キー | 範囲 | 意味 |
|---|---|---|
| `address` | IP リテラルとポート、または名前とポート（`name:port`） | 名前は小文字の英字・数字・`-`・`_`・`.` で、253 バイトまでです。各ラベルは 1〜63 バイトで、最後のラベルは英字で始まります。ポートは 1〜65535 で、先頭に 0 を付けません。IP リテラルには、未指定アドレス（`0.0.0.0`、`::`）、マルチキャストアドレス、リスナーのアドレス（リスナーが未指定アドレスなら、そのポートのループバック）は書けません。プロキシのルートから管理プロセスへ到達できるようにするため、管理プロセスのリスナー（`admin.listen`）は書けます。`managed` のある設定のバージョンには書けません（管理画面へは `admin.route` で入ります） |
| `weight` | 1〜100 | 重み。動作中に、運用者が重みを上書きできます（下の「制御ソケット」） |
| `max_fails` | 0〜100 | `fail_timeout_ms` の間にこの回数失敗したら、サーバーを `fail_timeout_ms` の間除外します。0 なら数えません |
| `fail_timeout_ms` | 1 ms〜3600 s | 上の失敗を数える時間と、除外する時間 |
| `backup` | true、false | ほかのどのサーバーも使えないときだけ使います |

- 名前を名前解決するのは、起動のときと、SIGHUP と制御ソケットの `reload` によるリロードのときです。
  その間は名前解決をやり直しません。SIGUSR1 でもやり直しません。
  - 名前のアドレスが変わったら（コンテナの名前など）、SIGHUP でリロードします。
  - 名前解決で得たアドレスはどれもアップストリームのサーバーになり、書いたサーバーと同じ設定の値を持ちます。
    名前解決した後のアップストリームのサーバーは、64 個までです。
  - 名前が解決できないとき、アドレスが無いとき、未指定・マルチキャスト・リスナーのアドレスを指すとき、時間内に名前解決を終えられないときは、起動しません。
    SIGHUP のリロードでは、その設定を拒否します。
- リクエストのサーバーは、まだ試していない使えるサーバーの中から選びます。
  最初の試行では、アップストリームに `sticky` があり（下）、リクエストのクッキーが指すサーバーを選べるなら、そのサーバーです。
  そうでなければ、アップストリームの `balance` に従って選びます（下）。
  `balance` が無ければ、重みに合わせて順にサーバーを選びます（smooth weighted round robin）。
- アップストリームのサーバーが 1 つだけなら、除外しません（drain はできます。下）。
  サーバーを使えるのは、drain しておらず、アップストリームのヘルスチェックで異常と判定されておらず（下の `health`）、除外してもいないときです。
  アップストリームのどのサーバーも使えないときは、何も試さずに 502 で応答します。
- アップストリームのサーバーが 1 つだけでも、`max_fails` が 1 以上なら失敗は数えます。
  リロードで 2 つ目を追加すると、それまでに数えた失敗で、1 つ目がすぐに除外されることがあります。`fail_timeout_ms` が過ぎれば、また使います。
- 設定をリロードしても（SIGHUP、制御ソケットの `reload`、バージョンの反映。同じバージョンでも）、除外しているサーバーは除外を続けます。
  ただし、前と同じサーバーで、`max_fails`・`fail_timeout_ms`・`tls` が前と同じときです。
  `fail_timeout_ms` が過ぎるか、プロキシを再起動すると、またそのサーバーを使います。条件は、上の「SIGHUP（設定のリロード）」を参照してください。
- 動作中のプロキシで、運用者がサーバーを drain したり、重みを上書きしたり、失敗の数を消したりできます。
  制御ソケットの `drain`・`weight`・`clear` の依頼（下の「制御ソケット」）で行い、管理画面と管理 API の操作では、管理プロセスがこの依頼を送ります。
  - drain したサーバーには、新しいリクエストを送りません。
    `backup` のサーバーにも、アップストリームのたった 1 つのサーバーにも効きます。
    使えるサーバーが無ければ、502 で応答します。
    drain した `backup` のサーバーは使いません。drain していない `backup` のサーバーは、`backup` でないサーバーが全部 drain されていても、使います。
    drain しても、そのサーバーが数えている失敗は変わりません。
    処理中のリクエストと、WebSocket のトンネル、再利用を待っている接続は切りません（待っている接続は、時間が尽きると閉じます）。
  - 重みの上書き（1〜100）は、すべての `balance`（`round_robin`、`least_conn`、`hash`）で、設定ファイルの `weight` の代わりに使います。
    重みの上書きを設定する、変える、外すと、そのアップストリームの重みつきの順番は最初から数え直します。
    `hash` では、サーバーが受け持つキーの割合が重みに従うので、重みの上書きを設定したり外したりすると、一部のキーが別のサーバーへ移ります。
    重みの上書きを外すと、そのときの設定ファイルの `weight` に戻ります。
  - 失敗の数を消すと、そのサーバーが除外のために数えているもの（失敗の数、数える窓、除外している時刻）を空にします。
    除外していたサーバーは、すぐにまた選ばれ、もう一度除外されるには `max_fails` 回の新しい失敗が要ります。
    ヘルスチェックで異常と判定しているサーバーは、これでは選ばれるようになりません。`passes` 回続けてヘルスチェックに成功すると、また選ばれます（下の `health`）。
    drain と重みの上書きには触れません。
  - これらの操作は、指したアップストリームのそのサーバー 1 台だけに効きます。
    ほかのアップストリームにある同じアドレスのサーバーは別のサーバーで、drain も重みの上書きも失敗の数も別々です（失敗も、アップストリームごとに数えます）。
    ホストを使わないようにするときは、そのホストをサーバーに持つアップストリームのそれぞれで drain してください。
  - これらはプロキシが動いている間だけ持ちます。
    リロードをまたいで残り（上の「SIGHUP（設定のリロード）」）、プロキシを再起動すると消えます。
  - `managed` の無い設定で、設定のアップストリームを通して管理画面へつないでいるとき（[管理リファレンス](admin-reference.ja.md) の「外部からの利用」）、そのアップストリームの最後のサーバーを drain すると、プロキシ経由では管理画面へつながらなくなります。
    戻すには、プロキシを再起動する（drain は再起動で消えます）か、`admin.listen` の管理プロセスへ直接つなぐか、制御ソケットで `drain` の依頼を送ります。
- サーバーごとの、使えるかどうか、drain しているかどうか、重みの上書き、除外の残りの時間、数えた失敗の数、処理中のリクエストの数、ヘルスチェックの結果は、制御ソケットの `upstreams`・`servers` の依頼（下の「制御ソケット」）と、`tukuyomi_upstream_server_` で始まるメトリクス（下の「メトリクス（`/metrics`）」）で見られます。
- 次のときは、サーバーの失敗として数えます。
  - 接続を拒否された・切断された、到達できない、`upstream_connect_ms` 以内に接続できない（TLS のハンドシェイクの失敗も含みます）
  - リクエストを送信できない、`upstream_header_ms` 以内に応答のヘッダー部が来ない、ヘッダー部の途中で切断された
- 読み取れない応答、大きすぎる応答、アップストリームが返したステータスコードは、サーバーの失敗にしません。
- 再利用を待っていた接続でリクエストを送信できなかったときは、サーバーの失敗に数えません。
  待っている間にサーバーが接続を閉じただけかもしれないためです。
  2 回送っても問題の無いメソッドは、同じサーバーへの新しい接続で、1 回だけ送り直します。
  ほかのメソッドは送り直さず、502 で応答します。
- 失敗の後に次のサーバーへ回すのは、次の 2 つのときだけです。
  - 接続が作れなかった（何も送っていません）
  - 2 回送っても問題の無いメソッド（GET、HEAD、OPTIONS、PUT、DELETE、TRACE）
- ボディを流すリクエストは、接続が作れなかったときのほかは、送り直しません。
- 次のときは、サーバーの失敗にせず、ほかのサーバーへも回しません。
  - リクエストの時間（`request_total_ms`）が尽きて切断された段階（遅いクライアントのせいで、サーバーが除外されないようにするためです）
  - プロキシ自身が接続を作れないとき（ファイルディスクリプターやポートが尽きたなど。503 で応答します）

アップストリームの `tls` は `{"ca_file", "server_name"?}` です。

- アップストリームのすべてのサーバーへ、TLS で接続します。
  サーバーの証明書は必ず検証し、検証を外す設定はありません。
- `ca_file` は、信頼するルート証明書を持つ PEM のファイルです。
  パスは絶対パスで、3840 バイトまでです。
  ファイルは 1 MiB までで、証明書を 1〜100 枚持ちます。
  読み込むのは起動のときと SIGHUP のリロードのときで、SIGUSR2 では読み込みません。
- `server_name` は小文字の名前で、TLS で使える形でなければなりません。
  `server_name` があるときは、サーバーをその名前で検証します。無いときは、サーバーに書いた名前で検証します。
  IP リテラルで書いたサーバーは、そのアドレスで検証します。
- アップストリームへの接続は TLS 1.2 と 1.3 で、ALPN は `http/1.1` だけです。アップストリームへは HTTP/2 を使いません。
  クライアント証明書は送りません。

アップストリームの `engine` は、そのアップストリームへのリクエストを検査するエンジンの名前です。

- `coraza` か `modsecurity`（小文字）です。
  省略すると、`kernel.default_engine` のエンジンで検査します。`kernel.default_engine` を書いていなければ、`coraza` で検査します。
  `null` は書けません。
- これ以外の名前は、`an upstream engine is not coraza or modsecurity` で受け付けません。
  設定の `kernel.engines` に検査プロセスが無いときは、`modsecurity` も `kernel.engines has no inspector for the engine of an upstream` で受け付けません。
- 同じアドレスのサーバーを持つアップストリームは、どれも同じエンジンにします（下の「値どうしの関係」と「検査エンジンの選択」）。
- 変更後のエンジンが稼働していれば、設定のリロードで変更できます（上の「SIGHUP（設定のリロード）」）。

アップストリームの `balance` は、リクエストのサーバーの選び方です。
`hash_policy` と `hash_key` は、`hash` のキーを何から作るかを決めます。

| 設定キー | 意味 |
|---|---|
| `balance` | `round_robin`、`least_conn`、`hash` のどれか（小文字）。省略すると `round_robin` です。`null` は書けません |
| `hash_policy` | `client_ip`、`header`、`cookie` のどれかです。`balance` が `hash` のときは必ず書き、そうでなければ書けません |
| `hash_key` | ヘッダーかクッキーの名前です。HTTP のトークンの文字（英数字と、`-` などの記号）で 1〜64 文字です。ヘッダーの名前には `_` を使えませんが、クッキーの名前には使えます。`hash_policy` が `header` か `cookie` のときは必ず書き、そうでなければ書けません。ヘッダーの名前は英字の大小を区別せず、クッキーの名前は区別します |

- `round_robin` は、上のとおり、重みに合わせて順にサーバーを選びます。
- `least_conn` は、重みに対して処理中のリクエストの数がいちばん少ないサーバーを選びます。
  サーバーの処理中のリクエストの数を、そのサーバーの重みで割った値で比べます（重みの上書きがあれば、その重みです）。
  - その値が同じサーバーが複数あるときは、重みに合わせて順に選びます。どのサーバーにも処理中のリクエストが無いときも、最初のサーバーだけでなく、順に使います。
  - リクエストは、サーバーを選んだときから、応答のボディが終わるまで、そのサーバーで処理中として数えます。
    ボディの無い応答（`HEAD` への応答や 204 など）は、ヘッダー部で終わります。
    ボディが終わる前に応答が捨てられたとき（クライアントが切断したときなど）は、そのときに数えるのをやめます。
    応答のヘッダー部が届く前に失敗したリクエストは、すぐに数えるのをやめます。次のサーバーへ回したときは、そのサーバーで処理中として数えます。
    WebSocket は、トンネルが終わるまで数えます。
    再利用を待っているだけの接続は、数えません。
  - この数は、設定をリロードしても引き継ぎます（上の「SIGHUP（設定のリロード）」）。
- `hash` は、リクエストから作ったキーでサーバーを選びます。同じキーは、同じサーバーへ行きます。
  - キーは、次のものから作ります。
    - `client_ip`: クライアントのアドレス（下の「クライアントのアドレス」）。IPv6 のアドレスは先頭の 64 ビットを使うので、同じ /64 のネットワークのアドレスは、どれも同じキーになります。
    - `header`: その名前の最初のフィールドの値。クライアントが送ったとおりに読みます（ルートの書き換えの前です）。名前に `_` を使えないのは、名前に `_` を含むヘッダーを検査も転送もしないためです（下の「ヘッダー部の検証」）。
    - `cookie`: その名前のクッキーの値。リクエストのすべての `Cookie` フィールド（HTTP/1.1 はすべての行、HTTP/2 と HTTP/3 はすべてのフィールド）から探し、前後の空白は除きます。同じ名前が複数あれば、最初のものを使います。
  - キーが無いとき（そのフィールドやクッキーが無いとき）、キーが空のとき、キーが 1024 バイトを超えるときは、`round_robin` と同じく、重みでサーバーを選びます。
  - サーバーごとに、キーとそのサーバーから点数を出し、点数がいちばん良いサーバーを選びます（rendezvous hash）。
    重みが大きいサーバーは、キーの割合も大きくなります。
    サーバーを見分けるのは、アドレスとポートと、同じアドレスのサーバーの中での位置です。アップストリームの名前や、ファイルでの位置は使いません。
  - キーの行き先のサーバーを使えないとき（除外しているとき、drain しているとき、異常と判定されているときなど）は、次に点数が良いサーバーへ行きます。
    動くのは、そのサーバーに行っていたキーだけで、そのサーバーをまた使えるようになると戻ります。
    `backup` のサーバーを選ぶのは、ほかのどのサーバーも使えないときだけです。
  - 点数は浮動小数点数で計算します。
    同じビルドなら、プロキシを再起動しても、同じキーは同じサーバーへ行きます。
    ビルドや CPU が違うと、最後の 1 ビットの丸めが違うことがあります。そのときは、点数の上位 2 つがほとんど同じキーだけ、別のサーバーへ行くことがあります。
    ビルドが違っても同じサーバーへ行くことは、約束しません。
  - `header` と `cookie` では、クライアントがキーの値を選ぶことで、リクエストを特定のサーバーへ向けられます。
    プロキシはこれを制限しません。
- `balance`（と、下の `sticky` のクッキー）で選ぶのは、リクエストの最初の試行だけです。
  失敗の後に次のサーバーへ回すとき（上）は、まだ試していないサーバーから、キーやクッキー、処理中のリクエストの数でなく重みで選びます。
- 使えない値は、次のどれかで受け付けません。
  複数の設定キーが誤っているときは、`balance`、`hash_policy`、`hash_key` の順で、最初のものを知らせます。
  - `an upstream balance is not round_robin, least_conn or hash`
  - `an upstream with balance hash has no hash_policy`
  - `an upstream hash_policy is not client_ip, header or cookie`
  - `an upstream has a hash_policy without balance hash`
  - `an upstream has a hash_key without balance hash`
  - `an upstream hash_policy header or cookie has no hash_key`
  - `an upstream hash_policy client_ip has a hash_key`
  - `an upstream hash_key is not a name of 1 to 64 token characters`
  - `an upstream hash_key header name has an underscore`
- `balance`・`hash_policy`・`hash_key` を知らない前のビルドは、これを書いた設定ファイルやバージョンを、未知の設定キーがあるものとして受け付けません。
  ビルドを前に戻すときは、先にこの 3 つを外してください。
  ログ送信プロセスも設定ファイルを読みます。
  設定ファイルにこの 3 つを書く前に、ログ送信プロセスをプロキシと同じビルドにしてください（下の「ログ送信プロセスの起動」）。

アップストリームの `health` は、各サーバーに対して行うヘルスチェックの設定です。プロキシの動作中、転送するリクエストとは別に行います。
`health` が無いアップストリームは、ヘルスチェックをしません。

| 設定キー | 意味 |
|---|---|
| `path` | ヘルスチェックのパス。ルートの `path` と同じ書き方で（`/` で始まる 1〜255 バイト）、`?` は書けません。必ず書きます |
| `host` | ヘルスチェックの `Host`。ルートの `host` と同じ書き方の、小文字の名前と、あればポートです。ワイルドカードは使えません。省略したときは下を参照してください |
| `interval_ms` | 1000 ms〜3600 s。サーバー 1 台の次のヘルスチェックは、前のヘルスチェックを始めてからこの時間後にします（下）。省略すると 5000 |
| `timeout_ms` | 1 ms〜3600 s で、`interval_ms` 以下。ヘルスチェックを始めてから、応答のヘッダー部を読み終えるまでにかけてよい時間。省略すると 2000（`interval_ms` が 2000 より短いときは `interval_ms`） |
| `fails` | 1〜100。この回数続けてヘルスチェックに失敗したサーバーを、異常と判定します。省略すると 1 |
| `passes` | 1〜100。この回数続けてヘルスチェックに成功した異常のサーバーを、正常に戻します。省略すると 1 |
| `status` | `[from, to]`。成功とみなすステータスで、`from` から `to` まで（両端を含む）です。どちらも 100〜599 で、`from` は `to` 以下です。省略すると `[200, 399]` |

- ヘルスチェックの送り方: プロキシはサーバーへ新しい接続を作り（アップストリームに `tls` があれば TLS で、リクエストと同じ検証をします）、`Host` と `Connection: close` だけを付けた `GET <path> HTTP/1.1` を、本文なしで送ります（`User-Agent` も付けません）。
  読むのは応答のヘッダー部までで、ボディは読まず、接続を閉じます。再利用を待つ接続は使わず、その接続を残しもしません。
  リダイレクトは追いません。リダイレクトのステータスも、ほかのステータスと同じように判定します（既定の範囲なら成功です）。
  ヘルスチェックのリクエストは検査しません。クライアントのリクエストではないので、サーバーの処理中のリクエストの数には入れず、サーバーを除外する失敗にも `tukuyomi_upstream_failures_total` にも加えません。
- 時間: 接続、TLS のハンドシェイク、送信、ヘッダー部の待ちのすべてを、ヘルスチェックを始めてから `timeout_ms` 以内に終えなければなりません。
  同時に行うヘルスチェックは、プロキシ全体で 32 本、1 つのアップストリームで 8 本までです（どちらも設定ではありません）。順番を待ったヘルスチェックは遅れて始まり、時間は始めたときから数えます。
  次のヘルスチェックは、前のヘルスチェックを始めてから `interval_ms` 後にするので、遅れて始まったヘルスチェックは、その後のヘルスチェックも後ろにずらします。順番を待つヘルスチェックが多いときや、プロキシが忙しいときは、1 台のサーバーのヘルスチェックの間隔が `interval_ms` より長くなります。
  `timeout_ms` が `interval_ms` 以下なので、1 台のサーバーに対するヘルスチェックは、同時には 1 つだけです。
  各サーバーの最初のヘルスチェックは、プロキシが待ち受けを始めてから 0〜`interval_ms` の間に行います。
  その時刻は、アップストリームの名前と、サーバーのアドレス・ポート・同じアドレスの中での位置で決まります。全部のサーバーを同時にヘルスチェックしないためです。待ち受けを始める前は、ヘルスチェックをしません。
- 負荷: ヘルスチェックは、そのたびに新しい接続を作ります。
  `tls` のあるアップストリームでは、そのたびに TLS のハンドシェイクもするので、平文のアップストリームのヘルスチェックより CPU を多く使います。
  ヘルスチェックが使う CPU は、サーバーの台数を `interval_ms` で割った値に比例して増えます。この CPU は、リクエストの受け付けと転送に使うものと同じです。
  サーバーが多いときや `tls` のあるときは、`interval_ms` を長くしてください。
- `host` を省略したときの `Host`: `tls` のあるアップストリームでは、そのサーバーを検証する名前です（`server_name`、無ければサーバーを書いた名前、IP アドレスで書いたときはそのアドレス。IPv6 のアドレスは `[ ]` で囲みます）。ポートは付けません。
  `tls` が無いアップストリームでは、サーバーのアドレスとポートを `ip:port`（IPv6 は `[ip]:port`）で送ります。
  サーバーを書いた名前は、名前解決の後は残らないので、`Host` でサイトを見分けるサーバーには `host` が要ります。
- 成功と失敗: 応答のステータスが `status` の中なら成功です。
  200 未満のステータスのうち、ヘルスチェックが受け取れるのは 101 だけです。100 と 102〜199 の応答は読み飛ばし、そのあとの応答のステータスで判定するので、`status` を `[100, 199]` にすると、成功するのは 101 のときだけです。
  次のどれかのときは失敗です。
  - `connect`: サーバーに届かない、または TLS のハンドシェイクに失敗した
  - `send`: リクエストを送れない、またはサーバーが接続を受けたあと、何も答えずに閉じた・リセットした
  - `head`: 応答のヘッダー部が来ない、または途中で切れた
  - `invalid`: ヘッダー部が正しくない
  - `timeout`: `timeout_ms` を過ぎた
  - `status`: ステータスが `status` の外
- プロキシ自身の都合でヘルスチェックできなかったとき（接続を作るためのファイルディスクリプターやポートが尽きたなど）は、成功とも失敗とも数えません。何も変えず、最後の結果もそのままです。数えると、すべてのサーバーが一度に異常になるためです。
- 正常と異常: まだヘルスチェックしていないサーバーは正常です。プロキシを起動してから最初のヘルスチェックまでも正常です。
  `fails` 回続けて失敗すると異常になり、`passes` 回続けて成功すると正常に戻ります。
  決めるのはヘルスチェックだけです。リクエストが成功しても、異常のサーバーは正常になりません。リクエストが失敗しても、異常にはなりません（除外のために数えます。上）。失敗の数を消しても、ヘルスチェックで分かったことは変わりません。
  判定が変わっても、ログの行は出しません。判定は、制御ソケットの `servers` の依頼の `health`（下）と、`tukuyomi_upstream_server_unhealthy` で見ます。
- 異常のサーバーは、drain と同じく、新しいリクエストに選びません。`backup` のサーバーにも、アップストリームのたった 1 つのサーバーにも効きます（使えるサーバーが無ければ、502 で応答します）。
  処理中のリクエスト、WebSocket のトンネル、再利用を待っている接続は切りません。
  運用者が drain しているサーバーもヘルスチェックします。drain を戻したときに、新しい判定になっているようにするためです。
  `/readyz` は、ヘルスチェックの結果に左右されません。
- 同じサーバーをアップストリームに 2 回書いたとき、また複数のアップストリームに同じアドレスのサーバーがあるときは、書いた場所ごとにヘルスチェックします。判定も場所ごとに別で、そのサーバーには書いた数だけヘルスチェックが届きます。
- ヘルスチェックが送るのは `Host`（と `Connection: close`）だけです。認証が要るサーバーは 401 を返すので、`status` に 401 を含めないと異常になります。たとえば `[200, 401]` と書くと、401 も正常とみなします。
  `managed` の無い設定で、管理画面へつなぐアップストリーム（[管理リファレンス](admin-reference.ja.md) の「外部からの利用」）に `health` を書くと、ヘルスチェックは管理プロセスの待ち受け（`admin.listen`）にも届きます。
- 使えない値は、次のどれかの文を出して拒否します。
  複数の設定キーが誤っているときは、`path`、`host`、`interval_ms`、`timeout_ms`、`fails`、`passes`、`status` の順で、最初のものを知らせます。
  `null`、型の違う値、表に無い設定キーは、ほかの設定キーと同じように拒否しますが、次の文は出しません。
  - `an upstream health has no path`
  - `an upstream health path is malformed`
  - `an upstream health host is malformed`
  - `an upstream health interval_ms is out of range`
  - `an upstream health timeout_ms is out of range`
  - `an upstream health timeout_ms is above its interval_ms`
  - `an upstream health fails is out of range`
  - `an upstream health passes is out of range`
  - `an upstream health status is not a range of 100 to 599`
- `health` を知らない前のビルドは、これを書いた設定ファイルやバージョンを、未知の設定キーがあるものとして受け付けません。
  ビルドを前に戻すときは、先に `health` を外してください。
  ログ送信プロセスも設定ファイルを読むので、設定ファイルに `health` を書く前に、ログ送信プロセスをプロキシと同じビルドにしてください（下の「ログ送信プロセスの起動」）。
- サーバーごとの状態は、制御ソケットの `servers` の依頼の `health`（下）、管理画面、`/metrics` の `tukuyomi_upstream_server_unhealthy` で見られます。

アップストリームの `sticky` は、前に答えたサーバーへクライアントを戻すクッキーです。
`sticky` が無いアップストリームは、クッキーを設定しません。
`"sticky": {}` は、すべて既定の `sticky` です。
どの `balance` とも組み合わせられます。

| 設定キー | 意味 |
|---|---|
| `cookie` | クッキーの名前。HTTP のトークンの文字（英数字と、`-` などの記号）で 1〜64 文字です。省略すると、アップストリームの名前から作ります（下） |
| `ttl_ms` | クッキーが有効な時間。1000 ms〜2592000000 ms（30 日）で、秒の単位（1000 の倍数）です。省略すると 86400000（1 日） |
| `path` | クッキーの `Path`。`/` で始まり、見える ASCII の文字で 256 文字までです。`;` と `,` は使えません。省略すると `/` |
| `domain` | クッキーの `Domain`。ルートの `host` と同じ書き方の小文字の名前で、ワイルドカードとポートは書けません。省略すると `Domain` を付けず、ブラウザーはクッキーを設定したホストにだけ送ります |
| `same_site` | `lax`、`strict`、`none`（小文字）。省略すると `lax` |
| `http_only` | `true` か `false`。省略すると `true` |

- `cookie` を省略したときの名前は、`tky_lb_` の後に、アップストリームの名前を次のように直したものを付けて、64 文字までに切ったものです。
  アップストリームの名前の英字は小文字にし、英数字以外は `_` にして、末尾の `_` を除きます。
  たとえば `api-v1` というアップストリームなら `tky_lb_api_v1` です。
- `__Host-` や `__Secure-` で始まる名前は使わないでください。
  ブラウザーは、このような名前のクッキーを、`Secure` があるとき（`__Host-` はさらに `Path=/` で `Domain` が無いとき）しか保存しないので、平文のリスナーでは捨てます。
  `__Host-` は、`domain` を書いたときや `path` が `/` でないときも捨てます。
- クッキーの値は `v1.<identity>.<expiry>.<signature>` です。サーバーの場所は分からず、クライアントは作ることも変えることもできません。
  - identity（識別子）は、アップストリームの名前と、サーバーのアドレス・ポート・同じアドレスの中での位置（上の `hash` と同じ）から、鍵つきのハッシュ（HMAC-SHA256）で作る値の先頭 16 バイトを、base64url にしたものです。
    サーバーの場所は分からず、別のアップストリームのクッキーは合いません。
    ファイルの中のサーバーの順や、名前解決の順が変わっても、サーバーの識別子は変わりません。
    アップストリームの名前を変えると、そのサーバーの識別子が変わり、クライアントが持つクッキーは合わなくなります。
  - expiry（期限）は、期限の時刻を UNIX 時間（1970 年 1 月 1 日 0 時 UTC からの秒数）で表した値です。ホストの時計と比べます。期限の秒になったクッキーは、期限が切れています。
    時計を戻すと、プロキシを再起動するまでの間、クッキーが長く使えます。
  - signature（署名）は、クッキーの名前、形式のバージョン、識別子、期限の HMAC-SHA256 を base64url にしたものです。クッキーのほかの部分を使う前に、比べる時間が値によって変わらない方法で検証します。
    鍵は、プロキシが起動するときに作る 32 バイトの乱数です。作れなければ、プロキシは起動しません。
    リロード（SIGHUP、制御ソケットの `reload`、バージョンの反映）では鍵を変えないので、同じサーバーについては、クライアントのクッキーはリロードの後も使えます。
    再起動すると鍵が新しくなり、前のクッキーは使われず、次の応答で新しいクッキーを設定します。
    鍵はプロキシのプロセスごとに作るので、ほかのプロキシが付けたクッキーも合いません。
    ロードバランサーの後ろにプロキシを 2 台以上並べると、クッキーは台をまたいで使えず、リクエストを受けた台が、クッキーが無いものとして自分のクッキーを付け直します。
    クライアントがサーバーに留まるのは、ロードバランサーがそのクライアントをいつも同じ台に送るときだけです。
- 名前の合うクッキーを付けたリクエストは、そのクッキーが指すサーバーを選べるなら、まずそのサーバーへ送ります。
  選べるとは、drain しておらず、除外しておらず、異常と判定しておらず、`backup` のサーバーなら `backup` でないサーバーが選べないときのことです。
  選べなければ、`balance` に従って選びます。
  失敗の後に次のサーバーへ回すときは、これまでどおり重みで選びます（上）。
  - 次のどれかに当たるクッキーは、合わないクッキーとして、クッキーが無いのと同じように扱います。
    128 バイトを超えるもの、上の形でないもの、形式のバージョンが `v1` でないもの、別のクッキー名や別の起動で作ったもの、期限が切れたもの、アップストリームに無いサーバーを指すものです。
    リクエストに同じ名前のクッキーが複数あれば、最初の 1 つだけを読みます。
  - クッキーのサーバーを選べず、別のサーバーへ回ったクライアントは、答えたサーバーを指すクッキーを受け取り、そのサーバーに留まります。最初のサーバーがまた選べるようになっても、戻りません。
- アップストリームのサーバーの応答に、答えたサーバーを指す `Set-Cookie` を付けるのは、リクエストのクッキーがそのままでは役に立たないときだけです。
  - リクエストに合うクッキーが無かったとき、または、クッキーが答えたサーバーと別のサーバーを指しているとき（失敗の後に回したときは、回した先のサーバーが答えたサーバーです）。
  - クッキーの残りが `ttl_ms` の半分より短いとき、または、期限が今から `ttl_ms` より先にあるとき（`ttl_ms` を短くしたとき）。このときは、今から `ttl_ms` の時間で付け直します。
- 上のどちらにも当たらないとき（クッキーが答えたサーバーを指していて、残りの期間も十分なとき）は、`Set-Cookie` を付けません。
  上の条件は、`HEAD` への応答、304、WebSocket のハンドシェイクへの 101 でも同じです。条件に当たるときだけ付けます。
  プロキシ自身が作る応答（404、502、503、拒否した応答など）には付けません。
  ルートによる応答の書き換えを済ませた後に付けるので、ルートの書き換えで消えることはありません。
- `sticky` のあるアップストリームでは、サーバーの応答の `Set-Cookie` のうち、`sticky` のクッキーと同じ名前のものは、プロキシがクッキーを設定するかどうかにかかわらず、どの応答からも取り除きます（名前は最初の `=` の前の部分で、大文字と小文字を区別します）。
  同じ名前のクッキーが 2 つ設定されないようにし、サーバーがクライアントの行き先を選べないようにするためです。
  ほかの `Set-Cookie` は、そのまま渡します。
  クッキーは、クライアントが送ったままの `Cookie` として、リクエストのほかのクッキーと一緒にサーバーへも届きます。
- 付ける属性は `Path`、`Max-Age`（`ttl_ms` を秒にしたもの）、`HttpOnly`（`http_only` が `true` のとき）、`SameSite`、`Domain`（書いたとき）、`Secure` です。`Expires` は付けません。
  - `Secure` は、リクエストを受けたリスナーが TLS を終えるとき（`tls` のあるリスナー）に付け、平文のリスナーでは付けません。設定キーはありません。
    プロキシの前段（ロードバランサーなど）が TLS を終えるときは、プロキシにとって平文のリスナーなので、`Secure` は付きません。
  - `SameSite=None` のクッキーは、`Secure` が無いと、ブラウザーが保存しないので、`same_site` が `none` のアップストリームでは、平文のリスナーでクッキーを設定しません（サーバーの応答の、`sticky` のクッキーと同じ名前の `Set-Cookie` は、それでも取り除きます）。
  - `path`・`domain`・`same_site`・`http_only` を変えると、次にクッキーを設定するとき（残りが半分より短くなったときや、答えるサーバーが変わったとき）から、新しい属性になります。
    `path` か `domain` を変えると、ブラウザーは前の属性のクッキーを期限まで持ち続け、同じ名前のクッキーを 2 つ送ってくることがあります。
    読むのは最初の 1 つだけです。合わなければ、クッキーが無いときと同じようにサーバーを選び、新しいクッキーを設定します。
- クライアントは、クッキーを持たずに、行きたいサーバーのクッキーを得られます。クッキー無しでリクエストを繰り返すと、答えるサーバーが変わっていき（たとえば `round_robin` では順に変わります）、行きたいサーバーが答えたときに、そのサーバーを指すクッキーを受け取れるためです。自分でクッキーを作ることはできません。
- クッキーを読んだことや設定したことは、ログに行を出しません。リクエストのログにも、クッキーがあったかどうかは入りません。
- 同じ名前のクッキーを使うアップストリームは、2 つ以上作れません（`cookie` に書いた名前も、アップストリームの名前から作った名前も同じです。`api-v1` と `api_v1` は、同じ名前になります）。
  同じホストのルートが、同じ名前のクッキーを使う 2 つのアップストリームへ向かうと、それぞれが相手のクッキーを合わないものとして付け直すので、クライアントがどちらのサーバーにも留まれないためです。
- 使えない値は、次のどれかの文を出して拒否します。
  複数の設定キーが誤っているときは、`cookie`、`ttl_ms`、`path`、`domain`、`same_site` の順で、最初のものを知らせます。
  `null`、型の違う値、表に無い設定キーは、ほかの設定キーと同じように拒否しますが、次の文は出しません。
  - `an upstream sticky cookie is not a name of 1 to 64 token characters`
  - `an upstream sticky ttl_ms is not whole seconds from 1 s to 30 days`
  - `an upstream sticky path is malformed`
  - `an upstream sticky domain is malformed`
  - `an upstream sticky same_site is not lax, strict or none`
  - `two upstream groups have the same sticky cookie`
- `sticky` を知らない前のビルドは、これを書いた設定ファイルやバージョンを、未知の設定キーがあるものとして受け付けません。
  ビルドを前に戻すときは、先に `sticky` を外してください。
  ログ送信プロセスも設定ファイルを読むので、設定ファイルに `sticky` を書く前に、ログ送信プロセスをプロキシと同じビルドにしてください（下の「ログ送信プロセスの起動」）。

アップストリームのリクエストの一部だけを新しいバージョンのサーバーへ送ること（カナリアリリース）には、専用の設定キーはありません。

- 現在のバージョンのサーバーがあるアップストリームの `servers` に、新しいバージョンのサーバーを、ほかのサーバーより小さい `weight` で書き、設定を反映します。
- 新しいサーバーに送る割合は、そのサーバーの重みを、今選べるサーバーの重みの合計で割った値です。
  重みの上書きがあれば、`weight` の代わりにその値を使います。`backup` のサーバーは、`backup` でないサーバーが選べないときだけ数えます。
  重み 19 の現在のサーバーと、重み 1 の新しいサーバーなら、新しいサーバーには、20 リクエストのうち 1 つほど（5%）が行きます。
  現在のサーバーを drain しているとき、異常と判定しているとき、除外しているときは、新しいサーバーの割合はもっと大きくなります。
- 割合がどれだけ重みに従うかは、`balance` で変わります。
  - `round_robin`（`balance` が無いときも同じ）は、重みに合わせて順にサーバーを選びます。
  - `hash` は、重みに比例した割合のキーを、サーバーが受け持ちます。これはキーの割合で、リクエストの割合ではありません。同じキーのリクエストは、1 つのサーバーへ行きます。
  - `least_conn` は、重みに対して処理中のリクエストがいちばん少ないサーバーを選ぶので、重みだけでは割合が決まらず、各サーバーで処理中のリクエストの数にも左右されます。
- 同じクライアントを同じサーバーへ送るには、`hash` か `sticky` を使います。
  - `hash` では、選べるサーバーが変わらない間、キーは同じサーバーへ行きます。
    新しいサーバーを選べないときは、そのキーがほかのサーバーへ行き、また選べるようになると戻ります。
    失敗の後に次のサーバーへ回すリクエストは、キーではなく重みで選びます（上）。
    新しいサーバーの重みを上げると、キーは新しいサーバーへだけ移り、新しいサーバーがすでに持つキーはそのままです。サーバーの点数（上の `hash`）が、ほかのサーバーの重みに左右されないためです。
  - `sticky` では、合うクッキーを付けたリクエストは、そのクッキーが指すサーバーを選べる間、重みに関係なくそのサーバーへ行きます。重みが決めるのは、そのようなクッキーを持たないクライアントの行き先だけで、重みを変えても、クッキーを持つクライアントは移りません。
- 動作中に割合を変えるには、新しいサーバーの重みを上書きします（下の「制御ソケット」）。
  上書きは、リロードをまたいで残り、設定の `weight` を変えても、外すかプロキシを再起動するまで効き続けます。
  新しいサーバーへの送信をやめるには、drain します。重みは 1 未満にできないためです。
  新しいサーバーを設定から外すリロードは、そのサーバーの drain と重みの上書きを捨てます。
- 新しいサーバーの失敗も数え、ほかのサーバーと同じように、`fail_timeout_ms` の間に `max_fails` 回失敗すると除外します（`max_fails` が 0 なら除外しません）。
  アップストリームのヘルスチェックは新しいサーバーにも行い、異常と判定したサーバーは選びません。
  追加したサーバーは、最初のヘルスチェックまでは正常なので、それまでにリクエストを受けることがあります。
- 新しいサーバーが返したステータスコード（たとえば 500）は、サーバーの失敗にしないので（上）、新しいサーバーがエラーを返しても、そのサーバーを除外しません。
  リクエストのログには、リクエストごとに `upstream`・`server`・`status` があります（下の「ログ」の「リクエストのログ（`request`）」）。`server` ごとに行を数えると、新しいサーバーの様子が分かります。
- 新しいサーバーは同じアップストリームにあり、アップストリームの `engine` は 1 つです。そのエンジンの世代（モードと検査除外のルートを含みます）が、どのサーバーへ行くリクエストも同じように検査します。

ルートは `{"host"?, "path"?, "path_regex"?, "priority"?, "upstream", "access"?, "rewrite"?, "stream"?, "max_body"?, "records"?}` です。

| 設定キー | 意味 |
|---|---|
| `host` | 小文字の名前と、任意で `:port`（`*.` とポートを含めて 253 バイトまで）。ポートを書けばそのポートだけに一致し、書かなければどのポートにも一致します。`*.` で始めると、名前の前の 1 つ以上のラベルに一致します |
| `path` | `/` で始まる 1〜255 バイトのパス。`/` で終わるパスはそれで始まるパスのすべてに一致し、そうでなければ、そのパスだけに一致します。使えるバイトは英数字と `-._~!$&'()*+,=:@/%` で、`%` の後は 16 進数 2 桁です。読み方が複数ある形（下の「`access` を使うときの注意」）は書けません |
| `path_regex` | パスの正規表現。`path` の代わりに書きます（両方は書けません）。空白と制御文字を除く ASCII の文字（`0x21`〜`0x7e`）で 1〜255 バイトです。`path_regex` を持てるルートは 32 個までです（下の「パスの正規表現と `priority`」） |
| `priority` | -1000〜1000 の整数。省略すると 0 です。一致するルートのうち、数が小さいものを選びます。ホストの次、パスの前に比べます（下の「パスの正規表現と `priority`」） |
| `upstream` | アップストリームの名前 |
| `access` | `{"deny_cidrs"?, "allow_cidrs"?, "deny_countries"?, "allow_countries"?}`。ネットワークは一覧ごとに 256 個まで、国も一覧ごとに 256 個までです（下の「アクセス制御とレート制限」の `access`） |
| `rewrite` | アップストリームへ送るリクエストと、返す応答の書き換え（下） |
| `stream` | `{"idle_ms", "total_ms", "websocket"}`。3 つとも書きます（下の「ストリーミング応答と WebSocket」） |
| `max_body` | そのルートのボディの上限。`proxy.max_body` 以下で、下げることしかできません。0 なら、ボディを受け付けません |
| `records` | そのルートのリクエストに対するログの残し方。`best_effort`、`required`、`security` のどれかです。省略すると、`records.keep` に従います（下の「ログ」の「ログの残し方」） |

- ルートは、受信したバイトのまま、リクエストの `Host` とリクエストターゲットの最初の `?` までを比較します。
  - デコードや整形はせず、パスの英字の大小は区別します。
  - ホストの英字の大小は区別せず、名前の末尾の `.` は 1 つ削除します。
- 同じ `host` と `path`（または同じ `host` と `path_regex`）のルートは、`priority` が違っても 2 つ書けません。
  `path` と `path_regex` が同じ文字列でも、別のルートです。
- 読み方が複数あるパスのリクエストターゲット（下の「`access` を使うときの注意」に挙げた形）は、`path` や `path_regex` を持つルートには一致しません。
  ホストだけのルートか、デフォルトのアップストリームへ回ります。
- 一致するルートが複数あるときは、最も具体的なものを使います。
  - 先にホストで決めます。
    名前がワイルドカードより先、長いワイルドカードが短いものより先、ポートのあるルートが無いものより先、ホストのあるルートが無いものより先です。
  - 次に `priority` で決めます。
    数が小さいほうが先です。
  - 最後にパスで決めます。
    そのパスだけのルートが `path_regex` のルートより先、`path_regex` のルートがプレフィックスより先、長いプレフィックスが短いものより先、パスのあるルートが無いものより先です。
  - ここまでがすべて同じ `path_regex` のルートが 2 つあるときは、先に書いたほうを使います。
- デフォルトのアップストリームには `access`・`rewrite`・`stream`・`max_body`・`records` がありません。
  そこへ回るリクエストのログは `records.keep` に従います。
- ルートを選ぶ前には、管理画面のルート、全体の `access`・`rate_limit` とホストごとの設定、TLS の接続の `Host` の検証があります（下の「アクセス制御とレート制限」の「リクエストの検証の順序」）。
- ルートを選んだ後は、ボディを読み込む前と検査の前に、次のように応答します。
  - どのルートにも一致せず、デフォルトのアップストリームも無い: 404
  - `access` に拒否されたクライアント: 403
  - `Content-Length` が、ルートの `max_body` を超える: 413
- `access` は、クライアントのアドレス（下の「クライアントのアドレス」）と国で、次のように拒否します。
  - アドレスが `deny_cidrs` に入るか、国が `deny_countries` に入れば、拒否します。
  - `allow_cidrs` が空でなければ、そこに入らないクライアントを拒否します。
  - `allow_countries` が空でなければ、国がそこに入らないクライアントも拒否します。
  - `allow_cidrs` と `allow_countries` を両方書けば、両方に入るクライアントだけが通ります。
  - 国は全体の `geo` のデータベースで判定するため、国の指定を書くには `geo` が必要です（下の「アクセス制御とレート制限」の `geo`）。

パスの正規表現と `priority`:

- `path_regex` は、Rust の `regex` クレートの構文の正規表現です。
  `path` と同じく、受信したバイトのまま、リクエストターゲットの最初の `?` までと照合します。デコードや整形はしません。
- 式は、設定を読むときに、完全な DFA（1 バイトにつき 1 回引く表）に組み立てます。
  組み立てた DFA が大きくなりすぎる式は、そのときに受け付けません（大きさの上限は下に書きます）。
  そのため、照合の時間は式によらず、パスの長さに比例します。どんな式でも、どんなパスでも、照合が遅くなることはありません。
- パスのどこかに一致すれば、一致したことになります。
  パスの先頭と末尾を指したいときは、`^` と `$` を書いてください。
  `$` は、式の最後をパスの末尾に合わせます。`^/api$` は `/api` に一致し、`/api/` には一致しません。両方に一致させるときは、`^/api/?$` と書きます。
- 英字の大小は区別します。
  式の先頭に `(?i)` を書くと、ASCII の英字の大小を区別しません。クレートのほかのフラグも書けます。
- Unicode は使わず、パスをバイトとして照合します。
  `\w`・`\d`・`\s`・`\b` は ASCII だけに一致します。
  Unicode を有効にするフラグ（`(?u)` の形すべて）と、Unicode のクラス（`\p{L}`、`\P{L}`）は、プロキシでもログ送信プロセスでも受け付けません。
  空白や制御文字、ASCII でないバイトに一致させるときは、`\xNN` と書きます。
- 構文は、Go の RE2 など、ほかの正規表現の構文と細かい点で違います。
  先読みと後方参照は書けません。構文は `regex` クレートのドキュメントを見てください。
- `path_regex` が 1〜255 バイトでないもの、使えない文字があるもの、正規表現として正しくないものは、それぞれ `a route path regex is not 1 to 255 bytes`、`a route path regex has a character that is not allowed`、`a route path regex is not a valid regular expression` で受け付けません。
- NFA が 64 KiB を超える式と、DFA かその組み立ての作業が 256 KiB を超える式は、`a route path regex is too large` で受け付けません。
  次の形の式は大きくなりやすく、受け付けられないことがあります。
  - 大きい数の繰り返し（`[^/]{1,255}\.php` は受け付けません）
  - 入れ子の繰り返し
  - 終わりのない繰り返しの後で、パスの末尾の何バイトかを区別する式（`[ab]*a[ab]{13}c`）
  先頭に `^` を付け、繰り返しの数が小さい式（`^/api/v[0-9]+/(users|orders|items)/[0-9]{1,12}(/[a-z_]{1,32})?$` など）は、上限よりずっと小さく収まります。
  受け付けられなかった式は、先頭に `^` を付けて、繰り返しの数を小さくしてください。
- `path_regex` を持てるルートは 32 個までです（`routes has more than 32 entries with a path regex`）。
  リクエストは、`path_regex` を持ち、`host` が一致するルートのすべてと照合するので、ルートを選ぶ時間は、そのルートの数とパスの長さに応じて長くなります。
  DFA の組み立ては、設定を読むとき（起動、リロード、管理プロセスのバージョンの確認と反映）に時間がかかります。上限に近い式や、受け付けられない式が 32 個あると、1 秒ほどです。
- `path_regex` を持つルートには、`access`（`a route with a path regex has an access list`。誰も拒否しない `access` は、書かないのと同じで、書けます）も、`rewrite.path`（`a rewrite path is set on a route with a path regex`）も書けません。
  `rewrite` のほかの項目は書けます。
- `path` と `path_regex` を両方書いたルートは、`a route has both a path and a path regex` で受け付けません。
  -1000〜1000 の外の `priority` は、`a route priority is not -1000 to 1000` で受け付けません。
- `priority` は、ホストの次に比べます。
  `host` を持たないルートは、`priority` がどれだけ小さくても、`host` を持つルートからリクエストを奪いません。
- `path_regex` と `priority` を知らない前のビルドは、これを書いた設定ファイルやバージョンを、未知の設定キーがあるものとして受け付けません。
  ビルドを前に戻すときは、先にこの 2 つを外してください。
  ログ送信プロセスも設定ファイルを読みます。
  設定ファイルにこの 2 つを書く前に、ログ送信プロセスをプロキシと同じビルドにしてください（下の「ログ送信プロセスの起動」）。

`access` を使うときの注意:

- ルートは受信したバイトで選びますが、アップストリームのアプリケーションは別の綴りを同じパスと読むことがあります（`/priv%61te/x` を `/private/x` と読むなど）。
  どれかのルートが `access` を持つ間は、取り違えられうるルートのすべてで、リクエストが `access` に通る必要があります。
  国の指定だけを持つ `access` も、`access` として数えます。次の決まりでも同じです。
- どれかのルートが `access` を持つ間は、`Host` が一致するルート（ホストを持たないルートを含みます）のどれかの `access` から外れるクライアントでは、次のリクエストを 403 にします。
  - パス（`?` より前）が複数の読み方を持つリクエストターゲット。
    `\`、`;`、`//`、`.` か `..` のセグメント、`%2e`・`%2f`・`%5c`・`%00`・`%25`（大小どちらも）を含むもの、エスケープを置き換えると別のエスケープになるもの（`%2%65` など）
  - 読めない `Host`（すべてのルートが対象になります）
- `access` を持つルートのパスは、正規の形で書きます。
  エスケープは大文字で書き、そのまま書けるバイトはエスケープにしません。
- どれかのルートが `access` を持つなら、どのルートの `host` にもポートは書けません。
- 取り違えられうるルートを調べるときは、リクエストのパスの末尾に `/` を付けた形は調べますが、末尾の `/` を除いた形は調べません。
  完全一致のルート `/admin` の制限は、`/admin/` には効きません。
  アップストリームがこの 2 つを同じように扱うなら、両方を書いてください。
- パスの英字の大小は区別するため、大小を区別しないアップストリームでは、制限は書いた綴りにだけ効きます。
- 取り違えられうるルートは、上の順位で選ばれるルートと、`path_regex` と `priority` が無いものとして、ホストとパスだけで選ばれるルートです。
  そのため、次のようになります。
  - `path_regex` を持つルートへ回るリクエストも、`path_regex` と `priority` が無ければ選ばれたルートの `access` に通る必要があります。
    `access` を持つプレフィックスの内側に、誰でも使えるルートを `path_regex` で作ることはできません。
    たとえば、`{"path": "/admin/", "access": {"allow_cidrs": ["192.0.2.0/24"], ...}}` と `{"path_regex": "^/admin/status$", ...}` を書くと、`/admin/status` のリクエストは 2 つ目のルートへ回りますが、`192.0.2.0/24` の外のクライアントは拒否されます。
    誰でも使えるようにするには、`/admin/` の外のパスにしてください。
  - 広いルート（`/` など）が `access` を持ち、その内側のルート（`/public/` など）より小さい `priority` を持つと、`/public/x` のリクエストは先に選ばれる広いルートへ回ります。
    リクエストには、両方のルートの `access` が効きます。
  - 受信したパスで選ばれたルートがそのパスだけのルートなら、末尾に `/` を付けた形は調べません（上）。
    `priority` や `path_regex` によって別のルートが選ばれたときは、この例外は効きません。
    たとえば、`/admin`（完全一致）と `/admin/`（プレフィックス、`access` あり）を書き、より小さい `priority` で、`/admin` に一致して `/admin/` には一致しない `path_regex`（`^/admin$` など）のルートを加えると、`/admin` のリクエストも `/admin/` の `access` に通る必要があります。
    通るかどうかは式しだいで、`^/admin` は `/admin/` にも一致するので、`/admin` のリクエストでは `/admin/` の `access` を調べません。
    この例外が効かないことで、拒否されるリクエストが増えることはあっても、減ることはありません。

`rewrite` は `{"host"?, "path"?, "query"?, "request_headers"?, "response_headers"?}` です。

- `host`: アップストリームへ送る `Host`。
  ルートの `host` と同じ形で、ワイルドカードは書けません。
- `path`: ルートのパスの置き換え。
  `path` を持つルートにだけ書けます。
  ルートのパスが `/` で終わるなら、その後ろのリクエストターゲット（クエリを含みます）をそのまま新しいパスの後ろに付けます。
  新しいパスも `/` で終わります。
  ルートのパスが `/` で終わらなければ、パスを置き換え、クエリは残します。
- `query`: `{"remove"?, "remove_prefixes"?, "set"?, "add"?}`。
  名前の比較では、ASCII の英字の大小を区別しません。
  名前の後ろに `[` が続く項目（`debug[]` など）も、同じ名前として扱います。
- `request_headers`・`response_headers`: `{"remove"?, "set"?, "add"?}`。
  `remove` は名前の一覧、`set` と `add` は `{"name", "value"}` の一覧です。
  `set` は同じ名前のヘッダーをすべて削除して 1 つ入れ、`add` は後ろに追加します。
- クエリ、リクエストヘッダー、レスポンスヘッダーは、それぞれ 32 項目まで書けます。
- リクエストヘッダーでは、次のものは書けません。
  - `_` を含む名前
  - 接続ごとのヘッダー（`Connection`、`Keep-Alive`、`Transfer-Encoding`、`Upgrade` など）
  - クライアントのアドレスを伝えるヘッダー（`X-Forwarded-For`、`X-Forwarded-Proto`、`X-Real-IP`、`Forwarded` など）
  - `Host`、`X-Forwarded-Host`、`X-Request-ID`
  - ボディの長さと型を伝えるヘッダー（`Content-Length`、`Content-Type`、`Content-Encoding`）
- レスポンスヘッダーでは、接続ごとのヘッダー、`Set-Cookie`、`X-Request-ID`、ボディの長さと型と範囲を伝えるヘッダー（`Content-Length`、`Content-Type`、`Content-Encoding`、`Content-Range`）は書けません。
  プロキシが自分で作る応答は書き換えません。
- `response_headers` に `X-WAF-Hit` や `X-WAF-RuleIDs` を書いても効きません（下の「WAF 検出ヘッダー」）。
- 書き換えの順は、リクエストヘッダー、`Host`、リクエストターゲット（パス、次にクエリ）です。
  `X-Forwarded-Host` は、その前にクライアントが送った `Host` から作ります。
- 書き換えはルートを選んで検査した後に 1 回だけ行います。
  WAF のルールと除外、検査除外のルート、`access` は、公開側（書き換えの前）のパスと `Host` で書きます。
  ホストごとの設定も、その中の設定を含めて、書き換えの前の `Host` で選びます。
  2 つの公開側のプレフィックスが同じ内部のパスに書き換えられるときも、片方の公開側のパスに向けたルールは、もう片方には効きません。
- フォームのボディの引数は、`query` の書き換えの対象ではありません。
- 書き換えられないリクエスト（新しいリクエストターゲットが長すぎるなど）はアップストリームへ送らず、サーバーの失敗にもしません。

#### ストリーミング応答と WebSocket（`stream`）

- `total_ms`（1 ms〜24 時間）: 応答のヘッダー部の後、接続を少なくともこの時間は続けます。
  WebSocket のトンネルは、101 から（HTTP/2 と HTTP/3 では 200 から）`total_ms` が過ぎると必ず終了します。
- `idle_ms`（1 ms〜`total_ms`）: アップストリームからの通信が無くてよい時間
- `websocket`: WebSocket のハンドシェイクを通すかどうか
- `stream` を持つルートの応答は、その接続の最後の応答になります（HTTP/2 と HTTP/3 のトンネルの 200 と、101 以外の応答が返った拡張 CONNECT への応答は除きます。下を見てください）。
  接続が終了するのは、もとの終了の時刻（`accept` から `conn_total_ms`）と、応答のヘッダー部から `total_ms` が過ぎた時刻のうち、遅い方です。
  `total_ms` が接続の残りの時間より短くても、応答はそこでは切断されません。
- WebSocket のハンドシェイクの GET は、ほかのリクエストと同じく検査します。検査除外のルートでは検査しません。
  101 の後の WebSocket のフレームは検査せず、中継するだけです。
- ハンドシェイクの前に、トンネルの分の予算（16 KiB）を確保します。
  確保できなければ、何も送らずに 503 で応答します。
- トンネルは次のときに終了します。
  - 両方の向きが終了した
  - アップストリームが `idle_ms` の間何も送らない、またはどちらかへの書き込みが `response_idle_ms` の間進まない（両方の向きが開いている間は、クライアントからの送信が無くてもかまいません）
  - 片方の向きが終了してから `idle_ms` 以内に、もう片方が終了しない（その間にどれだけ動いていても終了します）
  - 101 から（HTTP/2 と HTTP/3 では 200 から）`total_ms` が過ぎた
  - 読み書きが失敗した、アップストリームの接続を引き継げない、101 をクライアントへ送れない
  - 停止で接続が打ち切られた（HTTP/2 と HTTP/3 のトンネルは、動いている間に接続が終わったときも打ち切られます。下を見てください）
- WebSocket を通さないルートへの `Upgrade` のリクエスト（`Upgrade: h2c` も含みます）は、トンネルにしません。
  `Upgrade` を除き、通常のリクエストとして転送して、応答の後に閉じます。
  アップストリームが求められていない 101 を返したら、502 で応答します。
- 拡張 CONNECT でない `CONNECT` は、400 で拒否します。
- HTTP/2 と HTTP/3 の接続では、WebSocket を拡張 CONNECT で開きます（`:method` が `CONNECT`、`:protocol` が `websocket` で、`:scheme`・`:path`・`:authority` がそろったもの）。
  ブラウザーは、ホストへすでに持っている HTTP/2 の接続があるときにこれを使い、ないときは HTTP/1.1 の接続で WebSocket を開きます。
  プロキシが拡張 CONNECT を受け付けることを伝えているため、HTTP/3 の接続でも、対応するクライアントは同じように WebSocket を拡張 CONNECT で開きます。
  プロキシは、これをアップストリームへ送る HTTP/1.1 のハンドシェイクに変えます。
  - 受け付ける `:protocol` は `websocket` だけです（大文字と小文字は区別しません）。
    ほかの `:protocol` の `CONNECT` は、501（`protocol not supported`）で拒否します。`:protocol` が空のときと、トークンでないときは、400 です。
  - ルートが WebSocket を通す（`websocket` が `true`）ときだけ、トンネルにします。
    ルートに `stream` が無い、`websocket` が `false`、または管理プロセスへ向かうときは、400 で拒否します。
    停止が始まった後は、トンネルを始めません。検査するリクエストは、停止の後に来たリクエストが検査で受ける 503 になり、検査しないリクエストは 400 になります。
    HTTP/1.1 のように `Upgrade` を除いて通常のリクエストとして送ることはしません。`CONNECT` に 2xx で答えると、トンネルが開いてしまうためです。
  - 検査には、HTTP/1.1 のハンドシェイクと同じ形の `GET`（`Upgrade: websocket`、`Connection: Upgrade`、クライアントが送ったフィールド）を、`proto` を `HTTP/2.0`（HTTP/3 では `HTTP/3.0`）にして渡します。
    ルールの判定は、HTTP/1.1 のハンドシェイクと同じになります。
    HTTP/2 と HTTP/3 のクライアントは `Sec-WebSocket-Key` も `Sec-WebSocket-Accept` も送らないので、検査はこれらを受け取りません（送ってきても捨てます）。
  - アップストリームには、HTTP/1.1 のハンドシェイクを送ります。
    `Sec-WebSocket-Key` はプロキシが作ります（16 バイトの乱数を base64 にしたもの）。リクエストごとに 1 つで、別のサーバーへ送り直すときも同じ値です。
    101 の `Sec-WebSocket-Accept` は、プロキシが確かめます。1 行だけで、キーと RFC 6455 の GUID をつないだものの SHA-1 を base64 にした値でなければなりません。
    無いとき、2 行以上あるとき、値が違うときは、502 で応答します。
    クライアントが送った `Sec-WebSocket-Version`・`Sec-WebSocket-Protocol`・`Sec-WebSocket-Extensions`・`Origin` は、そのままアップストリームへ渡します。
    アップストリームが選んだプロトコルと拡張が、クライアントの申し出の中にあるかどうかは、確かめません（クライアントが確かめます）。
  - アップストリームの応答が 101 以外の 2xx（200 や 204 など）のときは、502 で拒否します。
    クライアントに 2xx を返すのは、確かめた 101 のときだけです。
    ルールが 200〜299 のステータスでブロックしたときも、その 2xx はクライアントへ返しません。ストリームをリセットし、`request` のログにルールのステータスの行を 1 つ出します。
    2xx でない応答（401 や 403 など）は、ほかのリクエストと同じようにクライアントへ返します。`stream` のあるルートの応答のように、接続を終わらせることもありません。
  - クライアントへは、101 の代わりに 200 を返します。
    `Connection`・`Upgrade`・`Sec-WebSocket-Accept` と長さは付けず、アップストリームの `Sec-WebSocket-Protocol` と `Sec-WebSocket-Extensions` は、そのまま付けます。
    別のサーバーへの送り直し、`drain`、`sticky`、`hash` は HTTP/1.1 と同じです。`sticky` の `Set-Cookie` は 200 に付きます。
    下の「WAF 検出ヘッダー」の条件を満たすと、この 200 にも WAF 検出ヘッダーを付けます。
  - `request` のログは、`method` が `GET`（検査して送った形）、`status` が 200、`proto` が `h2`（HTTP/3 では `h3`）です。
    `tunnel` のログは、HTTP/1.1 と同じです。
  - HTTP/2 では、トンネルはその接続のストリームの 1 つです。
    トンネルのために `GOAWAY` を送ることはしません（ブラウザーは、同じ接続にほかのリクエストも載せます）。
    トンネルが開いている間は、待ちの時間（`keepalive_timeout_ms`、`lingering_timeout_ms`）が過ぎても、接続を閉じません。
    200 を送るときに、接続の終了を `total_ms` まで延ばします。`stream` のあるルートの応答と同じです。
    1 つの接続に開けるトンネルは、`max_streams` 本までです。
    トンネルごとに、アップストリームへの接続を 1 本使い、予算を 16 KiB 使います。トンネルは `max_conns` には数えません。
    トンネルのストリームが予算の外に持つ量は、多くても 40 KiB ほどと見積もっています（測っていません）。これは、上の `http2` の上限が、ストリームごとに見込んでいる量の中に収まります。
  - HTTP/2 では、クライアントがトンネルの自分の側を終えるときは、ストリームの終わり（`END_STREAM`）を送ります。
    `NO_ERROR` か `CANCEL` の `RST_STREAM` も、クライアントの側の同じ終わりとして読みますが、その後はクライアントへの書き込みが失敗します。
    そのため、`tunnel` のログの `end` は、`closed` ではなく、`error`（アップストリームが何か送ったか、閉じたとき）か `idle`（アップストリームが黙っているとき）になることがあります。
    プロキシがトンネルを終えるときは、理由が何でも、クライアントには、ストリームの終わりと、`NO_ERROR` の `RST_STREAM` が見えることがあります。プロキシは `CANCEL` を送れません。
    どちらも、そのように動くクライアントで試してはいません。コードを読んで書いたものです。
  - HTTP/2 のトンネルが動いている間に、その接続が終わると、理由が何でも（クライアントが接続を閉じた、HTTP/2 の誤り、`conn_total_ms` など）、接続がトンネルを打ち切るので、`tunnel` のログの `end` は `stop` になります。HTTP/1.1 では、同じ出来事で `closed` か `error` になります。
    接続が終わる前に、クライアントがトンネルのストリームを終えたりリセットしたりしたときの `end` は、上の `RST_STREAM` の項のとおりです。ストリームを終えたときは `closed`、リセットしたときは `error` か `idle` です。
  - `Content-Length` が 0 でない `CONNECT` は、プロキシの HTTP/2 の実装が受け付けません。
    ストリームをリセットして、接続全体を終えます。リクエストがルールに届く前です。これは、どの `CONNECT` でも同じです。
  - HTTP/3 の接続でも、トンネルは処理中のリクエストとして数えます。
    トンネルのために `GOAWAY` を送ることはしません。
    トンネルが開いている間は、待ちの時間（`keepalive_timeout_ms`）が過ぎても、接続を閉じません。
    200 を送るときに、接続の終了を `total_ms` まで延ばします。`stream` のあるルートの応答と同じです。
    ほかの理由（`keepalive_requests`、リロード、停止）で接続を閉じ始めるときは、いつもどおり `GOAWAY` を送ります。
    トンネルは終わるまで続きます（停止のときは、`stop_wait_ms` まで）。
    1 つの接続に開けるトンネルは、`max_streams` 本までです。
    トンネルごとに、アップストリームへの接続を 1 本使い、予算を 16 KiB 使います。トンネルは `max_conns` には数えません。
    アップストリームがクライアントからの送信を受け取るのが遅い間、バイト列は接続の受信ウィンドウに残ります。
    そのようなトンネルが何本かあると受信ウィンドウがいっぱいになり、同じ接続のほかのリクエストが待たされます。
    影響を受けるのは、そのクライアントの接続だけです。
  - HTTP/3 では、`Content-Length` が 0 でない `CONNECT` は、400 で拒否します。応答はそのストリームにだけ返し、接続は続けます。
    HTTP/2 と HTTP/3 のどちらでも、`Content-Length: 0` は受け付けます。アップストリームへ送るハンドシェイクにも、`Content-Length: 0` が付きます。
  - HTTP/3 では、クライアントがトンネルの自分の側を終えるときは、ストリームの終わり（FIN）を送ります。ストリームのリセット（RESET_STREAM、またはクライアントがプロキシの送信を止めること）は、トンネルを `error` で終わらせます。
    `tunnel` のログの `end` は、クライアントがストリームを終え、アップストリームも自分の側を終えたときは `closed`、クライアントがリセットしたときは `error` です。
    アップストリームが先に終えたときは、プロキシが応答を終え、クライアントがストリームを終えるのを、最長 `idle_ms` の間待ちます。
    終えなければ、`end` は `idle` です。
    プロキシがトンネルを `idle`・`total`・`error` で終えるときに、応答をまだ終えていなければ、応答のストリームをリセットします。クライアントが正常な終わりと取り違えないようにするためです。
    アップストリームが先に閉じたときは、応答はすでに終えているので、そのままです。
    クライアントがストリームを終えた後で、応答を受け取るのをやめ、アップストリームも黙っているときは、プロキシは、`idle_ms` でトンネルが終わるまで、そのことに気づきません。
  - HTTP/3 のトンネルが動いている間に、その接続が終わると、理由が何でも（クライアントが接続を閉じた、`idle_timeout_ms`、`conn_total_ms`、停止）、`tunnel` のログの `end` は `stop` になります。トンネルが先にストリームを失ったことに気づいたときは `error` です。
  - トンネルでは受け付けないフレーム（2 つ目の `HEADERS` フレームなど）がクライアントから来ると、プロキシは接続を閉じます。`connection` のログの `reason` は `h3 protocol error` になり、その接続のリクエストもすべて終わります。
    ペイロードの無い DATA フレームと、プロキシが知らない種類のフレームは、読み込んで捨てます。
    プロキシは、これらのフレームの大きさをフレームの頭も含めて、ストリームが続く間ずっと合計します。合計が `max_header_list` を超えると、接続を閉じます（ほかのリクエストと同じです）。

### クライアントのアドレス

- `trusted_proxies` に入る相手からのリクエストでは、その `X-Forwarded-For` の行を 1 つの一覧として、右から左へ読みます。
  - 信頼するプロキシのアドレスは飛ばし、最初に現れた、信頼するプロキシでないアドレスをクライアントとします。
  - すべてが信頼するプロキシなら、いちばん左のアドレスをクライアントとします。
  - IP リテラルでない項目があれば、そこで読むのをやめ、相手をクライアントとします。
- 信頼しない相手からのリクエストでは、相手がクライアントです。
  その `X-Forwarded-For` などの申告は捨てます。
- 信頼する相手でも、`X-Forwarded-For` の行が無いリクエストでは、その相手がクライアントです。
- `proxy_protocol` のあるリスナーでは、相手は PROXY protocol のヘッダーの送信元のアドレスです。
  ヘッダーにアドレスが無いときは、接続してきた相手です。上の規則は、この相手に対して適用します。
  `trusted_proxies` もこの相手に対して判定し、アップストリームが受け取る `X-Forwarded-For` の最後の項目もこの相手です。
  クライアントが CDN の後ろにいて、リクエストが PROXY protocol のヘッダーを付けるロードバランサーを通って届くときは、`trusted_proxies` に CDN のネットワークを書くと、CDN が送ってくる `X-Forwarded-For` を読みます。
- HTTP/3 の接続では、リクエストの相手のアドレスは、プロキシがそのリクエストのストリームを受け取ったときにクライアントが使っているアドレスです。
  クライアントは 1 本の接続の途中で別のアドレスに移ることがあるので、同じ接続のリクエストでも `client` が違うことがあります。
  `connection` のログの `client` は、接続が始まったときのアドレスです。
- こうして決めたクライアントのアドレスを、検査、全体の `access`、`rate_limit`、国の判定、ルートの `access`、`balance` が `hash` で `hash_policy` が `client_ip` のアップストリームのキー、ログに使います。

アップストリームへ送るリクエストには、次のヘッダーを付けます。

| ヘッダー | 内容 |
|---|---|
| `X-Forwarded-For` | 信頼する相手からのリクエストでは、受信した行に相手のアドレスを追加したもの。それ以外では、相手のアドレスだけ |
| `X-Forwarded-Proto` | 信頼する相手がちょうど `http` か `https` を送ったときは、その値。それ以外では、リスナーのスキーム（TLS のリスナーは `https`、ほかは `http`） |
| `X-Forwarded-Host` | クライアントが送った `Host`（相手を問いません） |
| `X-Request-ID` | リクエスト ID（下の「ログ」の `id`）。クライアントが送ったものは、相手を問わず捨てて置き換えます |

### `kernel`

検査カーネルと検査プロセスの設定です。
時間は、どれも 1 ms〜3600 s の範囲で書きます。

検査カーネルは起動したエンジンごとに 1 つあります。
`slots`・`wait_queue`・`records`・`restarts`・`restart_window_ms` は、エンジンごとの検査カーネルが、それぞれ同じ値を持ちます。
たとえば、`slots` は 1 つのエンジンが同時に検査するリクエストの数です。

| 設定キー | 範囲 | 意味 |
|---|---|---|
| `inspector` | 絶対パス | Coraza の検査プロセスの実行ファイル。省略できない設定キーなので、ModSecurity の世代だけを使うホストでも書きます |
| `engines` | 省略できます。`{"modsecurity": {"inspector": <absolute-path>}}` の形で、どちらの階層の設定キーも必要です。パスは 4095 バイトまで | ModSecurity の検査プロセスの実行ファイル。この設定キーがあり、`modsecurity` の世代が選択中のときに起動します（アップストリームが使うかどうかは問いません）。省略したときは、次のようになります。`modsecurity` の世代は、インポートと選択で受け付けません（`kernel.engines has no inspector for the engine of the generation`）。起動のとき、デフォルトのエンジンでもアップストリームのエンジンでもない `modsecurity` は、選択中の世代があっても起動せず、行も出しません。デフォルトのエンジンかアップストリームのエンジンを `modsecurity` にする設定は、受け付けません（`kernel.engines has no inspector for kernel.default_engine`、`kernel.engines has no inspector for the engine of an upstream`） |
| `default_engine` | 省略できます。`coraza` か `modsecurity`（小文字）。省略すると `coraza` | アップストリームの `engine` を省略したとき、`rules import` の `--engine` を省略したとき、`managed` のある設定で管理画面のルートを検査するときに使うエンジンです（下の「検査エンジンの選択」）。`modsecurity` にするには、`engines` が必要です。これ以外の名前は `kernel.default_engine is not coraza or modsecurity` で受け付けません。`null` は書けません。動作中は変更できません（上の「SIGHUP（設定のリロード）」） |
| `tmp_root` | 絶対パス、3840 バイトまで | 起動ごとの作業ディレクトリを作る、親のディレクトリ。シンボリックリンクでないディレクトリで、所有者がプロキシの OS ユーザーであり、グループとその他のユーザーに権限が無く、setgid が無いことが必要です |
| `gomaxprocs` | 1〜65535 | 検査プロセスの `GOMAXPROCS`。ModSecurity の検査プロセスは 1 つのスレッドで動くので、この値を使いません。受け取った値を最初のメッセージで返すだけです |
| `gomemlimit` | 1〜9223372036854775807（バイト） | 検査プロセスの `GOMEMLIMIT`。ModSecurity の検査プロセスはこの値を使いません。受け取った値を最初のメッセージで返すだけで、メモリの上限にはなりません |
| `slots` | 1〜4 | 同時に検査するリクエストの数 |
| `wait_queue` | 1 以上、`max_conns` 以下 | 検査のスロットを待つリクエストの数。エンジンごとに、検査中のリクエストと検査のスロットを待つリクエストを合わせて、この数まで受け付けます。超えたリクエストは 503 になります（ログの `reason` は `no inspection permit`）。管理画面は、プロキシ経由で最初に読み込むとき、約 50 のファイルを 1 本の HTTP/2 または HTTP/3 の接続で一度に要求します。これより小さい値では、一部が 503 になることがあります（例では 62 にしています） |
| `records` | `slots + wait_queue` 以上 | 同時に持つリクエストのレコードの数。最上位の `records`（ログファイル）とは別の設定キーです |
| `discard_limit` | `u32` の最大値より小さい | 検査プロセスの 1 回の起動で、捨ててよい応答の数。超えると接続のエラーとします |
| `tick_ms` | 1 s まで、かつ、ほかのどの時間以下 | 1 ステップで待つ時間の最長 |
| `hello_wait_ms` | | 検査プロセスの起動から、最初のメッセージ（HELLO）までの時間 |
| `frame_io_ms` | | 1 つのフレームの書き込みと、最初のバイトを受信した後の読み込みにかかる時間 |
| `verdict_wait_ms` | | 検査プロセスが判定を返すまでの時間 |
| `wait_deadline_ms` | | リクエストが検査プロセスに渡るまでの時間 |
| `closed_wait_ms` | | リクエストを閉じてから、閉じたことの通知までの時間 |
| `stop_after_ms` | | 検査プロセスを停止するまでの時間。判定を待つのをやめたとき（`verdict_wait_ms` が過ぎたとき）か、検査の終了を検査プロセスに伝えたときから数えます。検査のスロットが返らないままこの時間が過ぎると、検査プロセスを停止します |
| `drain_wait_ms` | | 終了の指示から、検査プロセスの終了の通知（BYE）までの時間 |
| `exit_wait_ms` | | 終了の通知の後に、検査プロセスが自分で終了するのを待つ時間 |
| `kill_grace_ms` | | SIGKILL の後、終了が確認できるまでの時間 |
| `restarts` | 0〜1000 | `restart_window_ms` の間に、再起動してよい回数。0 なら再起動しません |
| `restart_window_ms` | | 再起動の回数を数えるウィンドウ |

- 検査プロセスの再起動には、ウィンドウの中の回数に上限があります。
  上限に達したら、ウィンドウの中の再起動の回数が上限を下回るまで再起動しません。
  その間に待つリクエストは 503 になります。
- ルールのエラーなど、再起動しても必ず失敗する理由では、再起動しません。
  どのエンジンの検査カーネルでも、停止するとプロキシも停止します。
  リクエストを渡していないエンジンの検査カーネルでも同じです（`stop: the kernel failed`）。

### `rules.store`

- `{"kind": "file", "dir"}` と書きます。`kind` に書けるのは、今は `file` だけです。
- `dir` は絶対パスで、3840 バイトまでです。
  シンボリックリンクでないディレクトリで、所有者がプロキシの OS ユーザーであり、グループとその他のユーザーに権限が無いことが必要です。

### `acme`

`managed` の無い設定ファイルでは、`acme` を持つ証明書があるときだけ書きます。
`managed` のある設定ファイルでは、上の「全体の構成」のとおりです。
書くときは、すべての設定キーを書きます。

| 設定キー | 範囲 | 意味 |
|---|---|---|
| `directory_url` | `https://` の URL、2048 バイトまで | CA の ACME ディレクトリ |
| `contact_email` | 254 バイトまで | CA に届ける連絡先。形式だけを検証します |
| `account_key_file` | 絶対パス | ACME のアカウントの鍵。無ければ、コマンドが作成します（0600） |
| `challenge_dir` | 絶対パス | チャレンジのファイルを置くディレクトリ |
| `ca_file` | 絶対パス | CA のサーバー証明書を検証するためのルート証明書（アップストリームの `ca_file` と同じ形で、1〜100 枚） |
| `timeout_ms` | 1 ms〜600 s | コマンド全体のタイムアウト |

- `account_key_file`、`ca_file`、`acme` を持つ証明書（管理画面のルートの証明書を含みます）の `cert_file`・`key_file` は、すべて別のファイルにします。
  `acme` を持たない証明書の `cert_file`・`key_file` も、これらのどれとも別のファイルにします。
- `challenge_dir` の直下に、これらのファイルや、ほかの証明書の `cert_file`・`key_file` を置かないでください（下の「配置の注意」）。
- `challenge_dir` は、ルールストア、`records.dir`、管理データの保存先（`admin.store.dir`）、制御ソケットのあるディレクトリ、managed ストアのどれとも同じにはできません。
  互いの中に置くこともできません。`managed` の無い設定でも同じです。
  重なりは書いたままのパスで比べます。シンボリックリンクは使わないでください（下の「値どうしの関係」）。
- `managed` のある設定では、`account_key_file` と `ca_file` を managed ストアの中に置けません。
- CA は平文の HTTP でチャレンジを取得しに来るため、通常のリスナーかリダイレクトのリスナーが少なくとも 1 つ必要です。

### `status`

監視用のリスナー（下の「監視」）を置くときだけ書きます。
省略すると、監視用のリスナーはありません。

| 設定キー | 範囲 | 意味 |
|---|---|---|
| `listen` | ループバックの IP（`127.0.0.0/8` か `::1`）とポート（0 は不可） | 監視用のリスナーのアドレス |

- 応答に認証が無いので、同じホストの監視プログラムから使います。
  `::ffff:127.0.0.1` の形はループバックとみなしません。
- リスナー（`proxy.listeners`）とは重ねられません。
  決まりはリスナーどうしと同じで、`0.0.0.0`・`::` と同じポートも重なるとみなします。
- アップストリームのサーバーは、このアドレスにできません（書いたアドレスも、名前解決したアドレスも）。
  リスナーのアドレスと同じく受け付けません。
- 監視用のリスナーは、リスナーの数（1〜8）に数えません。
  通常のリスナーか TLS のリスナーが少なくとも 1 つ必要、という決まりでも数えません。

### `admin`

管理プロセス（`tukuyomi-proxy admin`）の設定です。省略できます。
省略すると、管理プロセスは無く、プロキシは制御ソケットを作りません。

```text
{"listen", "control", "store", "origin", "trusted_proxies", "mfa", "session_idle_ms", "session_total_ms", "crs_dir"?, "route"?}
```

- プロキシと管理プロセスは、同じ設定ファイルを読み込みます。
  プロキシが使う設定キーは `listen`、`control`、`route` で、ほかの設定キーは値を検証するだけです。
  プロキシと管理プロセスが、同じファイルをそろって受け付けるか、そろって受け付けないようにするためです。
  ほかの設定キーの意味と範囲は、[管理リファレンス](admin-reference.ja.md) を参照してください。

| 設定キー | 範囲 | 意味 |
|---|---|---|
| `listen` | ループバックの IP（`127.0.0.0/8` か `::1`）とポート（0 は不可） | 管理プロセスのリスナーのアドレス。`::ffff:127.0.0.1` の形はループバックとみなしません。リスナー（`proxy.listeners`）とも監視用のリスナーとも重ねられません（リスナーどうしと同じ決まり）。`managed` の無い設定では、アップストリームのサーバーをこのアドレスにできます。`managed` のある設定のバージョンでは、できません |
| `control` | 絶対パス、107 バイトまで | 管理プロセスがプロキシに依頼を送る、制御ソケットのパス（下） |
| `route` | `{"host", "certificate", "access"}` | 管理画面のルート（下）。`managed` のある設定ファイルでは、必ず書きます。`managed` の無い設定ファイルには書けません |

- `rules.store.dir`、`records.dir`、`admin.store.dir`、`admin.control` のあるディレクトリ、`managed.dir` が重なる設定は受け付けません（下の「値どうしの関係」）。
  一方が他方の内容を変更しないようにするためです。
  たとえば、ログファイルのローテーションが、同じディレクトリにあるソケットを置き換えてしまうことを防ぎます。

`route` は、`managed` のある設定で、プロキシが管理プロセスへ転送するルートです。

| 設定キー | 範囲 | 意味 |
|---|---|---|
| `host` | 名前 1 つ（`*.` は書けません） | 管理画面のホスト名。`Host` がこの名前のリクエストは、バージョンのルートを選ばずに `admin.listen` へ転送します |
| `certificate` | `{"cert_file", "key_file", "acme"?}` | 管理画面のルートの証明書。リスナーの証明書（`hosts` が `host` だけのもの）と同じように、検証して読み込みます。`acme` を付けると `acme renew` が発行し、ファイルは起動のときに無くてもかまいません。`acme` を付けたときは、設定ファイルに `acme` が必要です |
| `access` | ルートの `access` と同じ形。`allow_cidrs` は必ず書き、空にできません | 管理画面のルートに適用されるアクセス制御 |

- 全体の設定（全体の `access`・`rate_limit`）も、ホストごとの設定も、管理画面のルートには適用されません。
  管理画面のルートの応答には、WAF 検出ヘッダーも、`block_response` と `upstream_error_response` の本文も付けません。
  管理画面のルートに適用されるネットワークの制限は、`access` だけです（下の「リクエストの検証の順序」）。
  WAF の検査は、デフォルトのエンジンで受けます（下の「検査エンジンの選択」）。
- TLS のリスナーは、管理画面のルートの証明書も、バージョンのサイトの証明書と一緒に SNI で選びます。
  ほかの証明書の接続で管理画面のホストへのリクエストを受信したときは、421 で応答し、転送しません。
  リダイレクトでない平文のリスナーで受信したときも、404 で応答し、転送しません。
  リダイレクトのリスナーは https へリダイレクトします。
- `host` と同じ名前は、バージョンのサイトの `hosts`、ルートの `host`、ホストごとの設定の `hosts` に書けません。
  `*.` のワイルドカードに含まれるのはかまいません。その場合は、管理画面のルートが先に一致します。
- 証明書と `access` は、設定のリロードで変更できます。
  `host` は動作中に変更できません。変更するときは、プロキシと管理プロセスを再起動してください。
- `managed` の無い設定では、`admin.listen` を指すアップストリームとルートで、管理画面へ転送します（[管理リファレンス](admin-reference.ja.md) の「外部からの利用」）。
  そのルートには、全体の設定とホストごとの設定が適用されます（`expose_waf_debug_headers`、`block_response`、`upstream_error_response` も同じです）。
  検査するエンジンは、そのアップストリームのエンジンです。`engine` を省略したときは、デフォルトのエンジンで検査します。

#### 制御ソケット

制御ソケットは、管理プロセスがプロキシとやり取りするための Unix ドメインソケットです。
管理プロセスはこのソケットでプロキシに状態とアップストリームのサーバーの状態を問い合わせ、世代の切り替えと、managed 設定のバージョンを指定した設定のリロード、アップストリームのサーバーの drain・重みの上書き・失敗の数の消去を依頼します。

- ソケットの作り方は、次のとおりです。
  - ソケットのあるディレクトリは、シンボリックリンクでないディレクトリで、所有者がプロキシの OS ユーザーであり、グループとその他のユーザーに権限が無いことが必要です（ルールストアと同じ検証）。
    ソケットは 0600 で作成します。
  - ソケットは検査カーネルを起動する前にバインドします。
    パスにすでに何かがあるとき、削除して作り直すのは、それがプロキシの OS ユーザーのソケットで、待ち受けているプロセスが無い（接続が拒否される）ときだけです。
    待ち受けているプロセスがあるもの、ソケットでないもの、別の OS ユーザーのものは、`start: control socket refused: ...` の行を出して拒否します（exit 1）。
  - 停止のときは、リスナーを閉じる段階で一緒に閉じ、ファイルを削除します。
    削除するのは、そのファイルが、作ったときのものと同じときだけです。
- このソケットは、プロキシと同じ OS ユーザーで動くプロセスなら、どれも使えます。
  ソケットの先に認証はありません。
  利用を制限するのは、ディレクトリの権限とソケットの 0600 だけです。
  管理プロセスはプロキシと同じ OS ユーザーで動かしてください。
- `drain`・`weight`・`clear` の依頼は、ほかの依頼とは違う力を、そのようなプロセスに与えます。
  アップストリームのどのサーバーも選ばせなくして（そのアップストリームへのリクエストが全部 502 になります）、設定ファイルの内容とは関係なく、アップストリームのリクエストを好きなサーバーへ寄せられます。
  `managed` のある設定では、同じ OS ユーザーは、managed ストアの `current` を書いて SIGHUP を送れるので、使えないサーバーを持つバージョンを有効にして、近いことがすでにできます。
  `managed` の無い設定では、設定ファイルを書けないユーザーには無かった力です。
- 検査プロセスも同じ OS ユーザーで動きますが、このソケットは使えません。
  検査プロセスは起動時に自分を制限するので、その後は新しいソケットを作れず、持っているソケットはプロキシとの接続だけです（[ビルドと配置](../build/binary-deployment.ja.md) の「検査プロセスの権限の制限」）。
- 1 つの接続では、2 秒以内に JSON の 1 行（4 KiB まで）を送り、1 行の応答を受け取って閉じます。
  プロキシが応答するのは、同時に 4 接続までです。
  それを超えた接続は、受け付けてすぐに閉じます。
  行が来ない接続と、切断された接続には、応答しません。

依頼と応答は次のとおりです。

| 依頼 | 応答 |
|---|---|
| `{"op":"status"}` | `{"generation", "mode", "engine", "phase", "switching", "reloading", "ready", "uptime_ms", "requests", "blocked", "policy_refused", "upstream_failures", "config", "managed", "resolve_timeout_ms", "config_reloads", "engines"}`。前から順に、次の値です。デフォルトのエンジンで稼働中の世代のフィンガープリント（64 桁の 16 進数）、その世代のモード（`block`、`detect`）、エンジン（`coraza` か `modsecurity`）、検査カーネルの段階（`starting`、`ready`、`stopping`、`stopped`、`failed`）、切り替えの途中かどうか、設定のリロード（SIGHUP か `reload` の依頼）の途中かどうか、`/readyz` が `ready` と応答する状態かどうか。続く 9 つはプロキシの数と値です（下）。最後の `engines` は、起動しているエンジンごとの状態です。エンジンの名前の順に `[{"engine", "generation", "mode", "phase"}, ..]` の形で並びます |
| `{"op":"switch","engine"?:"<engine>","expect":"<fingerprint>"}` | `engine`（`coraza` か `modsecurity`。省略するとデフォルトのエンジン）について、ルールストアで選択中の世代が `expect` と同じときだけ、そのエンジンを SIGUSR1 と同じように切り替えます（稼働していないエンジンは起動します）。切り替えが終わってから、`{"result", "reason"?, "generation"}` で応答します。`generation` は、応答するときにそのエンジンで稼働中の世代です。稼働していなければ `null` です |
| `{"op":"reload","managed":"<version>"}` | 設定ファイルと指定されたバージョンで、SIGHUP と同じように設定をリロードします。managed ストアの `current` は読み込みません。同じバージョンでもリロードします。リロードが終わってから応答します（下） |
| `{"op":"upstreams","page":<n>}` | 稼働中の設定のアップストリームを、1 ページに 16 個ずつ返します（下） |
| `{"op":"servers","group":"<name>","page":<n>}` | 1 つのアップストリームのサーバーを、1 ページに 7 台ずつ返します（下） |
| `{"op":"drain","group":"<name>","index":<n>,"address":"<address>","replaced":<n>,"drain":<boolean>}` | サーバーを drain します（`true`）。`false` なら drain をやめます（下） |
| `{"op":"weight","group":"<name>","index":<n>,"address":"<address>","replaced":<n>,"weight":<weight か null>}` | サーバーの重みの上書き（1〜100）を設定します。`null` なら外します（下） |
| `{"op":"clear","group":"<name>","index":<n>,"address":"<address>","replaced":<n>}` | サーバーの失敗の数と除外を消します（下） |
| ほかの行 | `{"result":"error","reason":..}`。`reason` は `line too long`、`malformed request`、`unknown op`、`bad expect`、`bad engine`、`bad managed`、`bad page`、`bad group`、`bad index`、`bad address`、`bad weight`、`unknown group` のどれかです |

`status` の数と値は、応答を作るときに読み取ります。
`uptime_ms`、`config`、`managed`、`resolve_timeout_ms` のほかは、`/metrics` が出力する値と同じです（下の「メトリクス（`/metrics`）」）。

| 項目 | 内容 |
|---|---|
| `uptime_ms` | プロキシが起動してからのミリ秒 |
| `requests` | リクエストの数。ログの 7 つの `class` のすべてを数えます（`tukuyomi_requests_total` の合計） |
| `blocked` | ルールがブロックしたリクエストの数（`tukuyomi_waf_rule_hits_total` の `block`） |
| `policy_refused` | アクセス制御とレート制限で拒否したリクエストの数。数えるのは、全体の設定とホストごとの設定による、アクセス制御の 403 とレート制限の 429 です。ルートの `access` と `admin.route.access` の 403 は数えません（`tukuyomi_policy_refusals_total` の合計） |
| `upstream_failures` | 稼働中の設定にある、すべてのアップストリームのサーバーで起きた失敗の数（`tukuyomi_upstream_failures_total` の合計）。設定のリロードで設定が切り替わると、`/metrics` と同じく 0 から数え直します |
| `config` | 稼働中の設定ファイル（起動のときか、最後に切り替えたリロードで読み込んだファイル）の SHA-256（64 桁の小文字の 16 進数）。リロードで切り替えた後は、その `reload: configuration replaced` の行に出た値と同じです |
| `managed` | 稼働中の managed 設定のバージョン（64 桁の小文字の 16 進数）。`managed` の無い設定では `null` |
| `resolve_timeout_ms` | 稼働中の設定の `forward.resolve_timeout_ms` |
| `config_reloads` | `{"replaced", "refused"}`。SIGHUP と `reload` の依頼による設定のリロードの数を、切り替えたか拒否したかで分けたもの（`tukuyomi_config_reloads_total`） |

- これらの値が無い応答は、前のビルドのプロキシが返したものです。
  管理プロセスは、無い値を `null` として扱います（[管理リファレンス](admin-reference.ja.md) の「一覧と内容」）。
  `engines` の無い応答も、エンジンごとの状態を返さない前のビルドのプロキシが返したものです（[管理リファレンス](admin-reference.ja.md) の「選択とロールバック」）。

`switch` の `result` は次のとおりです。

| `result` | `reason` | とき |
|---|---|---|
| `switched` | 無し | 切り替えが終わり、選択中の世代で稼働しています（稼働していなかったエンジンは、起動しています） |
| `unchanged` | `already serving` | 選択中の世代をすでに使っています |
| `refused` | `current changed` | ルールストアで選択中の世代が `expect` と違います（そのエンジンに選択中の世代が無いときも含みます）。何もしません |
| `refused` | `store refused` | ルールストアか設定を受け付けませんでした |
| `failed` | `driver did not take the order`、`not switched` | 切り替えを始められなかったか、新しい世代が起動しませんでした |
| `busy` | `starting`、`switch under way`、`too many orders`、`stopping` | 検査カーネルの準備ができる前、別の切り替えの途中、依頼が多すぎる、停止の間 |

- 切り替えの結果は、SIGUSR1 と同じように `tukuyomi_rules_switches_total` に数えます。
  数えないのは、`unchanged`、`busy`、`current changed` の応答だけです。
  `store refused` は `refused` に、`driver did not take the order` と `not switched` は `failed` に数えます。
- 切り替えの依頼は、`ready_wait_ms` に 5 秒を加えた時間まで応答を待ちます。
  それを過ぎると、`busy`（`switch under way`）で応答し、切り替えそのものは続きます。
- 状態の問い合わせと、`upstreams`・`servers` の依頼に 2 秒以内に応答できないときは（依頼が多すぎるときと停止の間を含みます）、`{"result":"error","reason":"no answer"}` を返します。
- 切り替えの依頼に応答するたびに、ログに `control: switch expect <fingerprint>: <result> (<reason>), serving <fingerprint>` の行を 1 つ出します。`busy` の応答のときも出します。
  `busy` で応答した切り替えが後で終了すると、終了したときにもう 1 行出ます。
  この行には、エンジンの名前は出ません。
  `serving` は依頼のエンジンで稼働中の世代で、稼働していなければ `none` です。

`reload` の応答はどれも、応答するときに稼働中のバージョンを `managed` に持ちます。`managed` の無い設定では `null` です。

| `result` | 形 | とき |
|---|---|---|
| `replaced` | `{"result":"replaced","config":"<sha256>","managed":"<version>"}` | 切り替えました。2 つの値は、`reload: configuration replaced <sha256> managed <version>` の行と同じです |
| `refused` | `{"result":"refused","reason":..,"detail":..,"managed":..}` | 何も変更していません。`reason` は拒否した箇所で、次のどれかです。`configuration`（設定ファイルか国のデータベース）、`version`（バージョンの検証）、`store`（managed ストア、バージョンやファイルの名前と内容）、`upstream`（名前解決、アップストリームの CA）、`tls`（リスナーの証明書、サイト、管理画面のルート）、`fixed`（動作中に変更できない設定キー、稼働していないエンジンを使うアップストリーム）、`listener`（新しいリスナーをバインドできなかった）、`thread`（リロードのスレッドを始められなかった、スレッドが応答せずに終了した）。`detail` は、ログの行の `refused: ` の後ろと同じ文です |
| `refused` | `reason` が `unmanaged`、`detail` が `the configuration in force has no managed object` | 動作中の設定に `managed` がありません。リロードを始めずに拒否します |
| `busy` | `{"result":"busy","reason":..,"managed":..}` | `starting`（リスナーをバインドする前）、`reload under way`（SIGHUP かほかの `reload` によるリロードの途中。または、この依頼のリロードが待つ時間以内に終了しなかったとき。そのときも、リロードは続きます）、`too many orders`、`stopping` |

- `reload` の依頼は、稼働中の設定の `forward.resolve_timeout_ms` に 5 秒を加えた時間まで応答を待ちます。
- 依頼のバージョンとして受け付けるのは、64 桁の小文字の 16 進数だけです（ほかは `bad managed`）。
  managed ストアの外は指せません。
  この依頼でできることは、同じ OS ユーザーが `current` を書いて SIGHUP を送るのと同じです。
- `reload` の依頼で始めたリロードは、SIGHUP と同じように `tukuyomi_config_reloads_total` に数えます。
  リロードを始めなかった依頼（`busy`、`unmanaged`、`error`）は数えません。
- 依頼でリロードを始めるときは、ログに `reload: control reload <version>` の行を出し、応答ごとに `control: reload <version>: <result> (<reason>)` の行を 1 つ出します（`replaced` には `(<reason>)` がありません）。
  待つ時間が尽きて `busy` で応答した依頼では、リロードが終了したときに、もう 1 行出ます。
- 管理プロセスがこの依頼で反映する手順は、下の「managed 設定」の「反映」を参照してください。

`drain`・`weight`・`clear` の依頼は、稼働中の設定の、アップストリームのサーバー 1 台に作用します（それぞれの動きは、上の「`forward`」）。

- 行には、その依頼のキーをすべて書き、ほかのキーは書きません。
  `weight` は 1〜100 の整数か、重みの上書きを外す `null` です。
  `weight` のキーが無い `weight` の依頼は `malformed request` で、重みの上書きを外す依頼とは読みません。
- 値は、次の順に検証します。複数が誤っているときは、この順で最初のものを知らせます。
  - `group` はアップストリームの名前の形でなければ `bad group` です（管理画面のルートのためにプロキシが作るアップストリームの名前は、この形ではありません）。
  - `index` は 0〜63 の整数でなければ `bad index` です。
  - `address` は IP アドレスとポートでなければ `bad address` です。
  - `weight` は 1〜100 の整数か `null` でなければ `bad weight` です。
  - `page` と同じく、整数でない `index`・`weight`・`replaced`（負の数、小数、文字）と、`true` でも `false` でもない `drain` は読めないので、その行は `malformed request` です。
- サーバーは、`group`、`index`、`address` で指します。`servers` の依頼の応答にあるとおりの値で、`address` も同じ形です（IPv4 は IPv4 のアドレスで書きます）。
  `replaced` は、そのサーバーを見せた応答の `replaced` です。
  プロキシが依頼を行うのは、`replaced` が、今までに設定を切り替えたリロードの数と同じで、そのアップストリームのその位置に、その `address` のサーバーがあるときだけです。
  そうでなければ、何もしません。
  プロキシを再起動すると `replaced` は 0 から数え直しますが、前に作った依頼でも、その位置のサーバーの `address` が同じなら行います。
- 依頼は、届いた順に 1 つずつ、上の確認と一緒に行います。確認と変更の間にリロードが入ることはありません。
- どの依頼も値を決める形（`true` か `false`、重みか `null`、消去）なので、もう一度送っても安全です。

| `result` | 形 | とき |
|---|---|---|
| `done` | `{"result":"done","replaced":<n>}` | 行いました。`replaced` は、`upstreams` の応答と同じ、設定を切り替えたリロードの数です |
| `refused` | `{"result":"refused","reason":..}` | 何もしていません。`reason` は、`configuration changed`（`replaced` が今の数と違います。最初に見ます）、`unknown group`（稼働中の設定にそのアップストリームがありません）、`server changed`（その位置にサーバーが無いか、`address` が違います）のどれかです |
| `busy` | `{"result":"busy","reason":..}` | `starting`（リスナーをバインドする前）、`too many orders`、`stopping`、`no answer`（プロキシが 2 秒以内に行えませんでした） |

- `starting`、`too many orders`、`stopping` では、何もしていません。
  `no answer` の依頼も、あとから行うことはありません。
  プロキシは、待っている側がいなくなった依頼を行いませんし、行った依頼に `no answer` と答えることもありません。
  待つ側のほうが先にあきらめたときは別です。プロキシは行を読んでから 2 秒まで待ちますが、待つ側は行を送ったときから時間を数えるので、待つのをやめた依頼を、プロキシがまだ行うことがあります。
  応答が何も来なかったときは、行われたかどうかは分からないので、もう一度送る前に状態を読み直してください。
- これらの依頼に応答するたびに、ログに 1 行出します。
  drain は `control: drain upstream <name> server <index> <address>: on (<result>[ <reason>])`（`false` なら `off`）、重みは `control: weight upstream <name> server <index> <address>: <weight> (<result>[ <reason>])`（上書きを外すときは `none`）、消去は `control: clear upstream <name> server <index> <address>: (<result>[ <reason>])` です。
  `<result>[ <reason>]` は、`done`、`refused` とその理由、`busy` とその理由のどれかです。
  接続が自分で返す `busy` の応答のときも出します。
  待っている側がいなくなった依頼（`no answer` で応答したもの）は行わず、プロキシがその依頼を取り出したときに `(dropped)` と書きます。
  `bad group` などの誤りの行には、ログの行を出しません。

`upstreams` と `servers` の依頼は、稼働中の設定のアップストリームのサーバーの状態を返します。
どちらも読むだけで、何も変更せず、ログの行も出しません。

- `page` は 0〜63 の整数です。
  64 以上の整数は `bad page` です。
  整数でない値（負の数、小数、文字）は数として読めないので、その行は `malformed request` です。
- `group` はアップストリームの名前の形（英数字、`-`、`_` の 1〜64 文字）でなければ `bad group` です。
  稼働中の設定に無いアップストリームは `unknown group` です。
  管理画面のルート（`admin.route`）のためにプロキシが作るアップストリームは、設定のアップストリームではありません。
  どちらの応答にも出ず、名前を指すこともできません。
- 行には、その依頼のキーだけを書きます。ほかのキーがあれば `malformed request` です。
- `upstreams` は、設定ファイルでは書いた順に、`managed` のある設定では名前のバイト順に並べます（バージョンは、オブジェクトの設定キーをバイト順に並べるため）。
  `servers` は、名前を解決した後の順に並べます。
  最後のページより後のページは、一覧が空で、アップストリームやサーバーの数とページの数は正しく返ります。
- 応答は、改行を含めて 4096 バイトまでの 1 行です（依頼と同じ上限）。
- どちらの依頼も、リスナーをバインドする前にも応答します（`status` と同じ）。
- 応答は、プロキシが答えるときに稼働中の 1 つの設定から作ります。
  ページは 1 つずつ別に読むので、2 つのページの間にリロードが入ると、アップストリームやサーバーが変わることがあります。
  どの応答にも、どの設定から読んだかを示す値（下の `config`・`managed`・`replaced`・`uptime_ms`）が付きます。
  別の設定から読んだページを、1 つの表にまとめないでください。

`upstreams` の応答は `{"groups", "pages", "page", "config", "managed", "replaced", "uptime_ms", "upstreams": [{"name", "balance", "servers", "usable", "in_progress"}, ..]}` です。

| 項目 | 内容 |
|---|---|
| `groups`、`pages`、`page` | アップストリームの数、ページの数、この応答のページ |
| `config`、`managed` | 稼働中の設定ファイルの SHA-256 と、稼働中の managed 設定のバージョン。`status` と同じです（`managed` の無い設定では `managed` が `null`） |
| `replaced` | プロキシが起動してから、設定を切り替えたリロードの数（`status` の `config_reloads` の `replaced`）。同じ内容のファイルを読み直しても `config` と `managed` は変わらないので、この数で区別します |
| `uptime_ms` | プロキシが起動してからのミリ秒。前の応答より小さければ、プロキシを起動し直しています |
| `name`、`balance` | アップストリームの名前と、その `balance`（`round_robin`、`least_conn`、`hash`） |
| `servers` | サーバーの数 |
| `usable` | 今選べるサーバーの数 |
| `in_progress` | アップストリームのすべてのサーバーで処理中のリクエストの数の合計。合計は、この項目が持てる最大の数で止まります |

`servers` の応答は `{"group", "balance", "servers", "pages", "page", "config", "managed", "replaced", "uptime_ms", "entries": [{"index", "address", "weight", "weight_override", "backup", "max_fails", "fail_timeout_ms", "drain", "usable", "excluded_ms", "fails", "in_progress", "health"}, ..]}` です。
`group`、`balance`、`servers`、`pages`、`page` は、アップストリームの名前、その `balance`、サーバーの数、ページの数、この応答のページです。
`entries` より前のほかの項目は、`upstreams` の応答と同じです。

| `entries` の項目 | 内容 |
|---|---|
| `index` | アップストリームの中でのサーバーの番号。名前を解決した後の並びで、0 から数えます（`/metrics` の `server` ラベルと同じ番号です）。名前を解決するたびにアドレスの数が違うと、その後ろのサーバーの番号が変わります |
| `address` | 名前を解決した後のアドレスとポート。`ip:port` の形です（IPv6 は `[ip]:port`）。IPv4 を IPv6 の形で書いたアドレスは、IPv4 のアドレスで出ます |
| `weight`、`backup`、`max_fails`、`fail_timeout_ms` | 設定の値 |
| `weight_override` | 運用者がそのサーバーに設定した重みの上書き（1〜100）。上書きが無ければ `null` です。あるときは、`weight` ではなく、この重みで選びます |
| `drain` | 運用者がそのサーバーを drain しているかどうか |
| `usable` | 今そのサーバーを選べるかどうか。drain している間と、ヘルスチェックで異常と判定している間と、除外している間は `false` です。`backup` のサーバーは、選べるときでも、`backup` でないサーバーを選べる間は使いません |
| `excluded_ms` | 失敗のために、そのサーバーを除外し続ける残りの時間（ミリ秒）。除外していなければ 0 です。`max_fails` が 0 のときと、アップストリームのサーバーが 1 つだけのときは、いつも 0 です（1 つだけのサーバーは、失敗を数えていても除外しません。「`forward`」）。drain しているサーバーは、drain したことでは除外しません。除外の残りの時間は、drain していないときと同じように出ます |
| `fails` | そのサーバーが、最後の窓で数えた失敗の数。窓がまだ開いている間（数え始めてから `fail_timeout_ms` が過ぎていない）と、除外している間は、その数を出します。どちらでもなければ 0 です（次の失敗で新しい窓になるため）。たとえば `max_fails` が 3、`fail_timeout_ms` が 10000 のとき、0 秒、4 秒、8 秒の失敗で 18 秒まで除外し、`fails` は 18 秒まで 3 です。10 秒から 18 秒は窓が終わっていますが、除外している間は、除外の理由になった数を出します。18 秒を過ぎると 0 です。`max_fails` が 0 なら 0 です。アップストリームのサーバーが 1 つだけでも、失敗は数えます |
| `in_progress` | そのサーバーで処理中のリクエストの数（「`forward`」の `balance` の `least_conn`） |
| `health` | そのサーバーのヘルスチェックの結果。アップストリームに `health` が無ければ `null`、あれば `{"down", "streak", "status", "reason", "checked_ms"}` です。`down` は、ヘルスチェックで異常と判定しているかどうか。`streak` は、今の判定に逆らう結果が続いている回数（0〜100）で、正常のサーバーでは失敗、異常のサーバーでは成功を数えます。最後のヘルスチェックが今の判定のとおりだったときと、判定が変わった直後は 0 です。`status` は、最後のヘルスチェックのステータス。そのヘルスチェックがステータスを得られなかったとき（`connect`・`send`・`head`・`invalid`・`timeout`）は `null` で、前のヘルスチェックのステータスは残しません。`reason` は、最後のヘルスチェックの結果で、`ok`・`status`・`connect`・`send`・`head`・`invalid`・`timeout` のどれかです（「`forward`」の `health`）。`checked_ms` は、最後のヘルスチェックが終わってからのミリ秒です。まだヘルスチェックしていないサーバーは、`reason`・`checked_ms`・`status` が `null` です |

- 1 台のサーバーの値は 1 つずつ読むので、同じ瞬間の値とは限りません。
  サーバーを読んでいる間に来た失敗が、一部の値に入って、ほかには入らないことがあります。
- この依頼を知らない前のビルドは、`page` か `group` のある行（サーバーに作用する依頼では、`index`・`address`・`replaced`・`drain`・`weight` のある行も）に `malformed request` と応答します（依頼の種類を見る前に拒否するためです）。
  管理プロセスは、これを前のビルドのプロキシとして扱います（[管理リファレンス](admin-reference.ja.md) の「アップストリームの状態」）。

### 値どうしの関係

起動と `config check` は、値の範囲のほかに、次の関係を検証します。

| 関係 | 理由 |
|---|---|
| `inspect_body ≤ max_body` | 検査するのは、ボディの先頭です |
| `max_body ≤ max_body_wire ≤ 2 × max_body + 4 MiB` | chunked のボディは、チャンクのサイズ行と区切りの分も回線に載ります |
| `max_buffered_bytes ≥ 2 × inspect_body + 24 KiB + 32 KiB` | 1 つのリクエストがバッファリングする最大の量です。内訳は、検査する先頭、検査カーネル用のコピー、ヘッダーフィールド、流している途中の断片です |
| `routes[].max_body ≤ max_body` | ルートでは、下げることしかできません |
| `http2.max_header_list ≤ 4 × max_head_bytes`（`http3.max_header_list` も同じ） | 展開した後のヘッダーフィールドのサイズ |
| `connection_window + max_streams × (send_buffer + 32 KiB) ≤ 16 MiB`（`http2` と `http3` のそれぞれ） | 1 本の HTTP/2 か HTTP/3 の接続が保持できる量 |
| 上に `max_streams × (max_header_list + upstream_max_head_bytes)` を加えても 16 MiB 以下 | 同上（ストリームごとのヘッダーフィールドと、アップストリームから読み込む断片） |
| すべてのリスナーの `http3.max_unvalidated_handshakes` の合計は `max_conns` より小さい | 送信元を確かめたクライアントと TCP のために、`max_conns` の枠が少なくとも 1 つ残ります |
| `upstream_head_wire ≥ 2 × upstream_max_head_bytes` | アップストリームのヘッダー部の読み込み |
| `drive_slice ≤ tick` | ドライバーの 1 回は、検査カーネルの 1 ステップより短くします |
| `ready_wait ≥ hello_wait` | 準備の待ち時間は、検査プロセスの最初のメッセージを待つ時間を含みます |
| `head_read ≤ request_total`、`body_read ≤ request_total` | リクエストの時間内の段階です |
| `inspect_wait ≥ wait_deadline + 2 × verdict_wait + 18 × (drive_slice + frame_io)` | 1 つの検査に必要な最短の時間 |
| `inspect_wait ≤ request_total` | リクエストの時間内の段階です |
| `upstream_connect + upstream_header < request_total` | アップストリームとのやり取りの 2 つの段階は、リクエストの時間の中で終了します。ボディをバッファリングするリクエストでは、`upstream_header` を `response_idle` より長くしても効きません（上の `response_idle_ms`） |
| `request_total ≤ conn_total`、`response_idle ≤ conn_total`、`keepalive_timeout ≤ conn_total` | 接続の時間内の段階です |
| `upstream_keepalive_timeout ≤ response_idle` | 再利用を待つ接続にも、読み込みのアイドルの上限が適用されます |
| `keepalive_time + request_total ≤ conn_total` | `keepalive_time` の前に始まったリクエストは、接続の時間の中で応答のヘッダー部を受信します |
| `lingering_timeout ≤ lingering_time` | 閉じる前の読み込み |
| `stop_inspect < stop_wait`、`stop_inspect + kill_grace < stop_wait` | 停止の段階の順 |
| `wait_queue ≤ max_conns` | 1 つの接続が持つ検査は 1 つです |
| `kernel.records ≥ slots + wait_queue` | 検査カーネルのレコード |
| `tick ≤ 1 s`、`tick` はほかの検査カーネルのどの時間以下 | 検査カーネルの 1 ステップ |
| アップストリームの `engine` と `kernel.default_engine` は、検査プロセスが設定にあるエンジンだけ（`modsecurity` には `kernel.engines` が必要です） | 検査プロセスの無いエンジンでは、検査できません |
| 同じアドレスのサーバーを持つアップストリームは、どれも同じエンジン | クライアントが `Host` を選ぶだけで、同じサーバーへ届くアップストリームのうち、最も弱いエンジンやモードのものを通れてしまうためです（下の「検査エンジンの選択」） |
| `sticky` のクッキーが同じアップストリームは無い（書いたクッキーも、アップストリームの名前から作るクッキーも） | 一方のアップストリームの応答が他方のクッキーを置き換え、両方を使うクライアントがどちらにも留まらないためです（上の「`forward`」の `sticky`） |
| 国の指定（全体の `access`、`host_policies` の `access`、ルートの `access` の `deny_countries`・`allow_countries`）があれば `geo` もあります | 国を判定するデータベースが必要です |
| `rules.store.dir`、`records.dir`、`admin.store.dir`、`admin.control` のあるディレクトリは、互いに同じでなく、どれも他の中にありません。`admin.control` 自身は、前の 3 つの中にありません | 一方のローテーションや書き換えが、他方の内容を置き換えないようにするためです |
| `managed.dir` は、上の 4 つのディレクトリと同じでなく、どれの中にもなく、どれを含むこともありません | 同上 |
| `acme.challenge_dir` は、上の 5 つ（`managed.dir` を含みます）と同じでなく、どれの中にもなく、どれを含むこともありません。`managed` の無い設定でも同じです | `acme renew` は、チャレンジのファイルを置き換えて削除します。チャレンジの応答で、ほかのディレクトリの中のファイルを返さないようにするためです |
| `managed` のある設定では、`acme.account_key_file`・`acme.ca_file`、`admin.route` の `cert_file`・`key_file` は `managed.dir` の中にありません | `acme renew` が、managed ストアの中の名前を上書きしないようにするためです |
| `admin.listen` は、`proxy.listeners` と `status.listen` に重なりません | 同じポートを 2 つのリスナーでバインドできません |
| ルートの `records` が `required` なら、`records` があります | 残す先のファイルが必要です |
| `records.ship` があり、`records.keep` かルートの `records` に `required` があれば、`records.files ≥ 3` | ログ送信プロセスの遅れでリクエストを拒否するしきい値（ファイル `files − 2` 個分）が、0 にならないようにするためです |

- 時間の関係は、設定キーの名前から `_ms` を除いて書いています。

## リクエストボディの上限と検査する長さ

- 推奨値は、`max_body` が 100 MiB、`inspect_body` が 16 KiB です。
  `inspect_body` は検査の負荷を測定してから決め直す予定です。
  - 1 vCPU のホストでは、1 MiB 近い JSON の検査に約 7 秒かかりました。
  - 検査の時間が `verdict_wait_ms` を超えると、リクエストは 503 になります。
    503 を返した後も、検査プロセスはその検査が終わるまで CPU を使います。
  - さらに `stop_after_ms` を超えると、検査プロセスは停止され、再起動します。
    その間は、そのエンジンへのほかのリクエストも 503 になります。
    この再起動で、再起動の回数（`restarts`）も消費します。
- ボディが `inspect_body` 以内で終わるときは、全体をバッファリングして検査し、検査した形で転送します。
- 長いボディは先頭の `inspect_body` バイトだけを検査します。
  許可されたら、残りをクライアントが送るとおりにアップストリームへ流します（バッファリングしません）。
  - 先頭より後ろは検査しません。
  - 流すボディは、クライアントが使ったメッセージの区切り（framing。長さか chunked）のまま送ります。
- 検査除外のルートのボディは `inspect_body` 以内で終わればバッファリングして転送し、それより長ければ同じように流します。
- gzip のボディは、次のように扱います。
  - 検査するルート: 全体をバッファリングして伸長します。
    gzip のままの長さも伸長した長さも、`inspect_body` までです。
    ルートの `max_body` が `inspect_body` より小さいときは、`max_body` までです。
    どちらかの長さが上限を超えると 413 になります。
    gzip として読めないボディ、gzip の後ろにバイトが続くボディ、空の gzip のボディは 400 です。
    伸長したボディを `Content-Encoding` なしで検査し、そのまま転送します。
  - 検査除外のルート: 伸長せず、ほかのボディと同じに扱います。
    上限は gzip のままの長さで数えます。
- chunked のボディを流している途中で `max_body` を超えたときは、413 を返せません。すでにアップストリームへ送り始めているためです。
  アップストリームへのリクエストを切り、クライアントの接続を閉じて、ログに理由を書きます。
- 予算（`max_buffered_bytes`）の考え方は、次のとおりです。
  - ボディを流す 1 つのリクエストが検査の間に持つのは、先頭の `inspect_body`、検査カーネル用のコピー（先頭とヘッダーフィールド）、流すための小さなバッファー（32 KiB）です。
    判定が出た後は、先頭の `inspect_body` と 32 KiB のバッファーだけになります。
    ボディが長くても増えません。
    検査除外のルートには、検査カーネル用のコピーはありません。
  - この量は同時に進むリクエストの数だけ必要です。
    予算は同時に来ると見込む最大の数に合わせて決めます。
  - 予算とは別に、アップストリームの接続の読み込みバッファー（`upstream_max_head_bytes` まで）にも、流しているボディが入ります。
    この量はボディが長くても増えませんが、同時に流すリクエストの数だけ増えます。
  - HTTP/2 と HTTP/3 のウィンドウとバッファーも、予算の外です（上の `http2` と `http3`）。
- 大きなリクエストの送信時間に関わる設定は、次のとおりです。
  - `request_total_ms` は応答のヘッダー部が来るまでの時間の上限で、ボディを受ける時間も含みます。
    たとえば、100 MiB を 60 秒（`request_total_ms` 60000）で受けるには、約 14 Mbit/s が必要です。
    大きなリクエストを受けるなら、回線の速さに合わせて大きくしてください。
  - `upstream_header_ms` はボディの最後の断片をアップストリームへ渡してから数えます。
    アップストリームが大きなリクエストを長く処理するなら、大きくしてください。
  - ボディを流している間、クライアントからの読み込みの間隔は `body_read_ms` までです。

## ルールセットと世代

- 世代は、`rules import` が作るルールセットの一式です。
  世代を指すときは、フィンガープリント（マニフェストの SHA-256）を使います。
  作った後は、世代を変更しません。
- 世代は、ルールで検査するエンジンも持ちます。
  エンジンは `rules import --engine` で指定します。
  省略すると、設定の `kernel.default_engine` に書いたエンジンになります。`kernel.default_engine` を書かないときは `coraza` になります。
  このビルドに含まれるエンジンは、`coraza`（Coraza）と `modsecurity`（ModSecurity v3）です。
  同じファイルでも、エンジンが違えばマニフェストが変わり、別の世代（別のフィンガープリント）になります。
  `modsecurity` の世代をインポート、選択、起動できるのは、設定の `kernel.engines` に検査プロセスがあるときだけです。
- 下の「検査プロセスが追加する設定とルール」は、Coraza の世代の決まりです。
  ModSecurity の世代の決まりは、「ModSecurity の世代」を参照してください。
- ルールストアには、次のものがあります。
  - `generations/<fingerprint>/`: 世代
  - `current.<engine>`（`current.coraza`、`current.modsecurity`）: エンジンごとに選択した世代で、以前のバージョンが書いた `current` も読みます（下の「エンジンごとの選択中の世代」）
  - `current.<engine>.new`: 選択の途中で止まったときの残りで、次に同じエンジンの世代を選択するときに片付けます
  - `using/<fingerprint>`: 使用中の目印
  - `staging/`: インポートの途中のもの
  - `lock`: コマンドのロック
- ルールストアを変更できるのは、コマンドと管理プロセスのうち、一度に 1 つだけです。
  途中で止まったコマンドの残りは、次のコマンドが片付けます。
- フィンガープリントで検出できるのは、事故による破損と取り違えです。
  動作中のプロキシが保持しているフィンガープリントと中身が違う起動も検出します。
  一方、同じ OS ユーザーのプロセスがルールストアを書き換えることは防ぎません。検査プロセスも同じ OS ユーザーで動きます。
  フィンガープリントは再起動をまたいだ認証でもありません。
- 起動した後に、使っている世代のファイルが壊れると、検査プロセスの次の再起動が失敗します。
  ファイルがマニフェストと違うときは、exit 11 で失敗します。
  マニフェストが変わったときは、フィンガープリントの不一致で失敗します。
  どちらの場合も、検査カーネルは再起動しても直らない失敗として停止し、プロキシも停止します。

### 検知のみのモード

- `rules import --detect-only` で作った世代は、運用者のルールがブロックするはずだったリクエストも通します。
  このリクエストをアップストリームへ転送して応答を返すと、リクエストのログは、`class` が `forwarded`、`reason` が `detected by a rule` になり、`rule` にそのルールの ID が入ります。
  ブロックしないルール（`pass,log` など）に一致しただけのリクエストは、通常どおり許可したものとして、`reason` が `forwarded` で、`rule` はありません。
- `expose_waf_debug_headers` が有効なときは、このリクエストへのアップストリームの応答にも、知らせるルールの ID があれば WAF 検出ヘッダーが付きます。
  ブロックするはずだったルールの ID は最後です（下の「WAF 検出ヘッダー」）。
- ブロックする世代と同じルールのファイルを使い、違うのはブロックするかどうかだけです。
  最初はこの形で動かすことをおすすめします。
  誤検知を確認し、除外を追加してから、ブロックする世代をインポートし直します。
- 検知のみの世代でも、下の「検査プロセスが追加する設定とルール」のルールはブロックします。
  このブロックの応答には、`block_response` の本文が付くことがあります。
  運用者のルールがブロックするはずだったリクエストは通すので、`block_response` は使いません（アップストリームの障害の 502 には、`upstream_error_response` の本文が付くことがあります）。
- Coraza の検知のみの世代では、ルールの前と後に目印のルール（ID 4000010、4000011）を追加します。
  運用者のルールでこれを削除したりスキップしたりすると、そのリクエストは検査できないものとして 503 になります。
  知らせずにブロックしたり、そのまま通したりすることはありません。
  ModSecurity の世代では、目印のルールを追加しません。

### 検査プロセスが追加する設定とルール

Coraza の世代で、運用者のルールの後に検査プロセスが追加する次の設定とルールは、運用者のルールでは変更できません（ModSecurity の世代は、下の「ModSecurity の世代」を参照してください）。

- 検査エンジンは On で、ボディを読み、ボディの上限を超えたら拒否します。
  JSON の入れ子は 64 段までです。
- ルール ID 4000001〜4000004 は、検査プロセスが使います。
  順に、ボディの解析の失敗、引数の数の上限、URI の解析の失敗、切った XML のボディの解析の失敗でブロックするルールです（下の「XML のボディの検査」）。
  検知のみの世代では、4000010・4000011 も使います。
  運用者のルールで同じ ID を使うと、その世代のルールセットを組み立てられません。
  ブロックする世代では 4000010・4000011 を使っても組み立てられますが、検知のみの世代としてインポートし直せなくなるので、ブロックする世代でも使わないでください。
- 次のものを含むルールは受け付けません。
  最初の 2 つはディレクティブの名前で調べます。
  残りは、空白と引用符を除いた文字の並びで、大文字と小文字を区別せずに調べるので、`msg` の中の語にも一致します。
  - `Include`、`SecIgnoreRuleCompilationErrors`（引数が `Off` でも）
  - 名前が `SecAuditLog`・`SecDebugLog`・`SecUpload` で始まるディレクティブ
  - `ctl:ruleEngine`・`ctl:requestBodyAccess`・`ctl:requestBodyLimit`
  - `@inspectFile`・`@rbl`・`setenv:`
  - 変数の名前 `reserved_body_cut` と `reserved_xml_error`
  - 値の無い `setvar`（`setvar:tx.name`・`setvar:!tx.name`）と、マクロ `%{JSON}`（`%{JSON.name}` も）。どちらも、実行すると Coraza が異常終了します。
    変数を消すときも、`setvar:!tx.name=1` のように値を付けます。
    引用符の中のカンマも区切りと見るので、`setvar:'tx.a,b=1'` のように、名前にカンマがある `setvar` も受け付けません。
- 運用者のルールがボディの処理（`ctl:requestBodyProcessor` など）を変更したり、上のルールを実行時に外したりして、検査が終わったと検証できないリクエストは 503 になります。
  ModSecurity の世代で、ほかに検査できないものとして扱うリクエストは、「ModSecurity の世代」を参照してください。

### 運用者の責任範囲

- ブロックするルールを `ctl:ruleRemoveById`、`SecRuleRemoveById` などで意図的に外すことは運用者の判断に任せ、拒否はしません。
- ただし Coraza の世代では、`SecMarker` より後ろで `SecRuleRemoveByMsg` を使うと、Coraza が異常終了してルールセットを組み立てられません（exit 11）。
  CRS は `SecMarker` を多く使うので、`SecRuleRemoveByMsg` は CRS と一緒には使えません。
- ルールを意図せず飛ばす書き方のうち、インポートと検査プロセスが検出するのは、マーカーの事故（存在しないマーカーや、前にあるマーカーへの `skipAfter`、名前の打ち間違い）だけです。
- Coraza の推奨設定には、`REQBODY_ERROR`・`MULTIPART_STRICT_ERROR` を見るルール（200002、200003）があります。
  ボディを途中で切ると解析が失敗することがあるため、運用者がこれを追加すると、先頭で切ったボディもブロックします。
  - 検査プロセスのルール 4000001 は、切ったボディの解析の失敗ではブロックしません。切った XML のボディの解析の失敗は、ルール 4000004 がブロックします。
  - CRS 4.23.0 には、これに当たるルールはありません。
- CRS はデフォルトでは `application/<name>+json` のボディをブロックします。
  CRS 4.23.0 の既定の設定では、`application/soap+xml` は許可されますが、`application/atom+xml` など、ほかの `application/<name>+xml` はルール 920420 に一致します。
  プロキシが受け付ける型を CRS でも許可するには、インポートの前に、`crs-setup.conf` の `tx.allowed_request_content_type`（ルール 900220）に追加します。
  プロキシが 415 で拒否する型は、この設定では変更できません。

### ModSecurity の世代

`rules import --engine modsecurity` で作る世代は、libmodsecurity（ModSecurity v3.0.17）でリクエストを検査します。
検査プロセスは別の実行ファイル（`tukuyomi-inspector-modsecurity`）で、設定の `kernel.engines.modsecurity.inspector` に書きます（[ビルドと配置](../build/binary-deployment.ja.md)）。
インポートの手順、`--detect-only`、検査除外のルート、CRS のインポートは、Coraza の世代と同じです。
事前検証では、XML の `POST /` を除く 3 つのリクエストを検査します。

アップストリームごとにエンジンを選ぶ設定では、同じリクエストでも、エンジンによって結果が違うことがあります。
違いはこの節の後半にまとめています。
エンジンの選び方は、下の「検査エンジンの選択」を参照してください。

検査プロセスが追加する次の設定とルールは、運用者のルールでは変更できません。

- 検査エンジンは On、ボディの読み込みは有効、JSON の入れ子は 64 段までです。
  この 3 つは、検査プロセスが運用者のルールより先に設定します。
  ModSecurity は最初に設定された値を使うので、ルールに `SecRuleEngine`・`SecRequestBodyAccess`・`SecRequestBodyJsonDepthLimit` を書いても効きません。
- ボディと引数の上限は、ModSecurity には設定せず、検査プロセスが自分で数えます。
  引数の数は、クエリ、フォームのボディ、JSON のボディのそれぞれで 1000 までです。
  1000 を超えると、ルール 4000002 でブロックします。
  JSON のボディでは、値の数と、空でない配列の数を別々に数えます。
  multipart のボディは数えません。
- ルール ID 4000001〜4000011 は、検査プロセスのために空けてあります。
  運用者のルールが使うと、モードを問わず、その世代のルールセットを組み立てられません。
  ModSecurity の世代は、検知のみの世代でも、目印のルール（4000010、4000011）を追加しません。
- 検知のみの世代でも、検査プロセスはルール ID 4000001（ボディの解析の失敗）、4000002（引数の数の上限）、4000003（URI の解析の失敗）でブロックします。
  4000001 は、検査する長さで切ったボディではブロックしません。

インポートの事前検証では、検査プロセスがルールのファイルを読んで検証します。
受け付けないものがあると、検査プロセスは起動せず（exit 11）、インポートは失敗します。
理由の文とルールのファイルの名前は、標準エラーの `rules import: the inspector said:` の行に出ます。管理 API では、`trial` の `detail` に出ます。
ModSecurity が読める書き方でも、検証できる決まった書き方でなければ受け付けないため、害の無いルールも受け付けないことがあります。

受け付けないものは次のとおりです。

- ファイル: 行の終わりに CR があるもの（CRLF の改行）、NUL を含むもの、最後が改行で終わらないもの
- 書き方: 決まった書き方でないもの（たとえば、`phase:'request'` のようにフェーズを引用符で囲んだもの）
- ディレクティブ: 使えるのは、`SecRule`、`SecAction`、`SecDefaultAction`、`SecMarker`、`SecRuleRemoveById`・`SecRuleRemoveByTag`・`SecRuleRemoveByMsg`、`SecRuleUpdateTargetById`・`SecRuleUpdateTargetByTag`・`SecRuleUpdateTargetByMsg`、`SecRuleEngine`・`SecRequestBodyAccess`・`SecRequestBodyJsonDepthLimit`（受け付けますが効きません）、`SecComponentSignature`、`SecAuditEngine Off`、レスポンスボディのディレクティブ（`SecResponseBodyAccess`・`SecResponseBodyLimit`・`SecResponseBodyLimitAction`・`SecResponseBodyMimeType`・`SecResponseBodyMimeTypesClear`）です。
  ほかは受け付けません。たとえば、次のものです。
  - `Include`、名前が `SecRemoteRules` で始まるディレクティブ、`SecIgnoreRuleCompilationErrors`
  - 名前が `SecAuditLog`・`SecDebugLog`・`SecUpload` で始まるディレクティブ、`SecTmpSaveUploadedFiles`、`SecDataDir`、`SecTmpDir`
  - ボディと引数の上限を決めるディレクティブ（`SecRequestBodyLimit`・`SecRequestBodyNoFilesLimit`・`SecRequestBodyLimitAction`・`SecRequestBodyInMemoryLimit`・`SecArgumentsLimit`）
  - ModSecurity が知らないディレクティブ
- アクション: 使えるのは、`accuracy`・`allow`・`auditlog`・`block`・`capture`・`chain`・`ctl`・`deny`・`drop`・`expirevar`・`id`・`initcol`・`log`・`logdata`・`maturity`・`msg`・`multiMatch`・`noauditlog`・`nolog`・`pass`・`phase`・`redirect`・`rev`・`setrsc`・`setsid`・`setuid`・`setvar`・`severity`・`skip`・`skipAfter`・`status`・`t`・`tag`・`ver`・`xmlns` です。
  `exec` と `setenv` を含め、ほかは受け付けません。
  - `ctl` で使えるのは、`auditEngine`・`auditLogParts`・`forceRequestBodyVariable`・`parseXmlIntoArgs`・`requestBodyProcessor`・`ruleRemoveById`・`ruleRemoveByTag`・`ruleRemoveTargetById`・`ruleRemoveTargetByTag` です。
    `ruleEngine`・`requestBodyAccess`・`requestBodyLimit` を含め、ほかは受け付けません。
  - リクエストをブロックするアクション（`deny`・`drop`・`redirect`・`block`）と `nolog`・`noauditlog` を同じルールに書いたときは受け付けません。
    どのルールがブロックしたかが分からなくなるためです。
    `SecDefaultAction` に `nolog`・`noauditlog` や `skipAfter` を書くことも受け付けません。
  - `skipAfter` が指す `SecMarker` が、その後ろ（同じファイルか、後に読み込むファイル）に無いときは受け付けません。
- 演算子: `@inspectFile`・`@rbl`・`@validateDTD`・`@validateSchema`・`@fuzzyHash`・`@geoLookup`・`@gsbLookup`・`@rsub`・`@validateHash` は受け付けません。
  ファイルを読む演算子（`@pmFromFile`・`@pmf`・`@ipMatchFromFile`・`@ipMatchF`）は、ルールセットの中にあるファイルを英数字・`.`・`_`・`-` だけのパスで書いたときだけ使えます。
  パスは、ルールセットの中のパス（`rules/<name>` など）か、そのルールファイルがあるディレクトリからのパスです。
- 変数と長さ: 変数 `ENV` は受け付けません。
  1 つの変数の並びは 256 個まで、`chain` でつなぐルールは 64 個までです。
- 文字の並び: 上の読み取りとは別に、ルールの文字から空白と引用符を除いて並びを探します。
  探す並びは `ctl:ruleEngine`・`ctl:requestBodyAccess`・`ctl:requestBodyLimit`・`exec:`・`setenv:`・`@inspectFile`・`@rbl`・`@validateDTD`・`@validateSchema`・`@fuzzyHash` です。
  大文字と小文字は区別せず、`msg` の中にあっても受け付けません。
- 読み取りとの不一致: 検査プロセスは、ModSecurity が組み立てたルールと、読み取った内容を照合します。
  一致しないルールは受け付けません。

Coraza の世代と同じく、ブロックするルールを `ctl:ruleRemoveById` や `SecRuleRemoveById` などで意図的に外すことは運用者の判断に任せ、拒否はしません。

同じルールとリクエストでも、Coraza の世代と結果が違うことがあります。
違うところは次のとおりです。

1. 検知のみの世代では、運用者のルールがリクエストをブロックすると判定した後、ModSecurity はそのフェーズに残っているルールだけをスキップします。
   ログの `rules`（一致したルール）と `score` は、Coraza の世代より短く、小さくなることがあります。
   そのため、`X-WAF-RuleIDs` に並ぶ ID の数も、Coraza の世代より少なくなることがあります。
2. 検査する長さで切ったボディの解析が失敗したとき、ModSecurity は解析が止まった所から後のボディをルールに渡しません。
   `Content-Type` のパラメーターのせいで解析が始まらないときは、ボディを何も渡しません。たとえば、`Boundary=` を大文字で書いたときです。
   切っていないボディは、解析が失敗すれば 4000001 でブロックします。
3. 入れ子が 62〜64 段の JSON のボディは、ModSecurity ではブロックされず、Coraza ではブロックされます。
   65 段からは、どちらもブロックされます（決まりの上限は 64 段です）。
4. リクエストをブロックするルールのうち、`multiMatch` を付けたものがブロックしたリクエストは、ModSecurity ではすべて検査不能として扱われます。
   リクエストをブロックする `SecAction` のうち、`msg` の無いものがブロックしたリクエストも同じです。
   これらのリクエストは 503 になり、プロキシは通しません。
5. `ARGS:/re/` のように変数の選択に書いた正規表現が失敗しても、ModSecurity は失敗の目印を残さないため、リクエストは検査不能として扱われません。
6. `@verifyCC`・`@verifyCPF`・`@verifySSN` の失敗も、5 と同じく、失敗の目印を残しません（CRS はこれらを使いません）。
   `@rx` の失敗は検査不能として扱います。
7. JSON のボディの値は、`ARGS` にだけ入り、`ARGS_POST` には入りません（CRS は `ARGS` を読みます）。
8. `REQUEST_URI` は、`%XX` をデコードした URL です（デコードする前の形は `REQUEST_URI_RAW`）。
   パスの中に `%XX` でエンコードした攻撃があると、`REQUEST_URI` を見るルールは、Coraza の世代では一致しなくても ModSecurity の世代では一致することがあります。
9. 終わりの境界が無い multipart のボディは、ModSecurity ではボディの解析の失敗として、4000001 でブロックします。切ったボディは除きます。
   Coraza は通します。
10. 空でない XML の型のボディは、Coraza の世代では検査しますが、ModSecurity の世代へ向かうルートは 415 で拒否します（下の「XML のボディの検査」）。

Coraza の世代と違い、ModSecurity の世代では次のリクエストが検査不能として扱われ、503 になります。

- ルールの正規表現が失敗したか、マッチ回数の上限に達したリクエスト（5 と 6 のものを除く）
- 境界が空の multipart のボディ（`boundary=` や `boundary=""`）。
  ModSecurity はこのボディを何も解析せず、そのことも通知しないためです。
- `Content-Type` を 2 つ以上持つ、空でないボディ。
  なお、このボディはプロキシが先に 415 で拒否するので（「ボディの型」）、検査プロセスまでは届きません。

ボディの処理を変更するなどして、検査が終わったと検証できないリクエストが 503 になるのは、Coraza の世代と同じです（「検査プロセスが追加する設定とルール」）。

### 検査エンジンの選択

アップストリームごとに、リクエストを検査するエンジンを選べます。
エンジンは `coraza` と `modsecurity` です。

- エンジンはアップストリームの `engine` で選びます。
  `engine` を省略したアップストリームは、デフォルトのエンジンで検査します。
  デフォルトのエンジンは `kernel.default_engine` に書いたエンジンです。`kernel.default_engine` を書かないときは `coraza` になります。
  `rules import` の `--engine` を省略したときのエンジンも、デフォルトのエンジンです。
  書き方と受け付けない値は、上の「`forward`」と「`kernel`」を参照してください。
- リクエストは行き先のアップストリームが使うエンジンで検査します。
  使うのはそのエンジンの検査カーネルだけで、別のエンジンへは回しません。
  その検査カーネルが使えないときは、503 で応答します。
- エンジンによって、同じリクエストでも検知の結果が違うことがあります（「ModSecurity の世代」を参照してください）。
- あるエンジンで選択中の世代が検知のみのモードなら、そのエンジンを使うアップストリームでは、運用者のルールがブロックするはずだったリクエストもブロックしません。
  起動、リロード、`config check` のときに、そのアップストリームごとに `upstream <name>: engine <engine>, mode detect` の行を出します。行は `start:`・`reload:`・`config check:` で始まります。

管理画面のルート:

- `managed` のある設定では、管理画面のルート（`admin.route`）は、デフォルトのエンジンで検査します。
- デフォルトのエンジンの世代には、インポートのルートを検査除外のルートにした世代を使います。
  理由と、デフォルトのエンジンを変更するときの扱いは、[管理リファレンス](admin-reference.ja.md) の「インポートのルートを検査除外にする」を参照してください。
- `managed` の無い設定では、管理プロセスへ転送するアップストリームへのリクエストは、そのアップストリームのエンジンで検査します（上の「`admin`」）。

同じアドレスのサーバー:

- 同じアドレスのサーバーを持つアップストリームどうしで、エンジンが違う設定は受け付けません（`two upstreams with a server at the same address have different engines`）。
  これを許すと、クライアントが `Host` を選ぶだけで、同じサーバーへ届くアップストリームのうち最も弱いエンジンやモードのものを通れてしまうためです。
- アドレスの比べ方は、次のとおりです。
  - IP リテラルで書いたサーバーは、IP アドレスの正規の形とポートで比べます。
    IPv6 の形で書いた IPv4 アドレスは、IPv4 アドレスと同じとみなします。
  - 名前で書いたサーバーは、名前とポートで比べます。
    同じ IP アドレスを指す別の名前は、同じアドレスだと見分けられません。
    別の名前で同じサーバーへ届くアップストリームは、運用者が同じエンジンにそろえてください。

起動するエンジン:

- プロキシは、選択中の世代があり、設定に検査プロセスがあるエンジンをすべて起動します。
  デフォルトのエンジンが先で、ほかは名前の順です。
  どのアップストリームも使わないエンジンも起動します。
- デフォルトのエンジンとアップストリームのエンジンには、選択中の世代が必要です。
  無ければ、起動も `config check` も `rules store refused: no generation is chosen` で受け付けません。
- デフォルトのエンジンに選択中の世代が無く、ほかのエンジンにはあるときは、`rules store refused: no generation is chosen for kernel.default_engine, but one is chosen for another engine` で受け付けません。
  以前のバージョンで ModSecurity の世代を選択していたホストを更新したときなどに、この状態になります。
  `kernel.default_engine` を書くか、デフォルトのエンジンの世代を選択します（下の「バージョンの更新」）。
- 一度起動したエンジンは、`rules deactivate` を実行しても、プロキシが停止するまで止まりません。

プロセスの数とメモリの目安:

- 常時稼働するプロセスは、プロキシが 1 つと、起動したエンジンごとの検査プロセスが 1 つずつです。
  Coraza だけを起動しているときは、検査プロセスは 1 つです。
- 検査プロセスは次のときに増えます。
  - 世代の切り替えの間は、そのエンジンの検査プロセスが 1 つ増えます。
    切り替えはプロキシ全体で同時に 1 つだけなので、増えるのは 1 つまでです。
    プロキシの子プロセスである検査プロセスの数は、最大でも起動したエンジンの数に 1 を加えた数です。
  - 事前検証（`rules import` と管理 API のインポート）は、検査プロセスを 1 つ起動します。
- 管理プロセスとログ送信プロセスは、これとは別のプロセスです。

メモリの目安は、検査プロセスを 1 つずつ測った値、それらを足し合わせた目安、2 つのエンジンを起動したときの測定値の 3 つに分けて書きます。
単位は MiB で、値はホストとリクエストの内容によって変わります。

- 検査プロセスを 1 つずつ測った値です。
  このバージョンと同じ検査プロセスの実行ファイル、CRS 4.23.0、4 つの論理 CPU と 8 GiB のメモリを持つ Linux ホストで、エンジンを 1 つだけ起動して測りました。

  | プロセス | 起動の直後 | 16 KiB までのリクエストの後 | 1 MiB のボディを流した後 |
  |---|---|---|---|
  | Coraza の検査プロセス | 約 57 | 約 69 | 約 110〜112（最大 約 125）。この後も下がりません |
  | ModSecurity の検査プロセス | 約 43 | 約 43 | 約 43（最大 約 52） |

  1 MiB のボディの列は、`proxy.inspect_body` を 1 MiB にして、1 MiB のボディを流した値です。
  `inspect_body` が推奨値の 16 KiB のときは、16 KiB までのリクエストの後の値が当てはまります。
- 足し合わせた目安です。
  上の値のうち同じ条件の値を足したもので、測った合計ではありません。プロキシは含みません。
  - 2 つのエンジンを起動しているときは、通常のリクエストで約 100〜112（Coraza の約 57〜69 と、ModSecurity の約 43 の合計）です。
    1 MiB のボディを流している間の最大は約 178 です。
  - 世代の切り替え 1 回と事前検証 1 回が重なったときの最悪は、通常のリクエストで約 240、1 MiB のボディを流している間の最大で約 305 です。
    約 240 と約 305 には、仮定した値が含まれます。
    事前検証を行うプロセスの本体は、プロキシの起動の直後と同じ約 9 と仮定しました（測っていません）。
- 2 つのエンジンを起動したときの測定値です。
  Core Rule Set の世代を 2 つのエンジンに選択し、通常のリクエストと SQL インジェクションのリクエストを数回ずつ流しました。
  その後の常駐メモリ（VmRSS）は、プロキシが約 10、Coraza の検査プロセスが約 52、ModSecurity の検査プロセスが約 43 でした。
  1 つずつ測った値とは、測った条件（世代とリクエスト）が違うので、同じ値にはなりません。
  1 MiB のボディは流していません。
  世代の切り替えの間は、検査プロセスの数が 2 つから最大 3 つに増えました。

どのアップストリームも使わないエンジン:

- 試しに ModSecurity を起動するときなど、どのアップストリームも使わず、デフォルトのエンジンでもないエンジンがあります。
  そうしたエンジンでも、検査カーネルが失敗するとプロキシ全体が停止し、`stop: the kernel failed, engine <engine>: <reason>` の行を出して exit 1 になります（上の「`kernel`」）。
  たとえば、`kernel.restarts` が 0 のときにそのエンジンの検査プロセスを SIGKILL で止めると、`stop: the kernel failed, engine <engine>: BudgetExhausted` の行を出して停止します。
- 試した後は、`rules deactivate` でそのエンジンの選択を解除します。
  解除すると、次の再起動から、そのエンジンは起動しません。
  動作中のプロキシは起動したエンジンを止めないので、止めるには再起動します（下の「エンジンごとの選択中の世代」）。

デフォルトのエンジンを変更する手順:

デフォルトのエンジンを変更すると、`engine` を省略したアップストリームの検査エンジンも変わります。
変えたくないアップストリームには、先に今のエンジンを `engine` に書いておきます。
`kernel` は動作中に変更できません。`kernel.default_engine` はプロキシを再起動して変更します。

コマンドはサービスの OS ユーザーで実行してください。
次の例は、`managed` のある設定で、デフォルトのエンジンを `coraza` から `modsecurity` に変更する手順です。

```text
tukuyomi-proxy rules import <config> --engine modsecurity --crs <crs-dir> --rules <rules-file> --routes <routes-file>   # 新しいデフォルトのエンジンの世代。まだ選択しない
tukuyomi-proxy managed import <config> <document>         # 全部のアップストリームに、今のエンジンを engine に書いたバージョン
tukuyomi-proxy managed activate <config> <version>        # 上で作ったバージョンを選択する
kill -HUP <proxy-pid>
   reload: configuration replaced <sha256> managed <version>
tukuyomi-proxy rules activate <config> <fingerprint>      # 新しいデフォルトのエンジンの世代。SIGUSR1 は送らない
tukuyomi-proxy rules list <config>                        # current の印が 2 行（Coraza の世代と ModSecurity の世代）
（設定ファイルの kernel に "default_engine": "modsecurity" を書く）
tukuyomi-proxy config check <config>                      # accepted
（プロキシと管理プロセスを再起動する）
   start: rules engine modsecurity
   start: rules engine coraza
```

- 新しいデフォルトのエンジンの世代は、最初の `rules import` で作ります。
  その世代にも、管理画面の Host での CRS の調整と、インポートのルートを検査除外にするルートを入れます。
  詳しくは、[管理リファレンス](admin-reference.ja.md) の「管理画面の Host での CRS の調整」と「インポートのルートを検査除外にする」を参照してください。
- その世代は `kernel.default_engine` を書く前に選択します。
  SIGUSR1 を送らない間は、そのエンジンは起動せず、プロキシは稼働を続けます。
- 世代を選択する前に `kernel.default_engine` を書いて `config check` を実行すると、`rules store refused: no generation is chosen for kernel.default_engine, but one is chosen for another engine`（exit 1）で受け付けません。
  起動も同じ文で受け付けません。
- `config check` が `accepted` でも、動作中のプロキシに SIGHUP を送ると、`reload: configuration refused: kernel cannot change while running` で拒否されます。変更するには再起動します。
- 再起動の後の `start: rules engine` の行は、デフォルトのエンジンのものが先に出ます。
  管理画面のルートへのリクエストは、新しいデフォルトのエンジンで検査します。
  `engine` を書いたアップストリームへのリクエストは、書いたエンジンで検査します。
  どのエンジンで検査したかは、リクエストのログの `engine` に出ます。
- 管理プロセスも設定ファイルの `kernel.default_engine` を読むので、プロキシと一緒に再起動します（[管理リファレンス](admin-reference.ja.md) の「管理画面」）。

### エンジンごとの選択中の世代

ルールストアは選択中の世代をエンジンごとに 1 つ持ちます。

- ファイルは `current.coraza` と `current.modsecurity` です。
  内容は、世代のフィンガープリント（64 桁の小文字の 16 進数）と改行で、65 バイトです。
- `rules activate <config> <fingerprint>` はその世代のエンジンの `current.<engine>` を書きます。
  `current.<engine>.new` に書いて同期してから置き換えるので、途中で止まっても、中途半端な内容は読まれません。
  途中で止まったときに残る `current.<engine>.new` はどこからも読まれず、次に同じエンジンで実行した `rules activate` が消します。
- `rules list` はエンジンごとの選択中の世代に `current` の印を付けます。
  2 つのエンジンの世代を選択しているときは、印は 2 行に付きます。

以前のバージョンが書いた `current`:

- このバージョンは `current` を書きませんが、以前のバージョンが書いた `current` は、同じエンジンの選択中の世代として読みます。
  エンジンに `current.<engine>` が無く、`current` が指す世代がそのエンジンの世代なら、その世代がそのエンジンの選択中の世代です。
- `rules activate` は `current.<engine>` を書いた後に、同じエンジンの世代を指す `current` を消します。
  `current` が消えるので、このバージョンで選択した後は、以前のバージョンはそのエンジンの選択中の世代を読めません（下の「バージョンの更新」）。
- 同じエンジンについて `current` と `current.<engine>` の両方があり、別の世代を指しているときは、どちらも選ばずに `the current generation records of the engine disagree` で受け付けません。
  `rules list`、`config check`、起動、SIGUSR1 のどれも同じです。
  以前のバージョンで選択し直したときなどに、この状態になります。
  `rules activate` でそのエンジンの世代を選択し直すと、`current.<engine>` を書いて `current` を消すので、元に戻ります。
- `current.<engine>` が別のエンジンの世代を指しているときと、ファイルの内容が正しくないときは、`the current generation record is broken` で受け付けません。
  ファイルを読めないときは、`the current generation record cannot be read` で受け付けません。

`rules deactivate <config> <engine>`:

- そのエンジンの選択を解除します。
  `current.<engine>` と、同じエンジンの世代を指す `current` を消し、解除した世代を `<fingerprint> deactivated` の行に出します。
  次の再起動から、そのエンジンは起動しません。
- 動作中のプロキシは起動したエンジンの検査カーネルを止めません。
  そのエンジンはプロキシを再起動するまで稼働します。
  再起動までの SIGUSR1 では、`reload: rules store refused: no generation is chosen` の行が出ます（上の「SIGUSR1（世代の切り替え）」）。
- このコマンドは、設定ファイルと、managed ストアの選択中のバージョンを読みます。
  そのエンジンがデフォルトのエンジンか、どれかのアップストリームが使うエンジンなら、`rules deactivate: the configuration uses the engine` の行を出して受け付けません（exit 1）。
  エンジンに選択中の世代が無いときも、`rules deactivate: no generation is chosen` の行を出して受け付けません（exit 1）。
- `managed` のある設定で、選択中のバージョンを読めないなどの理由で設定を受け付けないときは、`rules deactivate: configuration refused: <reason>` の行を出します（exit 2）。
  `rules` のコマンドのうち、managed ストアを読むのは、このコマンドだけです。

稼働していないエンジンを使うアップストリームを書く順:

アップストリームに、選択中の世代はあるが稼働していないエンジンを書くときの順です。たとえば、起動のときに ModSecurity の世代を選択していなかった場合です。
リロードは検査プロセスを起動せず、稼働していないエンジンを使うアップストリームを拒否します。
このようなエンジンをアップストリームに書くときは、先に SIGUSR1 でそのエンジンを起動します。
次の例では、`managed` のある設定で、Coraza だけを起動しているプロキシに ModSecurity のアップストリーム `mod` を追加します。

```text
tukuyomi-proxy rules activate <config> <fingerprint-modsecurity>   # ModSecurity の世代を選択する。SIGUSR1 はまだ送らない
tukuyomi-proxy managed activate <config> <version>                 # アップストリーム mod を書いたバージョン。ModSecurity の世代が選択中なので通る
kill -HUP <proxy-pid>
   reload: SIGHUP
   reload: configuration accepted
   reload: configuration refused: the engine of an upstream is not ready (upstream mod)
kill -USR1 <proxy-pid>                                             # ModSecurity が起動する
   reload: SIGUSR1
   reload: generation <fingerprint-coraza> is already running
   reload: starting generation <fingerprint-modsecurity>
   reload: rules engine modsecurity
   reload: rules mode block
   reload: rules routes 0
   reload: generation <fingerprint-modsecurity> is ready, switched
kill -HUP <proxy-pid>
   reload: SIGHUP
   reload: configuration accepted
   reload: configuration replaced <sha256> managed <version>
```

- 最初の SIGHUP は、ModSecurity が稼働していないので拒否されます。
  プロキシは前の設定のまま稼働を続け、`tukuyomi_config_reloads_total` の `refused` が 1 増えます。
- 先に SIGUSR1 で ModSecurity を起動してから SIGHUP を送れば、リロードは拒否されません。
- バージョンのアップストリームが使うエンジンに選択中の世代が無いと、`managed activate` はバージョンを選択せずに拒否します（上の「`managed`」）。
  `rules activate` を先に実行するのはこのためです。

### 検査除外のルート

`rules import --routes <file>` のファイルは、次の形の JSON の配列です。

```json
[
  {"host": "app.example.com", "path": "/api/uploads", "action": "bypass"}
]
```

- `host` は省略できます。ほかの設定キーは受け付けません。
  `action` に書けるのは `bypass` だけです。
- ルートに一致するリクエストは、検査せずにアップストリームへ転送します。
  応答には、WAF 検出ヘッダーを付けません。
  - プロキシが自分で行う検証（ヘッダー部、ボディのサイズの上限）は、その前に行います。
    ボディの型は検証しません（下の「ボディの型」）。
  - アップストリームは、検査除外のルートではなく、`forward` のルートかデフォルトのアップストリームで選びます。
    次のリクエストは、検査除外のルートに一致しても、応答は変わりません。
    - そこで 404・403・421 になるリクエスト
    - 全体の `access` と `rate_limit`、ホストごとの設定で拒否されるリクエスト（403・429）
    - 管理画面のルート（`admin.route`）で拒否されるリクエスト（421・404・403）
  - 検査のスロットを使わないので、検査が混んでいるときや、検査プロセスが止まっているときも通ります。
- ルートはエンジンの世代ごとに効きます。
  リクエストに適用されるのは、そのリクエストを検査するエンジン（リクエストのアップストリームのエンジン）で稼働中の世代のルートだけです。
  ほかのエンジンの世代にあるルートでは、そのリクエストは検査除外になりません。
- `path` と `host` の形と一致の方法は `forward` のルートと同じで、ほかに次の決まりがあります。
  - `path` を `/` だけにすることはできません。すべてのリクエストの検査を外してしまうためです。
    `path` は 2〜255 バイトで書きます。
  - `host` にワイルドカードは書けません。
  - `path_regex` と `priority` は書けません。どちらも、間違えると、検査すべきリクエストの検査を外してしまうためです。
  - 1 つの世代で 256 個までです。
    `host` と `path` の同じ組み合わせは書けません。
- `host` を持つ検査除外のルートは、末尾が `.` の `Host`（`app.example.com.`）には一致しないので、そのリクエストは検査します。
  アップストリームがそれを別のホストとして解釈するかもしれないためです。
  `host` を持たないルートは、末尾が `.` の `Host` にも一致します。
- パスの読み方が複数あるリクエスト（「`access` を使うときの注意」に挙げた形）は、検査除外のルートに一致しないので、検査します。
- ルートは世代のマニフェストに入り、フィンガープリントの一部になります。
  動作中のプロキシはエンジンの世代を切り替えるときに、そのエンジンのルートも切り替えます。

## managed 設定

managed 設定は、設定の一部を設定ファイルの外にある managed ストアに、バージョンとして保存する仕組みです。
対象は、サイト（ホストと証明書）、アップストリーム、ルート、デフォルトのアップストリーム、全体のアクセス制御とレート制限、ホストごとの設定、WAF 検出ヘッダーの設定（`expose_waf_debug_headers`）、ブロック時とアップストリーム障害時の応答本文（`block_response`、`upstream_error_response`）です。
これらを管理画面と管理 API から編集して、動作中のプロキシに反映できます（[管理リファレンス](admin-reference.ja.md) の「managed 設定の操作」）。

使い始めるには、設定ファイルに `managed` を書きます。
`managed` の無い設定ファイルは、これまでと同じように読みます。
コマンドについては、上の「`managed`」を参照してください。

### managed 設定を使うかどうか

managed 設定を使うと、できることが増える代わりに、必要なことも増えます。

managed 設定でできることは、次のとおりです。

- **管理画面と管理 API で編集し、反映する**: 上に挙げた設定を検証してから保存して、動作中のプロキシに反映できます。
  反映では、プロキシがそのバージョンで設定をリロードできた後にだけ、選択中のバージョンを進めます。
  反映でプロキシが拒否したバージョンが、次の起動で使われることはありません（下の「反映」）。
- **保存したバージョンが残る**: 前のバージョンに戻せます（ロールバック、名前を指定した反映）。
- **変更の記録を残す**: 管理画面と管理 API からの反映は管理プロセスの変更履歴に、操作は監査ログに残ります（[管理リファレンス](admin-reference.ja.md) の「設定の変更履歴」と「監査ログ」）。
  コマンドでの変更はどちらにも残りません。

その代わりに、次のことが必要になります。

- **設定ファイルに書けなくなる設定キーがある**: `forward` に書けるのは `resolve_timeout_ms` だけになります。
  TLS のリスナーの `certificates`、全体の `access`・`rate_limit`、`host_policies`、`expose_waf_debug_headers`、`block_response`、`upstream_error_response` も書けません。書くと、設定を受け付けません。
  これらはバージョンに書きます。
- **設定に `admin` があれば、管理画面のルートが必須**: 管理画面のルート（`admin.route`。上の「`admin`」）はプロキシが作ります。
  このルートには、全体の設定もホストごとの設定も適用されません。
  適用されるネットワークの制限は、`admin.route.access` の `allow_cidrs` だけです。
- **`managed` を追加するときと外すときは、再起動が必要**: `managed` の有無と `managed.dir` は、動作中に変更できない設定キーです。
  設定のリロードで変更しようとしても、拒否されます。
  変更するときは、プロキシと管理プロセスを再起動します。
- **デフォルトのエンジンの世代に、検査除外のルートが必要**: 管理画面のルートへのリクエストも、デフォルトのエンジンで WAF の検査を受けます。
  管理画面からの検証と保存のリクエストは、証明書と秘密鍵や、応答本文の HTML を含むことがあるため、ブロックする世代ではブロックされるおそれがあります。
  デフォルトのエンジンの世代には、この 2 つのパスを検査除外のルートにした世代を使います（[管理リファレンス](admin-reference.ja.md) の「managed 設定を使う場合の管理画面のルート」）。
  デフォルトのエンジンを変更するときは、新しいデフォルトのエンジンの世代にも、同じルートを入れます（上の「検査エンジンの選択」）。
- **ACME のサイトの証明書を置く場所**: ACME で発行するサイトの証明書チェーンと秘密鍵は、設定ファイルに書いたパスではなく、managed ストアの `acme/` に置きます（下の「ACME のサイト」）。
- **ログ送信プロセスのビルド**: ログ送信プロセスも設定ファイルを読みます。
  `managed` を知らない前のビルドは、未知の設定キーのある設定ファイルを受け付けず、起動しません（下の「ログ送信プロセスの起動」）。
  ログ送信プロセスを使うなら、プロキシと同じビルドに入れ替えてから、設定ファイルに `managed` を書いてください。
  `kernel.default_engine` とアップストリームの `engine` も前のビルドにとっては未知の設定キーなので、同じビルドに入れ替えてから書いてください（下の「バージョンの更新」）。

設定をファイルだけで管理し、管理画面から変更しないなら、`managed` は必要ありません。

### managed ストアとバージョン

ここでは、managed ストアの置き方と中身、バージョンの形を説明します。

設定キー `managed` が持つのは、`{"dir"}` だけです。
`dir` は managed ストアのディレクトリで、3840 バイトまでの絶対パスで書きます。

- **ディレクトリの条件**: シンボリックリンクではないディレクトリであること、所有者がプロキシの OS ユーザーであること、グループとその他のユーザーに権限が無いこと（0700）です。
  開くたびに検証し、条件に合わなければ受け付けません。
  このディレクトリはプロキシもコマンドも作らないので、先に作っておきます。
- **ほかのディレクトリとの関係**: ルールストア、`records.dir`、管理データの保存先（`admin.store.dir`）、制御ソケットのあるディレクトリ、`acme.challenge_dir` とは、同じディレクトリにできません。
  どちらかがもう一方の中にある配置もできません。
  `acme.account_key_file`・`acme.ca_file` と、管理画面のルートが使う証明書と秘密鍵のファイルは、managed ストアの中に置けません（上の「値どうしの関係」）。

managed ストアの中身は次のとおりです。

| 名前 | 内容 |
|---|---|
| `versions/<version>.json` | バージョン。1 MiB まで |
| `files/<sha256>` | バージョンが指す証明書チェーン、秘密鍵、アップストリームの CA のファイル。1 MiB まで |
| `acme/<hosts-sha256>/chain`、`acme/<hosts-sha256>/key` | ACME のサイトの証明書チェーンと秘密鍵（下の「ACME のサイト」） |
| `current` | 選択中のバージョンの SHA-256（64 桁の 16 進数）と改行 |
| `lock` | managed ストアを変更するコマンドと管理プロセスが持つロック |

- バージョンとファイルの名前は、内容の SHA-256（64 桁の小文字の 16 進数）です。作った後は変更しません。
  読むたびに名前と内容を照合し、合わないものは使いません。
- `versions/` と `files/` は、無ければインポートのときに作ります。
  `acme/` は、無ければ `acme renew` が作ります（どれも 0700）。
- バージョン、ファイル、`current` は、`.new` の名前で書き込んで同期してから置き換えるので、途中で止まっても、読む側は前のものか新しいものを丸ごと読みます。
- バージョンとして受け付けるのは、決まった書き方（空白の無い JSON で、オブジェクトの設定キーをバイト順に並べたもの）だけです。
  同じ内容は、いつも同じ名前のバージョンになります。
  バージョンは手で書かず、`managed import` か管理画面で作ります。
- `managed list` の時刻は、バージョンのファイルの更新時刻です。

バージョンは次の形の JSON です。

```text
{"sites": [..], "upstreams": {..}, "routes": [..], "default_upstream": "..", "access"?: {..}, "rate_limit"?: {..}, "host_policies"?: [..], "expose_waf_debug_headers"?: true, "block_response"?: {..}, "upstream_error_response"?: {..}}
```

- `upstreams`、`routes`、`default_upstream`、`access`、`rate_limit`、`host_policies`、`expose_waf_debug_headers`、`block_response`、`upstream_error_response` の形と決まりは、`managed` の無い設定ファイルと同じです（上の「`forward`」と、下の「アクセス制御とレート制限」）。受け付けないときの文も同じです。
  違うのは次の 2 点です。
  アップストリームの `tls` は `{"ca", "server_name"?}` と書き、`ca` には managed ストアの `files/` にあるファイルの SHA-256 を書きます。
  ホストごとの設定の `hosts` には、管理画面のルートのホスト（`admin.route.host`）を書けません。そのホストを含む `*.` のホストはかまいません。
  アップストリームの `engine` は、`forward` と同じ形で書けます。
- `sites` はサイトの一覧で、0〜64 個です。
  サイトは `{"name", "hosts", "certificate"}` と書きます。
  - `name` はアップストリームの名前と同じ決まり（1〜64 文字の英数字・`-`・`_`）で書き、サイトどうしで同じ名前は書けません。
  - `hosts` は 1〜64 個で、リスナーの証明書の `hosts` と同じように書きます（名前か、`*.` と名前）。
    同じホストを 2 つのサイトに書くことはできません。
  - `certificate` は、`{"chain", "key"}`（managed ストアの `files/` にある証明書チェーンと秘密鍵の SHA-256）か、`{"acme": {"renew_before_days"}}`（下の「ACME のサイト」）のどちらかです。
- バージョンにパスは書きません。
- バージョンは設定ファイルと合わせて検証します。
  - アップストリームの `engine` は、設定ファイルの `kernel`（`engines` と `default_engine`）と合わせて検証します。
    `engine` を省略したアップストリームは、`kernel.default_engine` のエンジンになります。
  - 管理画面のルートのホスト（`admin.route.host`）は、サイトの `hosts` にも、ルートの `host` にも書けません。
    管理画面のルートが先に一致するため、`*.` のサイトがそのホストを含むのはかまいません。
  - アップストリームのサーバーには、名前を解決したアドレスも含めて、`admin.listen` のアドレスを使えません。
  - TLS のリスナーがあれば、サイトか管理画面のルートの証明書が 1 つ以上必要です。
- どの TLS のリスナーも、管理画面のルートとすべてのサイトが持つ証明書から、クライアントが SNI で指定したホストに合う証明書を選びます。
  `*.` で含む証明書より先に、ホストと同じ名前の証明書を選びます。

`managed import` に渡す文書はバージョンと同じ形で、ファイルを SHA-256 ではなくパスで書きます。
サイトの `certificate` は `{"chain_file", "key_file"}` か `{"acme": {..}}`、アップストリームの `tls` は `{"ca_file", "server_name"?}` と書きます。
パスは 3840 バイトまでの絶対パスです。
文書の大きさは 1 MiB までで、空白などの書き方は自由です。

- コマンドは、文書が指すファイル（1 MiB までの通常のファイル）を 1 回ずつ読み、プロキシと同じように検証します。
  証明書チェーンと秘密鍵が対応していて、サイトのホストを含むこと、CA のファイルが使えることを確認します。
  検証に通れば、ファイルを `files/` に置き、それを SHA-256 で指すバージョンを `versions/` に置きます。
- インポートした後は、文書と、文書が指すサイトの証明書チェーン・秘密鍵・CA のファイルは使いません。
  managed ストアにコピーしてあるので、削除してかまいません。

管理画面と管理 API で変更したときの変更履歴は、管理プロセスが別に持ちます（[管理リファレンス](admin-reference.ja.md) の「設定の変更履歴」）。

### managed 設定での初回起動

`managed` のある設定で、初めてプロキシを起動するまでの手順です。

選択中のバージョンが無いと、起動も `config check` も拒否されます（`config check: managed store refused: no managed version is chosen`、exit 1）。
起動の前に、バージョンをインポートして選択しておきます。
それ以外の手順は、[ビルドと配置](../build/binary-deployment.ja.md) の「初回起動の手順」と同じです。

ここで例にする構成は次のとおりです。

- リダイレクトのリスナーと TLS のリスナー
- ファイルの証明書を持つサイト 1 つ
- アップストリーム 1 つ
- 管理画面のルート

ACME のサイトについては、下の「ACME のサイト」を参照してください。

1. ディレクトリを作ります。
   [ビルドと配置](../build/binary-deployment.ja.md) の「OS ユーザーとディレクトリ」にある表のディレクトリに加えて、managed ストアのディレクトリを 0700 で作ります。

   ```bash
   sudo install -d -m 0700 -o tukuyomi -g tukuyomi /var/lib/tukuyomi-core/managed
   ```

2. 証明書のファイルを置きます。
   - 管理画面のルートの証明書と秘密鍵（例: `/var/lib/tukuyomi-core/tls/admin.pem`・`admin.key`）。
     設定ファイルではこのパスを指定します。
   - サイトの証明書チェーンと秘密鍵（例: `/var/lib/tukuyomi-core/import/www.pem`・`www.key`）。
     インポートで読み込むファイルなので、サービスの OS ユーザーが読める場所に置きます。
3. 設定ファイルを書きます。
   次の設定キーのほかは、`managed` の無い設定ファイルと同じように書きます。

   ```json
   "proxy": {
     "listeners": [
       {"address": "0.0.0.0:80", "redirect": {"https_port": 443}},
       {"address": "0.0.0.0:443", "tls": {"min_version": "1.2"}}
     ]
   },
   "forward": {"resolve_timeout_ms": 5000},
   "managed": {"dir": "/var/lib/tukuyomi-core/managed"},
   "admin": {
     "listen": "127.0.0.1:9100",
     "control": "/var/lib/tukuyomi-core/control/proxy.sock",
     "store": {"kind": "file", "dir": "/var/lib/tukuyomi-core/admin"},
     "origin": "https://admin.example.com",
     "trusted_proxies": ["127.0.0.1/32"],
     "mfa": "required",
     "session_idle_ms": 1800000,
     "session_total_ms": 43200000,
     "route": {
       "host": "admin.example.com",
       "certificate": {
         "cert_file": "/var/lib/tukuyomi-core/tls/admin.pem",
         "key_file": "/var/lib/tukuyomi-core/tls/admin.key"
       },
       "access": {"allow_cidrs": ["203.0.113.0/24"]}
     }
   }
   ```

   - `proxy` は `listeners` 以外の設定キーを省略して示しています。
     TLS のリスナーには `certificates` を書きません。`http2` と `http3` は書けます。
   - `forward` には、`resolve_timeout_ms` だけを書きます。
     全体の `access`・`rate_limit`、`host_policies`、`expose_waf_debug_headers`、`block_response`、`upstream_error_response` は、バージョンに書きます。
   - `admin.route.access` の `allow_cidrs` には、管理画面を使う人のネットワークを書きます。
4. バージョンの文書を書きます（例: `/etc/tukuyomi-core/managed-import.json`）。
   サービスの OS ユーザーが読めるように置きます。

   ```json
   {
     "sites": [
       {
         "name": "www",
         "hosts": ["www.example.com"],
         "certificate": {
           "chain_file": "/var/lib/tukuyomi-core/import/www.pem",
           "key_file": "/var/lib/tukuyomi-core/import/www.key"
         }
       }
     ],
     "upstreams": {
       "web": {"servers": [{"address": "127.0.0.1:8080", "weight": 1, "max_fails": 0, "fail_timeout_ms": 10000, "backup": false}]}
     },
     "routes": [],
     "default_upstream": "web"
   }
   ```

5. ルールセットをインポートし、世代を選択します（[ビルドと配置](../build/binary-deployment.ja.md) の「初回起動の手順」の 2〜4）。
   - 7 の `managed activate` は、バージョンのアップストリームが使うエンジンに選択中の世代があることを確認します。
     この手順は 7 より前に行います。
   - `rules import` と `rules activate` は設定ファイルだけを読み、managed ストアは読まないので、`current` がまだ無くても通ります。6 の後に実行してもかまいません。
   - `rules deactivate` は、managed ストアの選択中のバージョンも読みます（上の「エンジンごとの選択中の世代」）。
6. バージョンをインポートします。

   ```bash
   sudo -u tukuyomi /opt/tukuyomi-core/bin/tukuyomi-proxy managed import /etc/tukuyomi-core/config.json /etc/tukuyomi-core/managed-import.json
   ```

   - `<version> created` が出ます。
     インポートはバージョンを置くだけで選択はしないので、`current` はまだ無い状態です。
   - この後は、インポートで読んだサイトのファイル（`www.pem`・`www.key`）を使わないので、削除してかまいません。
7. バージョンを選択します。

   ```bash
   sudo -u tukuyomi /opt/tukuyomi-core/bin/tukuyomi-proxy managed activate /etc/tukuyomi-core/config.json <version>
   ```

   - 起動と同じ検証を実行し、通ったときだけ選択します。
     検証するのは、設定ファイルとバージョン、アップストリームの名前解決と CA のファイル、証明書です。
     `<version> current` が出ます。
8. 設定を検証します。

   ```bash
   sudo -u tukuyomi /opt/tukuyomi-core/bin/tukuyomi-proxy config check /etc/tukuyomi-core/config.json
   ```

   - 通れば、標準出力に `accepted` が、標準エラーに `config check: managed version <version>` の行が出ます。
9. サービスを起動します（[ビルドと配置](../build/binary-deployment.ja.md) の「systemd」）。
   ログに `start: managed version <version>` の行が出ます。
10. 管理プロセスを起動し、最初のユーザーを作成します（[ビルドと配置](../build/binary-deployment.ja.md) の「初回起動の手順」の 7）。
    管理画面には、`admin.route.access` が許可するネットワークから、`admin.route.host` のホスト名でアクセスします。
    これ以降の変更は、管理画面か管理 API で行います（下の「反映」）。

### managed 設定への移行

`managed` の無い設定ファイルで動作中のプロキシと管理プロセスを managed 設定に移行する手順です。
移行すると、設定ファイルにあるルートなどはバージョンへ、管理画面のホストへのルートは `admin.route` へ移ります。
変換するコマンドは無いため、設定ファイルとバージョンの文書は手で書きます。

ログ送信プロセスを使っている場合は、先にプロキシと同じビルドの実行ファイルに入れ替えておきます（上の「managed 設定を使うかどうか」）。

何がどこへ移るかは次のとおりです。

| 現在の設定ファイル | 移行後 |
|---|---|
| TLS のリスナーの `certificates` のうち、管理画面のホストの証明書 | `admin.route.certificate`（`cert_file`・`key_file`・`acme` はそのまま） |
| ほかの証明書 | バージョンのサイト。ファイルの証明書は文書の `chain_file`・`key_file`、ACME の証明書は `{"acme": {..}}`（パスは書きません） |
| `forward.upstreams` のうち、`admin.listen` を指すアップストリーム | 外します（バージョンのサーバーには `admin.listen` を書けません） |
| ほかのアップストリーム | バージョンの `upstreams` |
| `forward.routes` のうち、管理画面のホストのルート | 外し、その `access` を `admin.route.access` にコピーします（`allow_cidrs` が必要です） |
| ほかのルートと `default_upstream` | バージョンの `routes`・`default_upstream` |
| 全体の `access`・`rate_limit`、`host_policies`、`expose_waf_debug_headers`、`block_response`、`upstream_error_response` | バージョンの同じ設定キー。`host_policies` の `hosts` から管理画面のホストを外し、ホストが残らない項目は削除します（そのホストを含む `*.` のホストは残せます） |
| `forward.resolve_timeout_ms`、`acme`、`admin` のほかの設定キー（`origin` を含む） | 設定ファイルにそのまま残します |

- `admin.route.host` は、現在の管理画面のホスト（`admin.origin` のホスト）にします。
- 管理画面のルートには全体の設定が適用されないので、現在のルートの `access` を正しくコピーしないと、管理画面に到達できる相手が変わります。

手順は次のとおりです。

1. managed ストアのディレクトリを作ります（上の「managed 設定での初回起動」の 1）。
2. 移行後の設定ファイルを別の名前（例: `/etc/tukuyomi-core/config.managed.json`）で書き、バージョンの文書（例: `/etc/tukuyomi-core/managed-import.json`）も書きます。
3. 新しい設定ファイルを使って、バージョンをインポートし、選択します。

   ```bash
   sudo -u tukuyomi /opt/tukuyomi-core/bin/tukuyomi-proxy managed import /etc/tukuyomi-core/config.managed.json /etc/tukuyomi-core/managed-import.json
   sudo -u tukuyomi /opt/tukuyomi-core/bin/tukuyomi-proxy managed activate /etc/tukuyomi-core/config.managed.json <version>
   ```

   - この時点では ACME のサイトの証明書がまだ managed ストアに無いので、`managed activate` は `managed activate: tls certificate not issued yet (site <name>)` の行を出しますが、拒否はしません。
4. ACME のサイトごとに、現在の証明書チェーンと秘密鍵を `acme/<hosts-sha256>/` にコピーします。
   `<hosts-sha256>` の求め方は、下の「ACME のサイト」にあります。
   コピーしないと、`acme renew` を実行して SIGUSR2 を送るまで、そのサイトのホストに TLS で接続できません。

   ```bash
   sudo -u tukuyomi mkdir -m 0700 /var/lib/tukuyomi-core/managed/acme
   d=/var/lib/tukuyomi-core/managed/acme/$(printf '%s\n' www.example.com | LC_ALL=C sort | sha256sum | cut -d' ' -f1)
   sudo -u tukuyomi mkdir -m 0700 "$d"
   sudo -u tukuyomi install -m 0600 /var/lib/tukuyomi-core/tls/www.pem "$d/chain"
   sudo -u tukuyomi install -m 0600 /var/lib/tukuyomi-core/tls/www.key "$d/key"
   ```

5. 新しい設定ファイルで `config check` を実行します。
   `accepted` が出て、`not issued yet` の行が出ないことを確認します。
   なお、コピーした証明書の有効期限までが `renew_before_days` 日より短くなければ、`acme renew` の結果は `site <name> valid` になります。
   短ければ、証明書を発行し直して `site <name> renewed` になります。
6. 移行前の構成を残しておきます。
   元の設定ファイルは `config.json.before-managed` などの名前で残し、元の実行ファイルとユニットも残します。
7. 新しい設定ファイルを元のパス（例: `/etc/tukuyomi-core/config.json`）に置きます。
   同じディレクトリにコピーしてから、リネームして置き換えます。
8. 管理プロセス、プロキシ、ログ送信プロセスの順に再起動します（`systemctl restart`）。
   - この手順では `admin.route` を追加するので、動作中に変更できない設定キー（`admin.route.host` と `managed`）が変わり、`systemctl reload` は拒否されます（`reload: configuration refused: admin.route.host cannot change while running`）。
     比較する順序の関係で、`admin.route.host` が先に出ます。
   - 管理プロセスを再起動してからプロキシを再起動するまでの間も、管理画面には元のルートでアクセスできます。
     この間、managed 設定の変更の依頼は 409 で拒否され、何も変更されません。
   - プロキシを再起動している間は、接続が切れます。
9. 次の点を確認します。
   - プロキシのログに `start: managed version <version>` の行が、ログ送信プロセスのログに `records-ship: configuration accepted` の行が出ていること。
   - どのホストにも元と同じ証明書が返り、ルートと `access` が元と同じように効いていること。
   - 管理画面のルートで、管理画面にアクセスできること。

移行前の構成に戻すときは、上の 6 で残したものを使います。
移行後に `acme renew` が更新したサイトの証明書は managed ストアにしかなく、元の設定ファイルが指すファイルは古いままです。

### 反映

動作中のプロキシに別のバージョンを使わせる方法は次の 2 つです。

1. **管理画面と管理 API の反映**（保存して反映、名前を指定した反映、ロールバック）: 管理プロセスが制御ソケットで `reload` を依頼し、プロキシにそのバージョンで設定をリロードさせます（上の「制御ソケット」）。
   `current` をそのバージョンにするのは、プロキシの設定が切り替わった後だけです。
   プロキシが拒否したバージョンは `current` になりません。
   操作と応答については、[管理リファレンス](admin-reference.ja.md) の「managed 設定の操作」を参照してください。
   - 反映している間は管理プロセスが managed ストアのロックを持つので、その間に実行した `managed import`・`managed activate`・`managed remove` は拒否されます（`the managed store is in use by another command`）。
   - プロキシは、動作中の設定の `forward.resolve_timeout_ms` に 5 秒を加えた時間まで、リロードが終わるのを待ってから応答します。
     `resolve_timeout_ms` を長くすると、反映にかかる時間も長くなり、その間はコマンドも拒否されます。
   - 証明書の検証での拒否（`tls`）は、`acme renew` が証明書を置き換えている瞬間と検証が重なったときなどに起きます。
     管理プロセスが応答を待つ時間と、この拒否の扱いは、[管理リファレンス](admin-reference.ja.md) の「制御ソケット」を参照してください。
2. **コマンドと SIGHUP**: `managed activate` が起動と同じ検証を実行して、`current` を変更します。
   コマンドはプロキシに依頼しません。
   動作中のプロキシが `current` のバージョンを読むのは、次の SIGHUP（`systemctl reload`）か起動のときです（上の「SIGHUP（設定のリロード）」）。
   - SIGHUP が拒否されても、`current` は動作中のプロキシが拒否したバージョンのまま残ります。
     次に起動するときは、そのバージョンが使われます。
     拒否される理由には、動作中に変更できない設定キーが変わっていること、アップストリームのエンジンが稼働していないこと、新しいリスナーをバインドできないことなどがあります。
   - 動作中のプロキシのバージョンを変更するには、管理画面か管理 API を使います。
     コマンドで変更したときは、すぐに `systemctl reload` を実行し、`reload: configuration replaced <sha256> managed <version>` の行が出ることを確認してください。

どちらの方法にも、次の点は共通です。

- リロードでは、バージョンと一緒に設定ファイルも読み込みます。
  設定ファイルを書き換えてまだ SIGHUP を送っていなければ、管理画面から反映したときに、その書き換えも効きます。
  設定ファイルにエラーがあれば、反映も拒否されます（`configuration`）。
- 同じバージョンでもリロードします。
  そのときも SIGHUP と同じく、待機中の keep-alive の接続を閉じ、HTTP/2 と HTTP/3 の接続には `GOAWAY` を送ります。
  アップストリームのサーバーの除外と失敗の数は、SIGHUP と同じ条件で持ち越すので、除外しているサーバーは、同じバージョンを反映しても除外を続けます（上の「SIGHUP（設定のリロード）」）。
  運用者が設定した drain と重みの上書きも持ち越し、ヘルスチェックの結果も、上の条件で持ち越します。
- ログには、`reload: control reload <version>`、SIGHUP と同じ `reload:` の行、`control: reload <version>: <result> (<reason>)` が出ます（下の「ほかのログ」）。
  このうち `reload: control reload <version>` は、制御ソケットの依頼でリロードを始めたときに出ます。

反映が途中で止まったときの状態と直し方は次のとおりです。

| 状態 | 起きる場合 | SIGHUP と再起動 | 直し方 |
|---|---|---|---|
| 使われないバージョンが残る | 管理画面で保存した後、リロードを依頼する前に、管理プロセスが止まった場合 | `current`（前のバージョン）のまま | 害はありません。必要なければ削除します（下の「バージョンの削除」） |
| 何も変更されない | リロードの途中でプロキシが止まった場合、またはリロードが拒否された場合 | `current`（前のバージョン）のまま | 止まったときは再起動し、もう一度反映します |
| プロキシは新しいバージョン、`current` は前のバージョン | プロキシの設定が切り替わった後、`current` を変更する前に管理プロセスが止まった場合、`current` を書けなかった場合、または結果が分からないまま終わった反映で、後からプロキシの設定が切り替わった場合 | 前のバージョンに戻ります | 同じバージョンをもう一度反映します（前のバージョンを反映しても、両者は一致します） |
| プロキシは前のバージョン、`current` は新しいバージョン | プロキシの設定が切り替わった後、`current` を変更するまでの間に SIGHUP が来た場合、またはプロキシが止まって前のバージョンで再起動した場合 | 新しいバージョンに切り替わります | もう一度反映します |

- 稼働中のバージョンは制御ソケットの `status` の `managed` で、選択中のバージョンは `managed list` の `current` で分かります。
  管理画面と管理 API での見え方は、[管理リファレンス](admin-reference.ja.md) の「managed 設定の操作」を参照してください。
- どちらのバージョンが正しいかは止まった理由によって違うため、プロキシと管理プロセスはこの不一致を自動では修正しません。

### 配置の注意

ACME のチャレンジのディレクトリ、managed ストア、証明書の置き方についての注意です。

- `acme.challenge_dir` はチャレンジ専用のディレクトリにして、ほかのファイルを置かないでください。
  ログ送信プロセスの接続文字列のファイル、国のデータベース、アップストリームの CA のファイル、検査プロセスの実行ファイルなども置かないでください。
- ディレクトリが重なっていないかの検証では、設定に書いたままのパスを比べます。
  `acme.challenge_dir` と managed ストアには、シンボリックリンクを使わないでください。
- `acme.account_key_file` と、管理画面のルートが使う証明書と秘密鍵のファイルは、ルールストア、`records.dir`、管理データの保存先、managed ストアの中に置かないでください。
  `acme renew` はこれらのファイルを書き換えます。

### ACME のサイト

バージョンのサイトの `certificate` を `{"acme": {"renew_before_days": 30}}` にすると、`acme renew` がそのサイトの証明書を発行し、更新します。
`renew_before_days` は 1〜60 です。
`managed import` の文書にも同じ形で書き、パスは書きません。

- ACME のサイトの `hosts` には名前だけを書き、`*.` は書けません。
  設定ファイルには `acme` が必要です。
- `managed` のある設定ファイルでは、ACME のサイトがバージョンの中にあるため、`acme` を持つ証明書が設定ファイルに無くても `acme` を書けます。
- 証明書チェーンと秘密鍵は、managed ストアの `acme/<hosts-sha256>/chain` と `key` にあります。
  `<hosts-sha256>` は、サイトの `hosts` をバイト順に並べ、それぞれの後ろに改行を付けてつないだバイト列の SHA-256 です。
  計算にサイトの名前は入りません。
  ホストの組み合わせが同じなら、サイトの名前を変更しても別のバージョンでも同じディレクトリを使います。

  ```bash
  printf '%s\n' www.example.com app.example.com | LC_ALL=C sort | sha256sum | cut -d' ' -f1
  ```

- `acme/` とその中のディレクトリは、無ければ `acme renew` が作ります（0700）。
  シンボリックリンクなど、ディレクトリでないものがあると、そのサイトは CA に注文せずに `failed` になります。
- `acme renew` は `current` のバージョンを読み、`acme` を持つ管理画面のルート、バージョンのサイトの順に処理します。
  結果の行は、`admin route renewed|valid|failed` と `site <name> renewed|valid|failed` です。
  - `acme` を持つ管理画面のルートも ACME のサイトも無いときは、結果の行を出さずに標準エラーに 1 行を出して exit 0 で終わります。タイマーを失敗させないためです。
  - `current` かバージョンが読めないときは、設定を受け付けずに exit 2 で終わり、設定ファイルにある管理画面のルートの証明書も更新しません。
- ファイルがまだ無いサイトは、証明書をまだ発行していないものとして扱います。
  起動、設定のリロード、`config check`、`managed activate` は、これを拒否しません。
  `tls certificate not issued yet (site <name>)` の行を出し、そのサイトのホストに対するハンドシェイクを拒否します。
  ファイルができた後の SIGUSR2 で、証明書を使い始めます。
- ホストの組み合わせを変更したバージョンを反映すると、新しいディレクトリにはまだ証明書が無いので、そのサイトのすべてのホストに TLS で接続できなくなります。以前から接続できたホストも同じです。
  ホストの組み合わせの変更に当たるのは、サイトにホストを追加した場合、ホストを変更した場合、`{"chain", "key"}` から `acme` に変更した場合です。
  反映の後は、すぐに `acme renew` を実行して SIGUSR2 を送ってください。
  [ビルドと配置](../build/binary-deployment.ja.md) の「証明書の更新のタイマー」のサービスを `systemctl start tukuyomi-core-acme.service` で実行します。
  タイマーに任せると、次にタイマーが動くまで接続できません。
- 前のバージョンに戻したとき（ロールバック、名前を指定した反映）は、そのホストの組み合わせに対応するディレクトリに前の証明書が残っていれば、発行し直さずに使います。
  プロキシは証明書の有効期限を見ないので、有効期限の切れた証明書もそのまま使います。
  戻した後は、`acme renew` を実行してください。有効期限が近ければ、発行し直します。
- プロキシがチャレンジに応答するホストは、`acme` を持つ管理画面のルートのホストと、稼働中のバージョンにある ACME のサイトのホストです。
  反映でバージョンが切り替わると、応答するホストも一緒に切り替わります。
  CA はどのアドレスからも来るため、`admin.route.access` はチャレンジには適用されません。
  - コマンドで `managed activate` を実行した後、SIGHUP を送る前に `acme renew` を実行すると、新しいバージョンだけにあるホストは `failed` になります。プロキシがそのホストのチャレンジに応答しないためです。
    `managed activate` の後は、すぐに設定をリロードしてください（上の「反映」）。
- 管理画面のルートの証明書に `acme` を付けたときは、ファイルの場所を設定ファイルの `cert_file`・`key_file` に書きます。起動のときにファイルが無くてもかまいません。
  ファイルが無い間は、管理画面のルートのハンドシェイクを拒否します。
  初回の発行は下の「ACME」の「初回の発行」と同じです。
- 残ったバージョンのどれにも同じホストの組み合わせのサイトが無ければ、バージョンを削除したときに、その `acme/` のディレクトリも削除されます（下の「バージョンの削除」）。

### バージョンの削除

バージョンは、`managed remove`（上の「`managed`」）か管理 API（[管理リファレンス](admin-reference.ja.md) の「managed 設定の操作」）で削除します。

- 選択中のバージョン（`current`）と使用中のバージョンは、削除できません（`the managed version is the current one`、`the managed version is in use`）。
  使用中のバージョンは、次のとおりです。
  - プロキシで稼働中のバージョン
  - 設定のリロードで読んでいるバージョン
  - `acme renew` が終わるまで読んでいるバージョン
  - `config check` と `managed activate` が読んでいる間のバージョン
- `acme renew` などが読んでいる間の拒否は、終わった後にもう一度実行すれば通ります。
- 管理 API はロールバック先のバージョンも削除しません。
- 削除と一緒に、どのバージョンからも指されなくなったファイルを片付けます。
  `files/` の証明書チェーン、秘密鍵、CA のファイルと、`acme/` のディレクトリ（ACME のサイトの証明書と秘密鍵）も削除されます。
  後で同じホストの組み合わせを持つ ACME のサイトを使うと、証明書を発行し直します。これは CA の発行の回数に数えられます。
- プロキシのビルドを入れ替えたときは、プロキシを新しいビルドで再起動してから、バージョンを削除してください。
- バージョンの削除とプロキシの読み込みは、バージョンのファイルのロックで保護します。
  ロックを取得できないと、インポート、削除、起動を拒否します。
  managed ストアは、`flock` のロックが使えるファイルシステムに置いてください。

## リクエストの処理

プロキシがリクエストのヘッダー部とボディをどう検証するか、転送の前に何を除くか、どんな応答を返すかを説明します。

### ヘッダー部の検証

リクエストのヘッダー部は、HTTP の解析の前に次の順に検証し、最初に違反した決まりに応じて応答します。

1. 行の終わりは CRLF だけです。
   ヘッダー部は空の行で始まりません。
2. メソッドは 1〜32 バイトのトークンで、`CONNECT` ではありません。
   リクエストターゲットは `/` で始まり、1〜4096 バイトで、`#` を持ちません。
   パスに `<`・`>`・`` ` ``、クエリに `"`・`<`・`>` を持ちません。
   バージョンは `HTTP/1.1` か `HTTP/1.0` です。
   リクエストターゲットが長すぎれば 414 です。
3. ヘッダーフィールドは 64 個までです。
   名前は 1〜256 バイト、値は 4096 バイトまでで、すべてのフィールドの名前と値の合計は 24 KiB までです。
   値には HTAB 以外の制御文字を含みません。
   超えれば 431 です。
4. 空でない `Host` が、ちょうど 1 つあります。
5. `Transfer-Encoding` と `Content-Length` を一緒に持ちません。
   `Transfer-Encoding` は `chunked` ちょうどの 1 行で、`HTTP/1.0` のリクエストは持ちません。
   `Content-Length` は数字の 1 行で、ボディの上限を超えません。超えれば 413 です。
6. `Expect` は無いか `100-continue` ちょうどの 1 行で、違えば 417 です。
7. `Connection` はトークンの一覧で、`host`、`content-length`、`content-type`、`content-encoding` を挙げません。
8. `Content-Encoding` は無いか `gzip` ちょうどの 1 行で、違えば 415 です。
   `Content-Length` が 0 より大きいリクエストは `Content-Type` を 2 つ以上持たず、違えば 415 です。

ただし、ヘッダーフィールドが 64 個を超えるヘッダー部は、1・2 より先に 431 になります。
1〜8 で応答を書いていない違反は 400 になります。
拒否するときの応答にボディはありません。

- HTTP/1.1 の接続の最初のリクエストを拒否するときは、応答を返して接続を閉じます。
- 2 つ目からのリクエストのヘッダー部を拒否するときは、応答を返さず、前の応答を送り終えてから接続を閉じます。
  ログは `class` が `closed`、`status` が 0 の接続のログになります。
- HTTP/2 と HTTP/3 のストリームのヘッダーフィールドも、HTTP/1.1 のヘッダー部の形に書き直してから、同じ決まりで検証します。
  拒否するときは、そのストリームにだけ応答を返し、接続は続けます。
  `:protocol` が `websocket` でない拡張 CONNECT は、400 でなく 501（`protocol not supported`）で拒否します。`:protocol` が空のときと、トークンでないときは、ほかの違反と同じ 400 です。

ヘッダーについてのほかの決まりは次のとおりです。

- 名前に `_` を含むヘッダーは、検査も転送もしません。
  アップストリームのサーバーの多くは `X_Forwarded_For` と `X-Forwarded-For` を同じ変数として読み込みます。
  名前に `_` を含むヘッダーを検査も転送もしないのは、クライアントがそうした名前を使って、プロキシが付けるアドレスを装えないようにするためです。
- `Expect: 100-continue` は受け付けますが、検査する形にも、アップストリームへ送るリクエストにも入れません。
  プロキシはボディを読み始めるときに 100 を返します。
- リクエストのトレーラーは受け付けません（400）。
  例外は、`Content-Length` が 0 か `inspect_body` より大きい、HTTP/2 と HTTP/3 のリクエストです。
  このようなリクエストのボディの後ろは読み込まないので、トレーラーは捨て、転送もしません。
- HTTP/1.1 の接続では、次のリクエストがその接続の最後のリクエストになります。
  - chunked のリクエスト、`Upgrade` を持つリクエスト
  - HTTP/1.0 のリクエスト（応答も HTTP/1.0 で返します）
  - `Connection: close` のリクエスト
  - ボディを読み終えないまま応答したリクエスト（ボディを持ったまま 403・404・415・421・429 で拒否したリクエストなど）
- リクエストとリクエストの間（前のリクエストの後、次のヘッダー部の前）にある空の行は、2 つまで捨てます。

### ボディの型

ボディの型は、ヘッダー部を検証し、ルートを選んだ後に検証します（下の「リクエストの検証の順序」の 10）。
決まりは検査するルートかどうかで違います。

- 検査するルートでは、空でないボディに `Content-Type` がちょうど 1 つ必要です。1 つでなければ 415 です。
  値の最初の `;` より前を、前後の空白を除いて、ASCII の大文字と小文字を区別せずに比べ、次のどれでもなければ 415 です。
  - `application/x-www-form-urlencoded`
  - `multipart/form-data`
  - `application/json`
  - `application/<name>+json`
  - `application/xml`、`text/xml`、`application/<name>+xml`。Coraza の世代へ向かうルートだけです（下の「XML のボディの検査」）
- `application/<name>+json` と `application/<name>+xml` の名前は 1〜122 バイトです。
  先頭は ASCII の英数字、2 文字目以降は ASCII の英数字・`.`・`-` です。
  `x-www-form-urlencoded` で始まる名前は受け付けません。`+xml` では、`json` で始まる名前も受け付けません。
  たとえば `application/json+xml` は 415 になり、`application/xml+json` は JSON として検査します。
- 検査除外のルートでは、型を検証せず、`Content-Type` の無いボディもほかの型のボディもそのまま流します。
  ただし、`Content-Type` を 2 つ以上持つ空でないボディは、どのルートでも 415 です。読む側によって、どの行を型として解釈するかが違うためです。
- `Content-Length` のあるボディは、読む前に検証します。
  chunked のボディは、読むまで空かどうか分からないため、読んだ後に検証します。
  chunked のボディが検査する長さより長いときは、先頭のその長さを読んだ後に検証します。
  空のボディは型を問いません。

### XML のボディの検査

検査するルートでは、Coraza の世代は空でない XML のボディを検査し、ModSecurity の世代は 415 で拒否します。
空のボディは、プロキシが型の検証を省き、検査プロセスが解析を省きますが、ヘッダーに対するルールは実行します。
検査除外のルートでは、どちらのエンジンもボディを検査しません。

- **受け付ける型**:
  - `application/xml`、`text/xml`、`application/<name>+xml` です（名前の決まりは、上の「ボディの型」）。
    `image/svg+xml` など、ほかの型は XML のボディとして検査する型に含まれず、検査するルートでは 415 になります。
  - XML のボディを検査するかどうかは、転送先のアップストリームに設定したエンジンで決まります。
    1 つのプロキシに両方のエンジンのアップストリームがあると、同じ XML のリクエストが、片方では検査され、もう片方では 415（`body type not supported`）になります。
  - Coraza の世代へ向かうルートでは、chunked のボディと gzip のボディも、ほかの型と同じように扱います（上の「リクエストボディの上限と検査する長さ」）。
- **ルールから見えるもの**:
  - フェーズ 1 の後に、`REQBODY_PROCESSOR` が `XML` になります。
    `XML:/*` が文字の値、`XML://@*` が属性の値です（`XML` は両方）。
    XML の値は `ARGS` と `REQUEST_BODY` には入りません（クエリの引数は `ARGS` に残ります）。
  - 文字の値は、要素のテキストを次のタグまで読んだものです。
    テキスト、CDATA、文字参照は 1 つの値につながり、コメントや処理命令では分かれません。子要素の前後では分かれます（`<a>x<b/>y</a>` は `x` と `y`）。
    値の前後の空白は 1 回だけ取り除き、空になった値は捨てます。
    Coraza の標準の XML のプロセッサーは、テキストのかたまりごとに前後の空白を取り除いて別の値にするので、結果が違います。
    `<a>ad<!-- x -->min</a>` は `admin`、`<a>ad <!-- x -->min</a>` は `ad min` になり、`@streq admin` に一致するのは前者だけです。
  - テキストと属性の値では、文字参照と、5 つの定義済みの実体（`&lt;`・`&gt;`・`&amp;`・`&apos;`・`&quot;`）への参照を、1 回だけ展開します（`&amp;lt;` は `&lt;` になります）。
    CDATA の中では展開しません。
    属性の値は、1 つずつ別の値で、空白を取り除きません。名前空間の宣言（`xmlns`）も属性の値です。
  - 読み終わったタグの要素名と属性名、コメントと処理命令の中身、XML 宣言は、ルールからは見えません。
  - CRS 4.23.0 で属性の値も読むのは、Java の攻撃のルール（`REQUEST-944-APPLICATION-ATTACK-JAVA.conf`）だけです。
    XSS、SQL インジェクション、コマンドの実行などのほかのルールは文字の値だけを読むので、属性の値だけにある攻撃（`<a b="&lt;script&gt;"/>`）は、それらのルールに一致しません。
    属性の値を検査するには、自分でルールを書きます（両方の値を読むときは `XML:/*|XML://@*` と書きます）。
    ブロックする世代では、次のルールで、この例を 403 でブロックできます。検知のみの世代では、検知するだけです。

```text
SecRule XML://@* "@rx (?i)<script" "id:100001,phase:2,deny,status:403,msg:'script in an XML attribute'"
```

- **断る XML**: 検査プロセスが解析の失敗としてブロックします。失敗より前に読んだ値も含め、XML の値はルールに渡しません。
  - 文書型宣言（`<!DOCTYPE`）と、5 つの定義済み以外の実体（たとえば `&nbsp;`）。
  - UTF-8 として正しくないバイト列、UTF-16 のバイトオーダーマーク、XML 1.0 で使えない文字（コメント、CDATA、文字参照の中も）。
  - 壊れた構造。開始と終了のタグが合わない、根の要素が無い、または 2 つある、根の外の空白以外のテキスト、同じ属性が 2 回、宣言していない名前空間の接頭辞です。
  - XML 宣言が先頭にない、`version` が `1.0` でない、`encoding` を書いて `UTF-8` でない、`standalone` を書いて `yes`・`no` でない。
  - 開いた要素が 64 を超える、文字の値が 1000 個を超える、属性の値が 1000 個を超える（文字の値と属性の値は別々に数えます）。この上限は固定です。
  - `Content-Type` の `charset` が UTF-8 でない。`charset` は省略するか、`UTF-8` を 1 つだけ指定します。`charset` の重複、`charset*` で始まるパラメーター、形式の正しくないパラメーターも拒否します。
  - 切っていないボディはルール 4000001、切ったボディはルール 4000004 がブロックします。検知のみの世代でもブロックします。
    ステータスコードは、4000001 が通常 403 で、フェーズ 2 の `SecDefaultAction` に `status` があればそれに従い、4000004 は 403 です。
    リクエストのログの `rule` はこの ID で、これらの予約した ID は `rules` に入りません。ブロックした応答に WAF 検出ヘッダーは付きません。
    先に別のルールがブロックしていたときは、その結果が残ります。運用者のルールが予約したルールを外し、ほかにブロックもなく解析の失敗が残ると、503 になります。
- **長いボディ**: 圧縮していないボディが `inspect_body` より長いときは、先頭の `inspect_body` バイトを検査し、許可したら、残りを検査せずにアップストリームへ流します。
  gzip のボディは、圧縮した長さと伸長した長さのどちらにも上限があります（上の「リクエストボディの上限と検査する長さ」）。
  - ボディを切っただけではブロックしません。検査した範囲で解析に失敗したときは、4000004 がブロックします。属性の重複と名前空間の接頭辞の誤りは、開始タグを最後まで読んだ時点で見つけます。
  - 切れた所の、読みかけのタグ、読みかけの参照、途中までの `<!`、UTF-8 の途中までの 1 文字は、そのままのバイトを 1 つの文字の値として足します（1000 個の上限に数えます）。読みかけのタグの属性は `XML://@*` に入りません。
    読みかけの CDATA は手前のテキストにつなぎ、読みかけのコメント、処理命令、XML 宣言は何も足しません。

### 転送の前に除くヘッダー

アップストリームへ転送する前に、接続ごとのヘッダー（`Connection` とそれが挙げるもの、`Keep-Alive`、`TE`、`Transfer-Encoding`、`Upgrade`、`Expect` など）と `Proxy-Authorization` を除きます。
上の「クライアントのアドレス」のヘッダーはその後に付けるので、クライアントがそのヘッダーの名前を挙げても、除かせることはできません。

アップストリームの応答のトレーラーは、クライアントへ送りません。

### 応答

プロキシが返すステータスコードと、それぞれを返す場合は次のとおりです。

| ステータスコード | 場合 |
|---|---|
| ルールのステータスコード | ルールがブロックした場合（200〜599 の外なら 500）。400〜599 のものには、`block_response` の本文が付くことがあります |
| 400、408、413、414、415、417、431 | ヘッダー部かボディが拒否された場合。または、WebSocket のための拡張 CONNECT を、WebSocket を通さないルートが受けた場合（`websocket not allowed for the route`） |
| 403 | 全体の `access`、ホストごとの設定の `access`、ルートの `access`、管理画面のルートの `admin.route.access`（`denied by route access`）に拒否された場合 |
| 404 | 一致するルートもデフォルトのアップストリームも無い場合、リダイレクトしない `Host` の場合、管理画面のルートのホストをリダイレクトのリスナーではない平文のリスナーで受けた場合（`admin host over plain http`） |
| 421 | `Host` が TLS の証明書に入っていない場合、管理画面のルートのホストをその証明書ではない接続で受けた場合（`admin host on another certificate`） |
| 429 | 全体の `rate_limit` かホストごとの設定の `rate_limit` に拒否された場合。応答は `Retry-After` を持ちます |
| 501 | `:protocol` が `websocket` でない拡張 CONNECT の場合（`protocol not supported`） |
| 502 | アップストリームに接続できない場合、アップストリームの応答が不正な場合、アップストリームがタイムアウトした場合、アップストリームのどのサーバーも使えない場合。原因がアップストリームのときは、`upstream_error_response` の本文が付くことがあります |
| 503 | 検査できない場合（検査プロセスが使えない、検査のスロットの待ちが満杯になった・タイムアウトした）、予算が尽きた場合、リクエストがタイムアウトした場合、プロキシ自身がアップストリームへの接続を作れない場合 |
| 500 | プロキシの内部で不整合が起きた場合（ログに `internal fault` の行も出ます） |

プロキシが自分で作る応答は、ボディが空で `Content-Length: 0` を持ちます。
このうち 204・304 は `Content-Length` を持ちません。`rate_limit` の 429 は `Retry-After` も持ちます。
例外は、チャレンジのファイルをボディに持つ ACME のチャレンジの 200 と、`block_response` か `upstream_error_response` の本文を持つ応答です（下の「ブロック時とアップストリーム障害時の応答本文」）。

プロキシが返す応答は、すべて `X-Request-ID` にリクエスト ID を 1 つ持ちます。
アップストリームの応答、ブロック、ヘッダー部の拒否、リダイレクトも同じです。
アップストリームの応答に同じ名前のヘッダーがあれば、置き換えます。
リクエスト ID はそのリクエストのログの `id` と同じなので、拒否された人から ID を伝えてもらえば、ログを検索できます。

`http3` のあるリスナーの応答は、`Alt-Svc` ヘッダーもちょうど 1 つ持ちます。
アップストリームやルートが `Alt-Svc` を設定していれば、置き換えます。
`Alt-Svc` が付かない応答は、上の `http3` を参照してください。

### WAF 検出ヘッダー

`expose_waf_debug_headers` が有効で、検査を通ったリクエストについて WAF が通知するルール ID があるとき、アップストリームの応答に `X-WAF-Hit` と `X-WAF-RuleIDs`（WAF 検出ヘッダー）を付けます。
検知のみの世代で誤検知を探すときなど、リクエストがどのルールに当たったかを調べるときに使います。
既定では無効です。

| ヘッダー | 値 |
|---|---|
| `X-WAF-Hit` | `1` |
| `X-WAF-RuleIDs` | ルールの ID を 10 進数で書き、空白を入れずに `,` でつないだもの（例: `942100,949110`） |

ヘッダーを付けるときは、この 2 つを 1 行ずつ付けます。片方だけを付けることはありません。

```text
HTTP/1.1 200 OK
X-Request-ID: 0186af5443bddbd9-2
X-WAF-Hit: 1
X-WAF-RuleIDs: 942100,949110
```

- **書く場所**:
  - `expose_waf_debug_headers` は `true` か `false` で、省略できます。最上位で省略すると、`false` と同じです。
    `null`、文字列、数、`{}` は受け付けません。
  - `managed` の無い設定ファイルでは、設定ファイルの最上位に書きます。
    `managed` のある設定では、バージョンの最上位に書きます（`managed` のある設定ファイルに書くと、`false` でも受け付けません）。
  - ホストごとの設定の項目にも書けます（下の「ホストごとの設定（`host_policies`）」）。
    省略した項目は、最上位の値を使います。
  - 設定のリロードで変わります（上の「SIGHUP（設定のリロード）」）。
- **付ける場合**: 次のすべてを満たすときです。
  - リクエストに対して `expose_waf_debug_headers` が `true` である。
    設定は、クライアントから受け取った、書き換え前の `Host` で選びます。`rewrite.host` やアップストリームのホスト名では選び直しません。
  - アップストリームの応答を、クライアントへ返す。
    HEAD への応答、204、304、WebSocket を開く応答（HTTP/1.1 では 101、HTTP/2 と HTTP/3 では 200）も対象です。
    HTTP/1.1、HTTP/2、HTTP/3 のどれでも同じです。
  - ルールがリクエストを検査して、通した。検知のみの世代では、運用者のルールがブロックするはずだったリクエストも通したものです。
  - 知らせるルールの ID が 1 つ以上ある。
- **ルールの ID**:
  - リクエストのログの `rules` の ID が、同じ順に並びます（`rules` には、`nolog` のルールと、検査プロセスが追加するルールは入りません）。
    検知のみの世代では、ブロックするはずだったルールの ID（ログの `rule`）が、0 より大きく、まだ列に無ければ、最後に加わります。
    `rules` が空のときは、この ID だけが入ります。
  - ID は 16 個までです。
    16 個の列に `rule` の ID を加えるときは、16 番目の ID の代わりに入ります。
    省いたことを示す印は付けません。
  - リクエストが記録されていれば、応答の `X-Request-ID` でその行を探せます（下の「リクエストのログ（`request`）」）。
- **付かない応答**:
  - ルールがブロックしたリクエストへの応答、`access` の 403、`rate_limit` の 429
  - 検査しないルート（検査除外のルート）の応答と、検査できなかったリクエストへの応答
  - プロキシが自分で作る応答（404、421、431、502、503 など）、ACME のチャレンジへの応答、https へのリダイレクト
  - 知らせるルールの ID が無い応答
  - 管理画面のルート（`admin.route`）の応答と、読めない `Host`（たとえば `www.example.com:0443`）のリクエストへの応答。
    読めても、どのホストごとの設定にも一致しない `Host` には、最上位の値を使います。
    普通のルートで管理画面へ転送する構成では、普通の決まりのとおりです。
  - ステータスコードでは決まりません。アップストリームが返した 502 には、上の条件を満たせば付き、プロキシが作った 502 には付きません。
- **アップストリームの同じ名前のヘッダー**: アップストリームの応答に `X-WAF-Hit` や `X-WAF-RuleIDs` があれば、設定が無効のときも、ルールの ID が無いときも、プロキシが必ず取り除きます。
  ルートの `response_headers` にこの 2 つの名前を書いても効きません。`remove` は要らず、`set` と `add` の値は送られません。
- **リロードの後**: リロードの前に始まった接続で受けたリクエストには、前の設定が効きます。
  `managed` のある設定では、選択中のバージョンと稼働中のバージョンが違うことがあります（上の「managed 設定」の「反映」）。
- **ログとメトリクス**: このヘッダーのために、ログの行と `/metrics` に増えるものはありません。
  ヘッダーが付いても、そのリクエストのログの行が無いことがあります。`records` が `security` のルートでは、ブロックしないルールに一致しただけで通常どおり許可したリクエストのログは書きません（下の「ログの残し方（`keep` とルートの `records`）」）。
  `tukuyomi_waf_rule_hits_total` は、ヘッダーを付けた応答の数ではありません。
- **使うときの注意**:
  - ID はクライアントに見えるので、リクエストがどのルールに当たったかが、攻撃する側にも伝わります。
    ふだんは無効にしておき、確かめるホストだけを、確かめる間だけ有効にしてください。
    クライアントの IP アドレスで相手を絞る設定はありません。
  - プロキシの前にある CDN などのキャッシュが応答を保存すると、ほかのクライアントにも ID が見えます。
    設定を無効にした後や、304 で確かめ直した後でも、保存された応答には ID が残ることがあります。

### ブロック時とアップストリーム障害時の応答本文

ルールがブロックしたリクエストへの応答と、アップストリームの障害でプロキシが返す 502 は、既定ではボディが空です。
`block_response` と `upstream_error_response` を設定すると、この 2 つの応答に本文を付けられます。
たとえば、何が起きたかを利用者に伝えるページです。
どちらも省略でき、既定では無効です。

| 設定キー | 本文を付ける応答 |
|---|---|
| `block_response` | ルールがブロックしたリクエストへの応答（ステータスコードが 400〜599 のもの） |
| `upstream_error_response` | 原因がアップストリームのときに、プロキシが返す 502 |

```json
"block_response": {
  "content_type": "text/html",
  "body": "<!doctype html><title>Blocked</title><p>This request was blocked. Request ID: ::REQUEST_ID::</p>"
},
"upstream_error_response": {
  "content_type": "text/plain",
  "body": "The service is temporarily unavailable. Request ID: ::REQUEST_ID::"
}
```

- **形**: `{"content_type", "body"}` です。本文を設定するときは、2 つの設定キーを両方書きます。
  - `content_type` は `text/html`、`text/plain`、`application/json` のどれかで、この綴りのまま書きます（`; charset=` などは付けられません）。
    応答の `Content-Type` は、`text/html; charset=utf-8`、`text/plain; charset=utf-8`、`application/json` になります。
  - `body` は 1〜4096 バイトの UTF-8 の文字列です。`application/json` でも、JSON を文字列として書きます。空の文字列は受け付けません。
    書いたとおりに送り、空白や改行も変えません。
  - `application/json` の本文は、全体が 1 つの JSON の値で、同じオブジェクトに同じ鍵を重ねて書けません。
    入れ子が深すぎる JSON や、極端に大きい数を含む JSON も受け付けません。
    `text/html` と `text/plain` では、本文の構文は調べません。長さと `::REQUEST_ID::` の制限は、どの型にも適用します。
  - 設定ファイルの上限（256 KiB）とバージョンの上限（1 MiB）は変わりません。多くのホストに長い本文を書くと、この上限に当たります。
- **`::REQUEST_ID::`**: 本文に 1 回まで書けます。
  応答するときに、リクエスト ID に置き換えます。応答の `X-Request-ID` とリクエストのログの `id` と同じ値で、33 バイトまでです。
  置き換えた後も 4096 バイト以内にするため、`::REQUEST_ID::` を書く本文は 4077 バイトまでです。
  2 回書くと受け付けません。ほかの `::名前::` に意味はありません。
  JSON の本文では、文字列の値の中にだけ書け、鍵の中には書けません。
- **書く場所**: `managed` の無い設定では、設定ファイルの最上位に書きます。
  `managed` のある設定では、バージョンの最上位に書きます（`managed` のある設定ファイルに書くと受け付けません）。
  ホストごとの設定の項目にも書けます。省略すると全体の本文を使い、`{}` は本文なしです（下の「ホストごとの設定（`host_policies`）」）。
  設定のリロードで変わります。リロードの前に始まった接続で受けたリクエストには、前の本文が付きます。
- **`block_response` が付く場合**:
  - ルールがリクエストをブロックし、ステータスコードが 400〜599 のときです。
    ステータスコードはルールが決めたとおりで、本文で変わりません。
    検査プロセスが追加するルールのブロック（たとえば、リクエストのボディを解析できないとき）も同じです。
  - 検知のみの世代では、運用者のルールがブロックするはずだったリクエストを通すので、`block_response` は使いません。
    検査プロセスのルールは、検知のみの世代でもブロックし、その応答には本文が付きます。
  - リダイレクト（3xx）や 2xx のステータスコードでブロックするルールには、本文が付きません。
  - WebSocket の開始のリクエストをブロックしたときも付きます。
- **`upstream_error_response` が付く場合**: 応答のヘッダー部を受け取り終える前に、アップストリームが原因でプロキシが 502 を返すときです。
  - 使えるサーバーが無い、接続できない、リクエストをサーバーへ送れない。
  - 応答のヘッダー部がそろう前に接続が切れる、ヘッダー部を待つ時間（`upstream_header_ms`）が尽きる、ヘッダー部が正しくないか上限を超える。
  - WebSocket の開始への応答が、プロキシの検証を通らない（`Sec-WebSocket-Accept` をプロキシが照合するのは、拡張 CONNECT のときだけです）。
  - プロキシが再試行したときは、最終的な結果で決めます。検査除外のルートでも付きます。
  - 応答のボディを転送している途中の失敗では、新しい 502 は返さないので、本文は付きません。
  - ステータスコードは 502 のままです。ほかのステータスコードには、この本文は付きません。
- **どちらの本文も付かない応答**: `access` の 403、`rate_limit` の 429、ルートが無いときの 404、証明書が `Host` を含まないときの 421、ヘッダー部とボディの検証による拒否（400、413、415、431 など）、検査できないときの 503、混雑・ログの空き不足・リクエスト全体の時間切れの 503、プロキシの内部の失敗による 500・502・503、ACME のチャレンジへの応答、https へのリダイレクト、管理画面のルート（`admin.route`）の応答、読めない `Host` のリクエストへの応答です。
  アップストリームが自分で返した 403・502・503 などの応答は、そのボディのまま転送し、差し替えません。
- **`Accept`**: 見ません。API のホストには、ホストごとの設定で JSON の本文を書いてください。
- **HEAD と HTTP のバージョン**: HEAD のリクエストには、ヘッダーだけを送り、ボディは送りません。`Content-Length` には、送るはずだったボディの長さが入ります。
  HTTP/1.1、HTTP/2、HTTP/3 のどれでも同じです。
  アップストリームの応答のボディを転送している途中で、読み取りに失敗したときは、HTTP/1.1 では接続を切り、HTTP/2 と HTTP/3 ではそのストリームを終わらせます。
  クライアントへの送信が止まって期限が切れたときは、どの HTTP でも接続を切ります。
- **応答のヘッダー**: `Content-Type`、`Content-Length`、`X-Content-Type-Options: nosniff`、`Cache-Control: no-store`、`Pragma: no-cache` を付けます。
  `X-Request-ID` はこれまでどおり付き、WAF 検出ヘッダーは付きません。ルートの `response_headers` で、この応答は変わりません。
  - HTML の本文には、`Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'` も付きます。
    `<style>` 要素、`style` 属性、`data:` の画像は使えます。スクリプト、外部のスタイルシート・画像・フォント、フォームの送信、ほかのページへの埋め込みは動きません。リンクは動きます。
    この値は変えられません。
- **ログ**: リクエストのログの種類、ステータスコード、`reason` は、本文が無いときと同じです。
  `sent` には本文のバイト数が入ります（HEAD は 0）。本文はログに残りません。
  リクエストが記録されていれば、応答の `X-Request-ID` と同じ値の `id` で、その行を探せます。`records` が無い構成では、行は標準エラーだけにあります。リクエストを残さないルートでは、行がありません（下の「ログの残し方（`keep` とルートの `records`）」）。
- **使うときの注意**:
  - 本文は、守っているサイトの名前で表示され、誰でも見られます。秘密、社内の連絡先、障害の詳しい理由は書かないでください。
    設定を変えられる人は、そのサイトの名前で出る文と、リンク先を決められます。
  - リクエスト ID を、外部の URL（リンクの引数など）に入れないでください。
  - API を使う側は、応答の `Content-Type` を見て本文を読みます。ステータスコードだけで本文の形を決めないでください。
  - 応答には `Cache-Control: no-store` を付けますが、前段の CDN などが、エラーの応答をキャッシュしたり、自分のページに置き換えたりすることがあります。使っているものの扱いを確かめてください。
  - 本文の有無、中身、長さから、ルールのブロック、アクセス制御の拒否、アップストリームの障害を見分けられることがあります（HEAD でも `Content-Length` の違いで分かります）。見分けられたくないときは、設定しないでください。
  - ブロックした小さいリクエストにも、最大 4 KiB（4096 バイト）の本文を返すので、プロキシが送る量が増えます。

## アクセス制御とレート制限

設定ファイルの最上位にある `access`、`rate_limit`、`host_policies`、`geo` は、ルートを探す前にリクエストを拒否するポリシーを決めます。
`access` と `rate_limit` は、全体の設定（全体のアクセス制御と全体のレート制限）です。
`host_policies` はホストごとの設定で、そのホストには全体の設定の代わりに適用します。

どれも省略でき、省略したポリシーは適用されません。
`managed` のある設定では、`access`・`rate_limit`・`host_policies` を設定ファイルではなく、バージョンに書きます（上の「managed ストアとバージョン」）。
起動のときと設定のリロードのときに、値を読みます（上の「SIGHUP（設定のリロード）」）。
管理画面のルート（`admin.route`）には、どのポリシーも適用されません。

`expose_waf_debug_headers`、`block_response`、`upstream_error_response` も同じ場所（最上位とホストごとの設定）に書きますが、リクエストを拒否するものではありません。
応答に WAF 検出ヘッダーや本文を付けるかどうかを決めます（上の「WAF 検出ヘッダー」と「ブロック時とアップストリーム障害時の応答本文」）。

### リクエストの検証の順序

リクエストは次の順に検証し、最初に拒否した検証でそのリクエストの応答が決まります。

| 順 | 検証 | 応答 | ログの `reason` |
|---|---|---|---|
| 1 | ヘッダー部の検証（上の「ヘッダー部の検証」） | 400、414、431、501 など | ヘッダー部の違反ごとに決まった語句 |
| 2 | ACME のチャレンジ（`acme` を持つ証明書があるときの、通常のリスナーとリダイレクトのリスナー） | チャレンジのファイルをボディにした 200、または 404 | `acme challenge` |
| 3 | 管理画面のルート（`managed` のある設定で、`Host` が `admin.route.host` のとき）。TLS の接続でハンドシェイクに管理画面のルートの証明書を使ったか、平文の接続でないか、`admin.route.access` が許すか | 421、404、403 | `admin host on another certificate`、`admin host over plain http`、`denied by route access` |
| 4 | そのリクエストに適用されるアクセス制御（`Host` が一致するホストごとの設定の `access`、無ければ全体の `access`） | 403 | `denied by access` |
| 5 | そのリクエストに適用されるレート制限（同じく、ホストごとの設定か全体の `rate_limit`） | 429（`Retry-After: 1`） | `too many requests` |
| 6 | TLS の接続の `Host` が、ハンドシェイクで使った証明書のホストに入っているか | 421 | `host not covered by the certificate` |
| 7 | ルート（無ければデフォルトのアップストリーム） | 404 | `no route matches` |
| 8 | ルートの `access` | 403 | `denied by route access` |
| 9 | `Content-Length` とルートの `max_body` | 413 | `body over the limit of the route` |
| 10 | ボディの型（上の「ボディの型」） | 415 | `body type not supported` |

10 は、`Content-Length` のあるボディでは読む前に、chunked のボディでは読んだ後に検証します。
10 までの検証の後に、検査して転送します。
リダイレクトのリスナーは、5 の後にリダイレクトか 404 で応答し、ボディは読みません。

- 3 に当たるリクエストは 4〜9 を通らずに管理プロセスへ転送しますが、WAF の検査は受けます。
  ボディの上限は `proxy.max_body` です。
  - 3 で 421 になるのは、HTTP/2 か HTTP/3 のクライアントが別のサイトの証明書（`*.example.com` など）の接続で、管理画面のホストへのリクエストを送ったときです。
    クライアントは正しい SNI で接続し直します。
  - リダイレクトのリスナーは、ポリシーを適用せずに、管理画面のルートのホストへのリクエストを https へリダイレクトします。
- 4 と 5 で適用される設定は、リクエストの `Host` で決まります（下の「ホストごとの設定（`host_policies`）」）。
- 4 と 5 は検査除外のルートに一致するリクエストにも、リダイレクトのリスナーにも同じように効きます。
  検査プロセスが止まっていても、拒否する応答は変わりません。
  監視用のリスナーには適用されません。
- 拒否するのは、ヘッダー部を読んだ後のリクエストです。
  接続の受け付けと TLS のハンドシェイクは、拒否するクライアントにも行い、その間は `max_conns` の枠を使います。
- 1 で拒否したリクエストと、2 で応答したチャレンジは、アクセス制御にもレート制限にも数えません。
- 3〜9 で拒否したリクエストには、ボディを読む前に応答します。
  HTTP/1.1 の接続では、ボディを持つリクエストを拒否すると応答の後に接続を閉じ、ボディの無いリクエストなら接続は続きます。
  HTTP/2 と HTTP/3 では、そのストリームだけが終わります。
- 拒否したリクエストはログに出ます。ログの `class` は `rejected` です。
  4 と 5 で拒否したリクエストは、全体の設定でもホストごとの設定でも、`/metrics` の `tukuyomi_policy_refusals_total` に数えます。

### クライアントと国

アクセス制御とレート制限で、クライアントのアドレスと国をどう決めるかの注意です。

- 全体の `access`、`rate_limit`、ホストごとの設定の `access`、`rate_limit`、ルートの `access`、`admin.route.access` は、どれも上の「クライアントのアドレス」で決めたアドレスを見ます。
  国もそのアドレスから判定します。
- `trusted_proxies` に入る相手でも、`X-Forwarded-For` の行を付けなければ、その相手がクライアントになります。`trusted_proxies` に入れていない相手も同じです。
  前に置いた中継がクライアントのアドレスを伝えないと、その後ろのクライアントは区別されません。
  国は中継のアドレスで決まり、レート制限では 1 つのクライアントとして数えます。

### `access`

```text
{"deny_cidrs"?, "allow_cidrs"?, "deny_countries"?, "allow_countries"?}
```

全体のアクセス制御です。
形はルートの `access` と同じで、同じ決まりで拒否します。
全体の `access` が効くのは、ヘッダー部の検証に通ったリクエストです。
ACME のチャレンジと管理画面のルートには効きません。
ホストごとの設定が自分の `access` を持つ場合は、そのホストへのリクエストには、全体の `access` の代わりにその `access` が効きます（下の「ホストごとの設定（`host_policies`）」）。

| 設定キー | 内容 |
|---|---|
| `deny_cidrs`、`allow_cidrs` | ネットワークの一覧。256 個まで。書き方は `trusted_proxies` と同じ |
| `deny_countries`、`allow_countries` | 国の指定。256 個まで。国は ISO 3166-1 alpha-2 の英大文字 2 字（`JP` など）か、`UNKNOWN`。小文字や、2 字でないものは受け付けません。2 字が ISO 3166 の一覧にあるかは検証しません |

- 4 つとも省略できます。省略した設定キーは空の一覧として扱います。
  4 つとも空のときは、誰も拒否しません。
- 次のクライアントを拒否します。
  - `deny_cidrs` に入るもの
  - 国が `deny_countries` に入るもの
  - `allow_cidrs` が空でなく、そこに入らないもの
  - `allow_countries` が空でなく、国がそこに入らないもの
- `allow_cidrs` と `allow_countries` を両方書けば、両方に入るクライアントだけが通ります。
  ネットワークを国に関係なく通す書き方はありません。
- 拒否するときの応答は、ボディが空の 403 で、`Retry-After` は付けません。
- 国の指定を書くには、`geo` が必要です。

例:

```json
"access": {
  "deny_cidrs": ["198.51.100.0/24"],
  "allow_countries": ["JP", "UNKNOWN"]
}
```

この例では、`198.51.100.0/24` のクライアントと、`JP` と `UNKNOWN` 以外の国のクライアントを拒否します。

### レート制限（`rate_limit`）

```text
{"rate", "burst", "keys", "exempt_cidrs"?}
```

全体のレート制限です。
ホストごとの設定が自分の `rate_limit` を持つ場合は、そのホストへのリクエストを全体のテーブルではなくその設定のテーブルで数えます（下の「ホストごとの設定（`host_policies`）」）。

| 設定キー | 範囲 | 意味 |
|---|---|---|
| `rate` | 1〜100000 | 1 つのクライアントが続けてよい、1 秒あたりのリクエスト数 |
| `burst` | 0〜100000 | 休んだ後に、間を空けずに通すリクエストの余裕（バースト）。続けて `burst + 1` 件まで通り、次の 1 件から拒否します |
| `keys` | 1024〜1048576 | 追跡するクライアント数の上限（下の「テーブルのサイズ」） |
| `exempt_cidrs` | 0〜256 個のネットワーク | 数えないクライアント（除外するネットワーク）。書き方は `trusted_proxies` と同じ。省略すると空 |

- **数え方**
  - 接続ではなく、リクエストを 1 件ずつ数えます。HTTP/2 と HTTP/3 では、ストリームごとに数えます。
  - 休んでいたクライアントは間を空けずに `burst + 1` 件まで通り、次の 1 件は拒否します。
    その後は、待った時間が 1/`rate` 秒になるごとに 1 件通ります。
  - 1/`rate` 秒はナノ秒に切り上げるので、クライアントが `rate` を超えて通ることはありません。
  - 拒否したリクエストはそのクライアントのカウントを変えません。
  - 初めて来るクライアントのリクエストは、必ず通ります。
- **クライアントの単位**
  - IPv4 はアドレスごと、IPv6 は上位 64 ビット（/64）ごとです。
    同じ /64 の中でアドレスを変えても、カウントは増えません。
  - IPv4-mapped IPv6 アドレス（`::ffff:192.0.2.1`）は、IPv4 として数えます。ポートは見ません。
  - 信頼する相手が `X-Forwarded-For` を付けないと、その相手がクライアントになります（上の「クライアントと国」）。
    そのとき `rate` と `burst` は、その相手を通るすべてのクライアントの合計に対する値になります。
- **拒否するときの応答**: ボディが空の 429 で、`Retry-After` を付けます。
  値は次の 1 件が通るまでの時間を秒に切り上げたもので、最小は 1 です。
  `rate` は 1 以上なので、次の 1 件までの時間は 1 秒を超えず、値はいつも `1` になります。
- **除外するネットワーク**: `exempt_cidrs` に入るクライアントは数えません。監視プログラムなどを入れます。
  なお、アクセス制御は先に適用されるので、そこで拒否されることはあります。
- **テーブルのサイズ**
  - `keys` は、同時に数えるクライアントの数の上限です。
    1 クライアントあたり約 100 バイトを使うので、`keys` が 1048576 なら約 100 MB になります。
  - 全体の `keys` と、自分のテーブルを持つホストごとの設定の `keys` の合計は 1048576 までです。
    超えると、設定を受け付けません（`the rate limits keep count of more than 1048576 clients in all`）。
  - リクエストのたびに、テーブルの古い方から最大 4 クライアントを調べ、カウントが残っていないもの（待ち時間が過ぎたもの）はテーブルから外します。
    カウントが残っていないクライアントは新しいクライアントと同じ扱いなので、外しても結果は変わりません。
  - テーブルが満杯のときに、いちばん古いクライアントのカウントがまだ残っていれば、そのクライアントを外して新しいクライアントの場所を作ります。
    外されたクライアントは次に来たときに新しいクライアントとして始まります。
    再び `burst + 1` 件まで通るので、そのクライアントの制限が一度ゆるみます。
    新しいクライアントが、場所が無いために拒否されることはありません。
  - 外した数は `tukuyomi_rate_limit_evicted_total` に、数えているクライアントの数は `tukuyomi_rate_limit_keys` に出ます。どちらも、すべてのテーブルの合計です。
    多くのアドレスからリクエストが来ると、実際のクライアントがテーブルから外されて制限がゆるみます。
    `keys` は同時に来るクライアントの数より十分大きくしてください。
  - テーブルはプロキシのメモリの中にあり、再起動すると空になります。
    設定のリロードでは、持ち越すかどうかをテーブルごとに決めます。
    全体のテーブルが続くのは、新旧の両方に全体の `rate_limit` があり、`keys`・`rate`・`burst` がどれも同じときです。
    どれかが違うか片方に無ければ、新しいテーブルで 0 から数え、`reload: rate limit table started anew` の行を出します。
    テーブルが続くときも、`exempt_cidrs` は新しい値を使います。
    ホストごとの設定のテーブルについては、下の「ホストごとの設定（`host_policies`）」を参照してください。
- **メトリクスとログ**: 拒否したリクエストは `tukuyomi_policy_refusals_total` の `rate_limit` に数えます。ログの `reason` は `too many requests` です。

### ホストごとの設定（`host_policies`）

```text
[{"name", "hosts", "access"?, "rate_limit"?, "expose_waf_debug_headers"?, "block_response"?, "upstream_error_response"?}, ..]
```

ホストごとに、全体のアクセス制御、レート制限、`expose_waf_debug_headers`、`block_response`、`upstream_error_response` の代わりに適用する設定です。省略できます。
`managed` の無い設定ファイルでは、最上位に書きます。
`managed` のある設定では、バージョンに書きます。設定ファイルに書くと受け付けません。

| 設定キー | 範囲 | 意味 |
|---|---|---|
| `name` | 1〜64 文字の英数字・`-`・`_` | 名前。項目どうしで同じ名前は書けません。レート制限のテーブルの持ち越しに使います（下） |
| `hosts` | 1〜64 個 | 適用するホスト。ルートの `host` と同じ形で、ポートは書きません（英小文字の名前か、`*.` と名前） |
| `access` | 全体の `access` と同じ形 | このホストのアクセス制御 |
| `rate_limit` | `{}`、または `rate`・`burst`・`keys` を全部書いた全体の `rate_limit` と同じ形 | このホストのレート制限 |
| `expose_waf_debug_headers` | `true` か `false` | このホストへの応答に WAF 検出ヘッダーを付けるかどうか（上の「WAF 検出ヘッダー」） |
| `block_response` | `{}`、または全体の `block_response` と同じ形 | このホストへのリクエストをルールがブロックしたときの応答（ステータスコードが 400〜599 のもの）の本文（上の「ブロック時とアップストリーム障害時の応答本文」） |
| `upstream_error_response` | `{}`、または全体の `upstream_error_response` と同じ形 | このホストで、原因がアップストリームの 502 のときの応答の本文 |

- 項目は 64 個まで、すべての項目のホストは合わせて 1024 個までです。
  同じホストは別の項目であっても 2 度書けません。
  管理画面のルートのホスト（`admin.route.host`）と同じホストも書けません。
  管理画面のルートが先に一致するため、`*.` のホストがそのホストを含むのはかまいません。
- 項目には、`access`、`rate_limit`、`expose_waf_debug_headers`、`block_response`、`upstream_error_response` のどれか 1 つ以上が必要です。どれも無い項目は、受け付けません。
  `expose_waf_debug_headers` の `false` と、本文の `{}` は、書いてあるものとして数えます。
- **一致の方法**: リクエストの `Host` で、ルートと同じ方法で項目を選びます。
  大文字と小文字は区別せず、末尾の `.` を 1 つ落とし、ポートは見ません。
  名前のホストは `*.` のホストより先に一致し、長い `*.` のホストは短いものより先に一致します。
  どの項目にも一致しないリクエストには、全体の設定が適用されます。
  - 1 つのリクエストに適用する項目は、1 つだけです。
    選んだ項目で省略した設定キーは、`Host` が一致するほかの項目の値ではなく、全体の値を使います。
  - たとえば、`*.example.com` の項目に `access` があるとき、`app.example.com` に `expose_waf_debug_headers` だけの項目を足すと、`app.example.com` には `*.example.com` の `access` が効かなくなり、全体の `access` が適用されます。
    必要なら、新しい項目にも `access` を書いてください。
  - 同じように、全体の `expose_waf_debug_headers` が `true` で `*.example.com` の項目が `false` のときも、`app.example.com` に `access` だけの項目があれば、`app.example.com` は全体の `true` を引き継ぐので、WAF 検出ヘッダーが有効になります。
- **重ね方**: アクセス制御とレート制限は、それぞれ次の 3 つのどれかになります（管理画面の語も示します）。

| 書き方 | 管理画面の語 | アクセス制御 | レート制限 |
|---|---|---|---|
| 設定キーを書かない | 引き継ぐ | 全体の `access` を適用します | 全体のテーブルで数えます。同じクライアントのリクエストは、ほかのホストへのものと合わせて数えます |
| 値を書く | このホストの設定 | 全体の代わりに、この `access` を適用します | 全体の代わりに、このホストごとの設定のテーブルで数えます |
| `{}` | 使わない | 誰も拒否しません | 数えません |

- `expose_waf_debug_headers` の書き方も 3 つです。
  省略すると全体の値を引き継ぎます（管理画面の語は「引き継ぐ」）。
  `true` はこのホストへの応答の WAF 検出ヘッダーを有効に（「有効」）、`false` は無効に（「無効」）します。
  `{}` は書けません。
- `block_response` と `upstream_error_response` も、書き方は 3 つです。
  省略すると全体の本文を使います（管理画面の語は「引き継ぐ」）。
  `{}` は、このホストには本文を付けません（「使わない」）。
  `content_type` と `body` を両方書くと、全体の代わりに、この本文を使います（「このホストの設定」）。
  `null` と、2 つの設定キーの片方だけのオブジェクトは、受け付けません。
- アクセス制御を「このホストの設定」か「使わない」にしたホストには、全体の `access` による拒否が効きません。急いで追加した `deny_cidrs` も効きません。
  全体の設定を変更するときは、全体の設定を引き継がないホストごとの設定も見直してください。
- ホストごとの設定は、リクエストの `Host` で選びます。リクエストがどのアップストリームへ行くかは関係しません。
  `Host` がどの項目にも当たらないリクエスト（IP アドレスの `Host`、どの項目にも無い名前）には、全体の設定だけが適用されます。
  デフォルトのアップストリーム、`host` の無いルート、`*.` のルートを通って、項目のあるホストと同じアップストリームに届くときも同じです。
  ホストごとにルートを書き、デフォルトのアップストリームを空にすれば、このような届き方は無くなります。
  - IPv6 アドレスの `Host`（`[2001:db8::1]` など）は、どの項目にも一致しません。
    国際化ドメイン名は、Punycode 形式（`xn--` で始まる名前）で書きます。
- 読めない `Host` は、どのホストへのリクエストにもなりうるものとして扱います。
  たとえば、ヘッダー部の検証には通っても、ポートが `0` で始まる `www.example.com:0443` などです。
  アクセス制御では、全体の `access` と、自分の `access` を持つすべての項目の `access` の全部に通らなければ拒否します。
  レート制限では、全体のテーブルと、自分のテーブルを持つすべての項目のテーブルで順に数え、最初に拒否したテーブルで止めます。
  このリクエストへの応答には、WAF 検出ヘッダーも、`block_response` と `upstream_error_response` の本文も付けません。
- リダイレクトのリスナーも、同じ方法で、適用される設定を決めます。
  ホストごとの設定は、管理画面のルートには適用されません。
- 国の指定を書くには、`geo` が必要です。
- **レート制限のテーブル**
  - 全体の `keys` と、自分のテーブルを持つ項目の `keys` の合計は 1048576 までです（上の「レート制限（`rate_limit`）」）。
  - 自分の `rate_limit` を持つ項目は、別のテーブルを持ち、その項目のホストはそのテーブルを共有します。
    全体のレート制限を引き継ぐホストは、全体のテーブルを使います。
    別々のテーブルで数えるリクエストを、合わせて制限することはありません。
  - 設定のリロードでテーブルを持ち越すのは、同じ `name` の項目がリロードの前も後も自分のテーブルを持ち、`keys`・`rate`・`burst` がどれも同じときです。`hosts` だけを変更したときも、持ち越します。
  - 自分のテーブルを持つ項目のうち、`name` を変更したもの、「引き継ぐ」か「使わない」から「このホストの設定」に切り替えたもの、新しく追加したものは空から数えます。
    空から数えるときは、`reload: rate limit table of host policy <name> started anew` の行を出します。
  - 2 つの項目の `name` を入れ替えると、テーブルも名前に付いて移ります。
  - `/metrics` の `tukuyomi_rate_limit_keys` と `tukuyomi_rate_limit_evicted_total` は、すべてのテーブルの合計です。
    全体の設定を引き継ぐホストは、全体のテーブルで数えるので、2 度は数えません。
- ホストごとの設定で拒否したリクエストでも、ログの `reason`（`denied by access`、`too many requests`）と `/metrics` のラベルは、全体の設定のものと同じです。
  どのホストへのリクエストかは、ログの `host` で分かります。
- `host_policies` を知らない前のビルドは、未知の設定キーのあるものとして、これを書いた設定ファイルやバージョンを受け付けません。
  ビルドを前に戻すときは注意してください。
  ログ送信プロセスも設定ファイルを読みます。
  設定ファイルに `host_policies` を書く前に、ログ送信プロセスをプロキシと同じビルドにしてください（下の「ログ送信プロセスの起動」）。
- 前のビルドは、`expose_waf_debug_headers`、`block_response`、`upstream_error_response` も未知の設定キーとして、値にかかわらず受け付けません。
  設定ファイルに書く前に、ログ送信プロセスをプロキシと同じビルドにしてください。
  前のビルドへ戻すときは、下の「前のバージョンへの切り戻し」を参照してください。

例:

```json
"host_policies": [
  {"name": "app", "hosts": ["app.example.com"], "access": {"allow_cidrs": ["203.0.113.0/24"]}},
  {"name": "api", "hosts": ["api.example.com", "*.api.example.com"], "rate_limit": {"rate": 20, "burst": 40, "keys": 65536}},
  {"name": "status", "hosts": ["status.example.com"], "access": {}, "rate_limit": {}},
  {"name": "check", "hosts": ["check.example.com"], "expose_waf_debug_headers": true},
  {"name": "gateway", "hosts": ["gateway.example.com"], "block_response": {"content_type": "application/json", "body": "{\"error\": \"blocked\", \"request_id\": \"::REQUEST_ID::\"}"}, "upstream_error_response": {}}
]
```

この例の意味は次のとおりです。

- `app.example.com` を使えるのは、`203.0.113.0/24` のクライアントだけです。全体の `access` は適用されません。
  レート制限は全体のテーブルで数えます。
- `api.example.com` と `*.api.example.com` には、全体の `access` が適用されます。
  レート制限はこの項目のテーブルで数えます。
- `status.example.com` には、アクセス制御もレート制限も適用されません。
- `check.example.com` では、WAF 検出ヘッダーが有効です。
  全体の `access` とレート制限が適用されます。
- `gateway.example.com` では、ルールが 400〜599 のステータスコードでブロックしたときに、JSON の本文を返します（HEAD にはボディを送りません）。
  アップストリームの障害のときは、全体の本文があっても、本文を付けません。

### 国のデータベース（`geo`）

```text
{"country_db", "sha256"}
```

国の指定（`deny_countries`・`allow_countries`）を使うときに、クライアントのアドレスの国をこのデータベースで判定します。
設定キーは 2 つとも書きます。

| 設定キー | 内容 |
|---|---|
| `country_db` | 国のデータベースファイルの絶対パス |
| `sha256` | そのファイルの SHA-256。64 桁の小文字の 16 進数 |

例を示します。
`sha256` の値は仮のもので、実際にはファイルに `sha256sum` を実行した値を書きます。

```json
"geo": {
  "country_db": "/etc/tukuyomi-core/country.mmdb",
  "sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
}
```

- **ファイルの形式と用意**: ファイルは MaxMind DB の形式（バージョン 2）です。
  プロキシはデータベースを同梱せず、取得もしません。
  運用者が用意して置いてください。
  データベースの使用許諾は、提供元の条件に従って運用者が守ります。
- **国の決め方**
  - アドレスのレコードの `country.iso_code` で決め、無ければ `registered_country.iso_code` で決めます。
    どちらも無いときと、英大文字 2 字でないときは `UNKNOWN` です。
  - ループバック、プライベート（`10.0.0.0/8`、`172.16.0.0/12`、`192.168.0.0/16`、`fc00::/7`）、リンクローカル、未指定のアドレスは、データベースを検索せずに `UNKNOWN` にします。
    データベースが知らないアドレスも `UNKNOWN` です。
  - IPv4-mapped IPv6 アドレスは、IPv4 として検索します。
  - IPv4 のアドレスだけのデータベース（メタデータの `ip_version` が 4）では、IPv6 のクライアントはすべて `UNKNOWN` になります。
- **`UNKNOWN` に注意する**: `allow_countries` に `UNKNOWN` を書かないと、プライベートなアドレスのクライアント（同じネットワークの監視など）も、IPv4 だけのデータベースを使うときの IPv6 のクライアントも、すべて拒否されます。
  `deny_countries` に `UNKNOWN` を書けば、それらを拒否します。
- **読み込み**
  - 設定の全体を読むコマンド（プロキシの起動、`config check`、SIGHUP と制御ソケットの `reload` によるリロード、`acme renew`、`managed import`、`managed activate`）は、`geo` のファイルを読んで検証します。
    どれも、サービスの OS ユーザーがファイルを読める必要があります。
  - 設定ファイルだけを読むコマンド（`rules` の各コマンド、`managed list`・`managed remove`、`admin` の各コマンドと管理プロセス、ログ送信プロセス）は、`geo` の値の形だけを検証し、ファイルは読みません。
  - 検証するのは、次の点です。
    - 通常のファイルで、シンボリックリンクでなく、256 MiB までであること。全体を読みます。
    - SHA-256 が `sha256` と一致すること。
    - MaxMind DB として読めること。
      メタデータのバージョンが 2、レコードのサイズが 24・28・32 ビット、`ip_version` が 4 か 6 で、検索ツリーが壊れていないことを確認します。
      ツリーが指すレコードをすべて検証し、読めないレコードがあれば受け付けません。
    - 国のデータベースであること。
      `database_type` に `Country` を含むか、ISO コードを持つレコードが 1 つ以上あれば、国のデータベースとみなします。
  - 国の指定があれば、プロキシは検証したファイルの全体をメモリに保持します。
    読むコマンドは、読むたびに全体を検証するので、大きいファイルでは時間とメモリを使います。
  - 国の指定（全体の `access`、`host_policies` の `access`、ルートの `access`）がどこにも無ければ、読んで検証した後で、使わずに捨てます。
    国の指定があって `geo` が無い設定は、受け付けません（`access has a list of countries while geo is left out`）。
  - プロキシは起動のときと、SIGHUP と制御ソケットの `reload` によるリロードのたびに読みます。それ以外のときに読み直すことはありません。
    リロードのたびに全体を検証するので、大きいファイルではそのたびに時間とメモリを使います。
- **入れ替える手順**: 新しいファイルを別の名前で置き、`country_db` と `sha256` を 1 回の置き換えで書き換えます。
  `config check` で検証してから、プロキシにリロードさせます（SIGHUP、`systemctl reload`）。
  管理プロセスはデータベースを読みません。
  同じ名前のファイルだけを入れ替えて `sha256` が合わなくなると、設定の全体を読むコマンドをその間に実行しても、プロキシを再起動しても、設定を受け付けません。
  プロキシのリロードも拒否されます。

## ログ

ログは標準エラーに 1 行 1 件の JSON で出ます。systemd では、ジャーナルに入ります。
設定に `records` があれば、同じ行をファイルにも書きます。起動の最初の行の一部は除きます（下の「ログファイル」）。
さらに `records.ship` があれば、別のプロセス（ログ送信プロセス）がファイルの行を PostgreSQL か MySQL へ送ります（下の「ログ送信プロセス」）。

ログを残せないときにリクエストを通すか拒否するかは、ルートごとに選べます（下の「ログの残し方」）。
短時間で終わるコマンド（`config check`・`rules`・`managed`・`acme`・`admin bootstrap`・`admin reset`）の出力は、人が読む文の行のままです。

どのログも、次の 2 つの項目で始まります。

| 項目 | 内容 |
|---|---|
| `ts` | 記録した時刻。UTC の RFC 3339 形式でミリ秒まで（例: `2026-10-27T03:53:27.123Z`） |
| `type` | `request`、`connection`、`tunnel`、`line`、`audit`、`dropped` のどれか |

どのログでも、値の無い項目は書きません（`null` にはしません）。

### リクエストのログ（`request`）

リクエストのログは、クライアントへ応答を書いたリクエストごとに 1 件出ます。
ヘッダー部の拒否、リダイレクト、ACME のチャレンジへの応答でも出ます。
ログは応答を送り終えたときか切れたときに書くので、ストリーミング応答のログは応答の終わりに出ます。
記録しないリクエストもあります。`records` が `security` のルートが残さないリクエストと、ログ送信プロセスの遅れで `required` のルートが 503 にしたリクエストです（下の「ログの残し方（`keep` とルートの `records`）」）。

```text
{"ts":"2026-10-27T03:53:27.123Z","type":"request","id":"0186af5443bddbd9-1","conn":1,"listener":0,"proto":"h1","tls":false,"client":"192.0.2.10","method":"GET","host":"example.com","path":"/q","class":"blocked","status":403,"reason":"blocked by a rule","ms":3,"mode":"block","engine":"coraza","generation":"2f3bda9b9ca7db60","rule":949110,"rules":[941100,941110],"severity":2,"score":10,"sent":0}
```

| 項目 | 内容 |
|---|---|
| `id` | リクエスト ID。応答の `X-Request-ID` と、アップストリームへ送る `X-Request-ID` と同じです。起動ごとの乱数 16 桁と、リクエストごとの通し番号を `-` でつないだものです。HTTP/2 と HTTP/3 ではストリームごとに 1 つです |
| `conn` | 接続の番号 |
| `listener` | 受けたリスナーの番号（設定の `listeners` の順で、0 から） |
| `proto` | `h1`、`h2`、`h3` のどれか |
| `tls` | TLS のリスナーか |
| `client` | 上の「クライアントのアドレス」で決めたアドレス。ヘッダー部を読む前の応答では、接続の相手のアドレス（`proxy_protocol` のあるリスナーでは、PROXY protocol のヘッダーの送信元のアドレス。ヘッダーにアドレスが無いときは、接続してきた相手のアドレス） |
| `method`、`host`、`path` | リクエストのメソッド、`Host`（HTTP/2 と HTTP/3 では `:authority`）、リクエストターゲットの `?` より前（受けたまま）。WebSocket のための拡張 CONNECT（HTTP/2 と HTTP/3）のメソッドは、検査して送った形の `GET` です。ヘッダー部の検証に通らなかったリクエストにはありません |
| `cut` | 上限で切った項目の名前の一覧（例: `["path"]`） |
| `class` | 下の表 |
| `status` | 応答したステータスコード（何も応答しなかったときは 0） |
| `reason` | 決まった英語の語句（例: `malformed request head`、`body over the limit`、`inspection queue full`、`upstream connection failed`、`denied by access`、`too many requests`） |
| `ms` | かかった時間（ミリ秒） |
| `upstream`、`server` | アップストリームの名前と、最後に接続を試みたサーバーのアドレス（試していなければ `server` はありません） |
| `mode`、`engine`、`generation` | 判定したルールの世代のモード（`block` か `detect`）と、そのエンジン（`coraza` か `modsecurity`）と、世代のフィンガープリントの先頭 16 桁。検査しなかったリクエスト（検査除外のルートで通したリクエストを含みます）にはありません |
| `rule` | ブロックしたルール、または検知のみのモードでブロックするはずだったルールの ID |
| `rules` | ほかに一致したルールの ID。評価の順に 16 個まで。ログに記録しないルール（`nolog`）と、検査プロセスが追加するルール（4000001〜4000011）は入りません。`X-WAF-RuleIDs` に入る ID は、この項目と `rule` の ID が元になります（上の「WAF 検出ヘッダー」） |
| `rules_more` | 16 個より多く一致したとき `true`。WAF 検出ヘッダーで ID を省いたかどうかは示しません |
| `severity` | 一致したルールの重大度のうち、最も重大なもの（0 が最も重大です。ルールの `severity` の値） |
| `score` | CRS のインバウンドの anomaly score（`tx.blocking_inbound_anomaly_score`）。0 のときと、CRS の無いルールセットでは、この項目はありません |
| `body` | ボディの長さ。`Content-Length` があればそれ、無ければそれまでに読んだバイト数（gzip のボディは gzip のままの長さ）。ボディの無いリクエスト、ルートで拒否したリクエスト、ボディの先頭を読み終えられなかったリクエストにはありません |
| `inspected` | 先頭だけを検査して残りを流したリクエストの、検査したバイト数。検査除外のルートで流したボディにはありません |
| `sent` | クライアントへ送った応答のボディのバイト数 |

`class` は次のどれかです。

| `class` | 場合 |
|---|---|
| `forwarded` | アップストリームの応答を返した場合 |
| `blocked` | ルールがブロックした場合 |
| `rejected` | ヘッダー部かボディが拒否された場合。全体の `access`・`rate_limit` とホストごとの設定の 403・429、ルートで拒否した 403・404・421、管理画面のルートで拒否した 421・404・403、リダイレクトのリスナーの 404 も含みます |
| `redirected` | https へリダイレクトした場合 |
| `answered` | ACME のチャレンジに応答した場合 |
| `failed` | こちらの理由で応答できなかった場合（混んでいる、検査できない、アップストリームの失敗） |
| `closed` | 何も応答しなかった場合 |

`forwarded` の `reason` は次のどれかになります。

- `forwarded`: 検査で許可した場合
- `detected by a rule`: 検知のみのモードで、運用者のルールがブロックするはずだったリクエストを通した場合
- `bypassed by a route`: 検査除外のルートの場合
- `closed while the response was sent`: 応答を送り終える前に切れた場合

リクエストから来る文字（`method`、`host`、`path`）では、0x21〜0x7e の外のバイトと `"`・`\` を `%XX`（大文字の 16 進数）にします。
その後、`method` は 32、`host` は 255、`path` は 1024 バイトで切ります。`%XX` の途中では切りません。
受けた `%` はそのまま残すので、受けた `%80` とバイトの 0x80 は、どちらも同じ `%80` になります。

クエリ、ボディ、`Host` 以外のヘッダー（`User-Agent`、`Cookie` など）、ルールに一致した値と変数の名前、ルールの `msg` は記録しません。
パスに秘密の値を入れる作りのサイトでは、その値がログに残ります。

### ほかのログ

リクエストのログのほかに、次のログがあります。

| `type` | 項目 | 場合 |
|---|---|---|
| `connection` | `conn`、`listener`、`client`、`class`、`status`、`reason`、`ms`、`streams` | 応答を書かずに終わった接続（リクエストの前に閉じた、2 つ目からのヘッダー部を拒否した、TLS のハンドシェイクに失敗した、PROXY protocol のヘッダーを受け付けなかったなど）と、HTTP/2 か QUIC の接続の終わり（`streams` は受けたストリームの数。QUIC の場合は、上の `http3` の `reason` の表と、その前の箇条を参照） |
| `tunnel` | `id`（トンネルを開いたリクエストの ID）、`conn`、`client`、`upstream`、`server`、`end`、`ms`、`to_upstream`、`from_upstream` | WebSocket のトンネルが終わった場合（動く前に終わったときも出ます）。`end` は `closed`（両方の向きが終わった）、`idle`、`total`、`error`、`stop`（停止で打ち切った。HTTP/2 と HTTP/3 のトンネルは、動いている間に接続が終わったときも）のどれか。バイト数はハンドシェイクの後に各向きで読んだ量 |
| `line` | `line` | 下の表の文。512 バイトまでで、長い文は切ります。制御文字は空白にします |
| `audit` | （[管理リファレンス](admin-reference.ja.md) を参照） | 管理プロセスの監査ログ。管理プロセスだけが出します。プロキシのログファイルには入りません |
| `dropped` | `count` | 書けずに捨てたログの数（前の `dropped` のログの後に捨てた分） |

`line` の文は次のとおりです。

| 文 | 場合 |
|---|---|
| `start: ...` | 起動の各段階（`start: managed version <version>`、起動するエンジンごとの `start: rules generation <fingerprint>`・`start: rules engine <name>`・`start: rules mode block`（か `detect`）・`start: rules routes <count>`（デフォルトのエンジンが先）、検知のみの世代を選択しているエンジンへ向くアップストリームごとの `start: upstream <name>: engine <engine>, mode detect`、`start: rules store refused: <reason>`、`start: rules generation refused: <reason>`、`start: tls certificate not issued yet (<place>)`、`start: the kernel is ready`、`start: listening`、`start: record file refused: <reason>`、`start: control socket refused: <reason>` など） |
| `reload: ...` | SIGHUP・SIGUSR1・SIGUSR2 と、制御ソケットの `reload` の依頼を受けたこと（`reload: SIGHUP`、`reload: control reload <version>` など）。設定のリロードの各段階と結果（`reload: configuration replaced <sha256>`、`managed` のある設定では `reload: configuration replaced <sha256> managed <version>`、`reload: configuration refused: <reason>`、`reload: tls certificate not issued yet (<place>)`、`reload: rate limit table started anew`、`reload: rate limit table of host policy <name> started anew`、0 から数え直すサーバーがあるアップストリームごとの `reload: upstream <name>: failure counts started anew, servers <number>`、drain か重みの上書きがあったサーバーが新しい設定に無いアップストリームごとの `reload: upstream <name>: drain and weight overrides dropped, servers <number>`、ヘルスチェックで異常と判定していたサーバーが、リロードの後は異常でなくなる、新しい設定にもあるアップストリームごとの `reload: upstream <name>: health state started anew, servers <number>`、検知のみの世代を選択しているエンジンへ向くアップストリームごとの `reload: upstream <name>: engine <engine>, mode detect` など。上の「SIGHUP（設定のリロード）」）。切り替え（SIGUSR1 と制御ソケット。エンジンごとに、始めるときに `reload: starting generation <fingerprint>`・`reload: rules engine <name>`・`reload: rules mode block`（か `detect`）・`reload: rules routes <count>`、準備ができたときに `reload: generation <fingerprint> is ready, switched`、前の世代を停止したときに `reload: generation <fingerprint> retired, engine <engine>, clean true`（か `false`）、すでに稼働している世代のときに `reload: generation <fingerprint> is already running`、起動に失敗したときに `reload: generation <fingerprint> failed to start: <reason>`、切り替えの途中のときに `reload: a switch is in progress, ignored`、拒否したときに `reload: rules store refused: <reason>`）と、証明書の入れ替えの結果 |
| `control: switch ...`、`control: reload ...`、`control: drain ...`、`control: weight ...`、`control: clear ...` | 制御ソケットの切り替え、リロード、drain、重み、消去の依頼への応答（`control: reload <version>: <result> (<reason>)`、`control: drain upstream <name> server <index> <address>: on (<result>[ <reason>])` など。上の「制御ソケット」） |
| `driver: inspector incarnation changed, engine <engine>, inc <count>, restarts <count>` | 検査プロセスが再起動した場合 |
| `driver: stop, engine <engine>, records <count>, held <count>, waiting <count>` | 停止の始めに、起動しているエンジンごとに 1 つ出ます（上の「停止」） |
| `conn <number>: internal fault: <reason>` | プロキシの内部の不整合 |
| `notify: <notice> not sent ...` | systemd への通知を送れなかった場合 |
| `stop: ...` | 停止の理由と、最後の停止の結果（起動できないとき、バインドできない TCP か UDP のアドレスがある場合の `stop: a listen address cannot be bound` と、システムが乱数を返さず QUIC に必要な鍵を作れない場合の `stop: the keys of QUIC cannot be made` を含みます） |
| `accept: the quic endpoint at <address> ended` | `<address>` のリスナーの UDP のソケットが終わった場合。プロキシは動作を続けますが、設定のリロードでバインドし直すまで、このアドレスで QUIC の接続を受け付けません |
| `quic: a task panicked` | QUIC を扱うコードのタスクが panic した場合。この行が出たときは、プロキシは動作を続けます（上の `http3` の最後の制限を参照） |

- `<sha256>` は設定ファイルの SHA-256、`<version>` は managed 設定のバージョン（どちらも 64 桁の 16 進数）、`<fingerprint>` はルールの世代のフィンガープリントです。
  `<place>` は、`managed` の無い設定では `listener <number>, certificate <number>`、`managed` のある設定では `admin route` か `site <name>` です。

### ログを書けないとき

ログを書く仕組みと、書けないときの扱いは次のとおりです。

- ログは 1024 件の待ち行列に入れて、1 つのスレッドだけが書きます。リクエストの処理と停止は書き込みを待ちません。
- 待ち行列が満杯になったときは、そのログを捨てて、捨てた数を数えます。
  書けるようになってから、`dropped` のログを 1 件出します。
  標準エラーを読む側が止まると、こうなります。
- 書き込みに失敗したとき（`/dev/full` など）は、そのログは失われます。
  失ったログの数は別に数えます。
- どちらの数も、監視の `/metrics` で見られます（`tukuyomi_records_dropped_total`、`tukuyomi_record_write_errors_total`）。
  標準エラーが詰まっている間は、ログでは通知できません。
- 1 件の大きさは 4 KiB 未満です。
  項目ごとの上限があるので、この大きさを超えることはなく、ログを切ることもありません。
- ログファイル（`records`）に書けないときは、その行がファイルに入らないだけで、標準エラーには出ます。
  件数は `tukuyomi_record_file_errors_total` で見られます（下の「ログファイル」）。
- ここまでは、ログを残せなくてもリクエストを通すデフォルトの扱い（`best_effort`）です。
  ログを残せないときにリクエストを拒否するルートも選べます（下の「ログの残し方」）。

### ログファイル（`records`）

設定に `records` を書くと、指定したディレクトリのファイルにも、標準エラーに出すログと同じ行を書きます。
省略すると、ログは標準エラーにだけ出ます。
ログファイルを開く前に出る起動の最初の行は、標準エラーにだけ出ます。たとえば、`start: configuration accepted` や `start: rules …` の行です。
管理プロセスはこのファイルを読んでログを検索します。

```text
{"dir", "file_bytes", "files", "keep"?, "sync_ms"?, "ship"?}
```

`dir`、`file_bytes`、`files` は必ず書きます。

| 設定キー | 範囲 | 意味 |
|---|---|---|
| `dir` | 絶対パス、3840 バイトまで | ファイルを置くディレクトリ。プロキシは作らないので、先に作ります。条件は、シンボリックリンクではないディレクトリであること、所有者がプロキシの OS ユーザーであること、グループとその他のユーザーに権限が無いことです |
| `file_bytes` | 1 MiB〜1 GiB | 1 つのファイルのサイズ。使用中のファイルに書くとこれを超える行は、次のファイルから書きます |
| `files` | 2〜64 | 残すファイルの数（使用中のものを含む）。`ship` があり、`keep` かルートの `records` に `required` があるときは 3 以上 |
| `keep` | `best_effort`、`required` | 自分の `records` を持たないルートとデフォルトのアップストリームの、ログの残し方（下の「ログの残し方」）。省略すると `best_effort` |
| `sync_ms` | 1〜60000 | 書いた行をディスクへ同期する（`fsync`）間隔の上限。省略すると同期せず、OS に任せます（下の「ファイルに入る行」） |
| `ship` | `{"db_driver", "db_dsn_file", "batch", "interval_ms", "retention_days"}` | ログ送信プロセスの設定（下の「ログ送信プロセス」）。プロキシはログ送信プロセスを動かさず、ログ送信プロセスの遅れを見るだけです |

- **使うディスクの量**: 多くても `file_bytes × files` です。
  1 件は 4 KiB 未満なので、1 つのファイルが `file_bytes` を超えることはありません。
- **名前とローテーション**
  - 使用中のファイルは `records.log` です。
    古いファイルは、`records.1.log`、`records.2.log` と続き、`records.<files - 1>.log` が最も古いファイルです。
  - 行を追加すると `file_bytes` を超えるときは、先に次のファイルへローテーションします。
    まず、`records.log` を `records.rotating` にリネームします。
    次に、`records.N.log` を `records.N+1.log` にリネームします（N は `files - 2` から 1 まで）。
    最後に、`records.rotating` を `records.1.log` にして、新しい `records.log` を開きます。
    いちばん古いファイルは、置き換えられて無くなります。
  - リネームの途中で失敗したら、`records.rotating` を戻します。
    ローテーションの途中で止まって `records.rotating` が残ったときは、次のローテーションで置き換わります。
  - どのファイルも、行の途中では切れません。
  - `files` を小さくして再起動すると、起動のときとローテーションのたびに、`records.<files>.log` 以降の古いファイルを削除します（`records.63.log` まで）。
    削除するのは、所有者がプロキシの OS ユーザーである通常のファイルだけです。
- **開き方**
  - `records.log` は、無ければ 0600 で作り、追記で開きます。
    シンボリックリンク、FIFO、ディレクトリ、別の OS ユーザーのファイルは受け付けません。
    グループかその他のユーザーに権限があるファイルは、書く前に 0600 にします。
  - 次の行が途中の行とつながらないように、最後の行が改行で終わっていないファイル（書いている途中で落ちたときなど）には先に改行を書きます。
  - 起動のときに開けなければ、`start: record file refused: <reason>` の文を出し、検査プロセスを起動せずに止まります（exit 1）。
- **ファイルに入る行**
  - 標準エラーに出す行をすべて同じ形で書きます。
    1 行を 1 回の `write` で書き、標準エラーへ書いた後にファイルへ書きます。
  - ファイルを開く前に出た行（設定の検証からルールの世代までの `start:` の文）は入りません。
  - `sync_ms` が無ければ、ディスクへの同期（`fsync`）はしません。
    同期しないので、電源が落ちると、OS がまだディスクに書いていない行は失われます。
  - `sync_ms` があれば、同期していない行のうち最も古いものが `sync_ms` だけ待ったときに、ファイルを同期します。後に行が来なくても同期します。
    ローテーションの前にも、リネームするファイルを同期します。
    電源が落ちたときに失われるのは、最後の同期より後の行です。
    同期の失敗は、書き込みの失敗と同じように扱います（下の「ファイルに書けないとき」）。
- **ファイルが外部から動かされたとき**: `records.log` のパスは、1 秒に 1 回まで検証します。ローテーションの前にも検証します。
  パスにファイルが無いとき、または開いているものとは別のファイルのときは、開いているファイルを閉じます。
  そのときの行はファイルに入らず、`tukuyomi_record_file_errors_total` に数えます。
  次の行で、`records.log` を新しく作って開きます。
- **ファイルに書けないとき**
  - 書き込み、`open`、リネームが失敗すると、その行はファイルに入らず、ファイルを閉じて `tukuyomi_record_file_errors_total` に数えます。
    行は標準エラーには出ます。リクエストの処理は待ちません。
  - 閉じている間に来た行もファイルに入らず、同じように数えます。
    失敗から 1 秒以上たってから来た最初の行でファイルを開き直すので、ディスクが壊れたままでも再試行は 1 秒に 1 回までです。
  - 途中まで書けた行は、書く前のサイズまで切り戻します。
  - 同期（`sync_ms`）が失敗したときも、ファイルを閉じて同じ件数に数えます。
  - ディレクトリは、開き直す前とローテーションの前に、起動のときと同じように検証します。
- **ログ送信プロセスのファイル**: `ship` があれば、ログ送信プロセスが同じディレクトリに `ship.state`（送った位置）を置き、書き換えの間だけ `ship.state.new` も置きます。
  プロキシは `ship.state` を読むだけで、どちらも削除しません。

### ログの残し方（`keep` とルートの `records`）

ルートごとに、ログを残せないときの扱いと、残すログを選べます。
ルートの `records` を書かなければ、全体の `records.keep` に従います。`records.keep` を書かなければ、`best_effort` です。

| 値 | ログを残せないとき | 書くログ |
|---|---|---|
| `best_effort` | ログを捨てて数え、リクエストは通します（上の「ログを書けないとき」） | すべて |
| `required` | そのルートの新しいリクエストを 503 で拒否します | すべて |
| `security` | `best_effort` と同じです | ルールが判定したリクエスト（ブロックと、検知のみのモードでブロックするはずだったもの）、検査できなかったリクエスト（検査プロセスに依頼できなかった 503 を含みます）、全体の `access`・`rate_limit` とホストごとの設定で拒否したリクエスト、受け付けた後に応答の前に切れたリクエスト（下）だけ。通常どおり許可したリクエストのログは書きません。ブロックしないルールに一致しただけで、応答に WAF 検出ヘッダーが付いたリクエストも同じです |

`required` のルートは、次の 3 つがそろうときだけ、リクエストを受け付けます。

1. ログファイルへの最後の書き込み（と同期）が通っていて、ログを書くスレッドが動作中の状態です。
2. ログ送信プロセス（`ship`）があるなら、ログ送信プロセスがまだ送っていないバイト数が、ファイル `files − 2` 個分（`file_bytes × (files − 2)`）より少ない状態です。
   送っていないログがローテーションで消える前に拒否するためです。
   ログ送信プロセスの遅れが分からないとき（`ship.state` が読めないとき、形式が違うとき、90 秒より前に書かれたとき、ログファイルのどれでもないファイルを指すとき）も拒否します。
   `files` が 3 より少ないときは、遅れでは拒否しません。
3. ログの待ち行列に枠が空いている状態です。
   枠は待ち行列の 1024 のうち 512 までです。
   `required` のルートのリクエストを同時に 512 より多く受け付けると、超えた分のリクエストは 503 になります。

- 拒否したリクエストには 503 で応答し、`tukuyomi_records_refused_total` に数えます。
  拒否したリクエストのログは `best_effort` の扱いで書き、書けなければ捨てて数えます。このログの `reason` は `records cannot be kept` です。
  ログ送信プロセスの遅れで拒否したときは、そのログは書かずに数えるだけです。
  拒否したリクエストのログで、送っていないログがローテーションで消えるまでの余裕を使わないためです。
- 受け付けたリクエストは、ボディを読む前に枠を確保し、ログを待ち行列に入れるまで持ち続けます。
  そのリクエストのログは、待ち行列が満杯でも捨てません。
- 受け付けた後に書き込みが失敗したら、失敗を数え、それより後の `required` のリクエストを拒否します。
  書き込みは失敗の 1 秒後から再試行し、通れば受け付けに戻ります。
- ログ送信プロセスの遅れは、プロキシが見積もります。
  `ship.state` を 1 秒に 1 回読み、その位置より後のバイト数（指すファイルの残りと、それより新しいファイル）に、読んだ後に書いたバイト数を加えます。
  遅れが閾値より少なくなれば、受け付けに戻ります。
- ログは応答を送り終えた後に書くので、`required` でも、クライアントに応答する前にログがあることまでは約束しません。
  次の 2 つのログは抜けることがあります。
  - 書き込みが失敗し始めたときに、受け付け済みだったリクエストのログ
  - 電源が落ちたときの、最後の同期より後のログ（`sync_ms` が無ければ OS に任せます）
- `required` を使うには、`records` が必要です。
  `ship` と `required` を両方使うときは、`files` を 3 以上にします（上の「値どうしの関係」）。

次のリクエストのログは、ルートの値と `records.keep` にかかわらず `best_effort` の扱いで書き、書けなければ捨てて数えます。

- 全体の `access`・`rate_limit` とホストごとの設定の 403 と 429
- TLS の接続で、証明書が `Host` を持たないリクエストの 421
- どのルートにも一致せず、デフォルトのアップストリームも無いリクエストの 404
- ヘッダー部の検証で拒否したリクエスト、https へのリダイレクト、ACME のチャレンジへの応答
- ルートの `access` の 403 と、ルートの `max_body` の 413
- 接続のログ（`connection`）とトンネルのログ（`tunnel`）

どれもルートを決める前に応答するか、ボディを読まずに応答するもので、アップストリームへは何も送りません。

受け付けた後で応答の前に切れたリクエスト（HTTP/1.1 でクライアントが接続を閉じた、HTTP/2 でストリームをリセットした、HTTP/3 でクライアントがリクエストを取り消した、または QUIC の接続が切れた）と、ボディの途中でクライアントが切断したリクエストのログは、どのルートでも書きます。アップストリームに届いたかもしれないためです。

### ログを読めるユーザー

ログにはクライアントのアドレスとパスが入ります。
ログがどこにあり、誰が読めるかは次のとおりです。

- **ジャーナル**: ジャーナルを読めるユーザーは、ログを読めます。
  root のほか、Ubuntu では `adm`・`systemd-journal` のグループのユーザーがジャーナルを読めます。
  グループに入れる OS ユーザーは最小限にしてください。
  保存の期間と容量は、journald の設定で決めます（[ビルドと配置](../build/binary-deployment.ja.md) の「systemd」）。
- **ログファイル（`records`）**: 0600 のファイルが 0700 のディレクトリにあり、読めるのはプロキシの OS ユーザーと root です。
  管理プロセスは同じ OS ユーザーとしてこのファイルを読み、管理プロセスのユーザーに見せます（[管理リファレンス](admin-reference.ja.md)）。
- **DB のテーブル**: ログ送信プロセスを使うときは、ここにも同じログが入ります。
  テーブルを読める DB のユーザーも最小限にしてください。

## ログ送信プロセス

ログ送信プロセス（`tukuyomi-records-ship`）は、プロキシのログファイルを読み、その行を PostgreSQL か MySQL のテーブルへ順に入れる、プロキシとは別のプロセスです。
プロキシはログ送信プロセスを動かさず、DB にも接続しません。
DB に接続するライブラリと DB のパスワードは、ログ送信プロセスの実行ファイルとプロセスにだけあります。

ビルドとユニットは、[ビルドと配置](../build/binary-deployment.ja.md) を参照してください。
動作を確認しているのは、PostgreSQL 16・18 と MySQL 8.0 です。

### ログ送信プロセスの起動

```text
tukuyomi-records-ship <config>
```

- `<config>` にはプロキシと同じ設定ファイルを絶対パスで指定します。
  設定ファイルはプロキシと同じ検証で読みます。
  設定ファイルには `records.ship` が必要です。
  無ければ、`records-ship: configuration refused: there is no records.ship object` の行を出して終わります。
- 読むのは設定ファイルだけで、managed ストアのバージョンと国のデータベースは読みません。
- 未知の設定キーのある設定ファイルは受け付けません。
  設定に新しい設定キー（`managed`、`host_policies`、`expose_waf_debug_headers`、`block_response`、`upstream_error_response`、`kernel.default_engine`、アップストリームの `engine`、`http3` など）を書く前に、ログ送信プロセスをプロキシと同じビルドに入れ替えてください（[ビルドと配置](../build/binary-deployment.ja.md) の「ログ送信プロセスのユニット」）。
- プロキシと同じ OS ユーザーで動かします。
  root では動きません。ユーザー ID の 4 つのどれかが 0 なら、起動しません。
  ログのディレクトリについても、この OS ユーザーのディレクトリであること、シンボリックリンクではないこと、グループとその他のユーザーに権限が無いことを検証します。
  `ship.state` をそこに書くためです。
- ログのディレクトリを置くファイルシステムは、ファイルの作成時刻（`statx` の btime）を返す必要があります。
  ログ送信プロセスがログファイルを inode と作成時刻の組み合わせで見分けるためです（ファイルシステムは削除したファイルの inode の番号をすぐに使い回します）。
  作成時刻を返さないファイルシステムでは、ログ送信プロセスは起動しません。
  このときプロキシは、ログ送信プロセスの遅れが分からないものとして `required` のリクエストを拒否します。
- 起動の順は、設定、ログのディレクトリ、接続文字列のファイル（下）、シグナルの受け付けです。
  `NOTIFY_SOCKET` があれば、最後に `READY=1` を送ります。
  DB には 1 回目の処理で接続します。
  接続できなければ、動作中に DB が止まったときと同じように、待って再試行します。

| exit | 場合 |
|---|---|
| 0 | SIGTERM、SIGINT、SIGHUP で停止した場合。動作中の 1 回分を終えてから停止し、`STOPPING=1` を送ります |
| 1 | 接続文字列が読めない、または受け付けられなかった場合。DB がログインを拒否した場合（下の「ログ送信プロセスのエラー」）。そのほかの失敗 |
| 2 | 引数のエラー、設定が受け付けられなかった場合 |

- DB を呼び出している間は、停止のシグナルの処理が待たされます。
  1 回の呼び出しは 30 秒まで、接続は 10 秒までです。
  1 回分の処理の中には呼び出しが数回あるので、停止するまでに長いと 1〜2 分かかります。
- 行と位置は同じトランザクションで DB に入るため、SIGKILL で停止しても、次の起動は DB に残った位置から続けます。

### `records.ship`

```text
{"db_driver", "db_dsn_file", "batch", "interval_ms", "retention_days"}
```

5 つとも書きます。

| 設定キー | 範囲 | 意味 |
|---|---|---|
| `db_driver` | `pgsql`、`mysql` | 送る DB の種類 |
| `db_dsn_file` | 絶対パス、3840 バイトまで | 接続文字列のファイル（下）。プロキシはこのファイルを開きません |
| `batch` | 1〜10000 | 1 つのトランザクションに入れる行の数の上限 |
| `interval_ms` | 100〜60000 | 送る行が無かったときに、次の回まで待つ時間。失敗の後に待つ時間の初期値でもあります |
| `retention_days` | 0〜3650 | DB に残す日数。0 なら削除しません |

```json
"records": {
  "dir": "/var/lib/tukuyomi-core/records",
  "file_bytes": 16777216,
  "files": 8,
  "sync_ms": 1000,
  "ship": {
    "db_driver": "pgsql",
    "db_dsn_file": "/etc/tukuyomi-core/records-db.dsn",
    "batch": 500,
    "interval_ms": 1000,
    "retention_days": 90
  }
}
```

### 接続文字列（`db_dsn_file`）

接続文字列はパスワードを含むので、設定ファイルには書かず、別のファイルに置きます。

- **ファイルの条件**: 通常のファイルであること、所有者がログ送信プロセスの OS ユーザーであること、グループとその他のユーザーに権限が無いこと（0600）です。
  大きさは 16 KiB までで、中身は UTF-8 の文字です。
  受け付けないときの文には、ファイルの名前も内容も入りません。
- **PostgreSQL**: `host=db.example.com port=5432 user=tukuyomi_ship password=<password> dbname=records` の形式か、`postgresql://` の URL（`tokio-postgres` の形式）で書きます。
  テーブルは接続の `search_path` の最初のスキーマに作ります。
  - 同じホストの PostgreSQL には、Unix ドメインソケットと peer 認証（OS ユーザーの名前と同じ名前のロール）で接続すれば、パスワードは必要ありません。
    例: `host=/var/run/postgresql user=tukuyomi dbname=tukuyomi_records sslmode=disable`。
- **MySQL**: `mysql://<user>:<password>@<host>:<port>/<db-name>` の URL（`mysql_async` 0.37 の形式）で書きます。
  DB の名前が必要で、テーブルはその DB に作ります。
  URL の中で記号を使う値は、パーセントエンコーディングで書きます。

TLS の扱いは次のとおりです。

| | PostgreSQL | MySQL |
|---|---|---|
| 書かないとき | TLS。証明書とホスト名を検証します | TLS。証明書とホスト名を検証します |
| 受け付ける指定 | `sslmode=require`、`verify-ca`、`verify-full`。どれも証明書とホスト名を検証します（`require` でも検証します） | `require_ssl=true`、`verify_ca=true`、`verify_identity=true` |
| 受け付けない指定 | `sslmode=prefer`、`allow`（相手が TLS を拒否すると平文にフォールバックします） | `verify_ca=false`、`verify_identity=false`（検証を外します） |
| 平文 | `sslmode=disable` と書いたときだけ（ループバックや Unix ドメインソケット向け） | `require_ssl=false` と書いたときだけ。Unix ドメインソケット（`socket`）は、このときだけ使えます |

- 証明書の検証には、システムの認証局を使います。
  環境変数 `SSL_CERT_FILE` が指すファイルを読みます。
  `SSL_CERT_FILE` が無いときは、ディストリビューションごとの保存先にあるバンドル（Debian・Ubuntu、Fedora・Red Hat、openSUSE）を読みます。
  接続文字列では認証局のファイルを指定できないので、自前の認証局の証明書は `SSL_CERT_FILE` で渡します。
- TLS を提供しないサーバーには、接続しません。
- MySQL では、サーバーが名乗る Unix ドメインソケットへは移らず、接続文字列のアドレスのままで接続します。

### ログのテーブル

DB に接続したとき、ログ送信プロセスはテーブルを探し、無いテーブルだけを作ります。

| テーブル | 内容 |
|---|---|
| `tukuyomi_records` | ログの行ごとに 1 つ。`id`（通し番号）、`ts`、`type`、`request_id`、`client`、`method`、`host`、`path`、`class`、`status`、`reason`、`ms`、`upstream`、`mode`、`engine`、`generation`、`rule`、`rules`（文字列）、`score`、`body`、`sent`、`raw`（行そのもの）、`line_hash`（行の SHA-256。UNIQUE） |
| `tukuyomi_records_state` | ログのディレクトリ（`source`、`records.dir` のパス）ごとの、送った位置（`inode`、`born`、`offset`、`lost_lines`、`updated`） |
| `tukuyomi_records_schema` | スキーマのバージョン（現在は 1） |

- インデックスは、`ts`、`(type, ts)`、`request_id`、`rule` にあります。
- テーブルがそろっていてバージョンの行があれば、ログ送信プロセスは何も作らないので、ログ送信プロセスの DB のユーザーにテーブルを作る権限は必要ありません。
  - 作る権限を渡したくないときは、作る権限のあるユーザーでログ送信プロセスを一度動かし、テーブルを作らせます。
    その後で、ログ送信プロセスが接続に使う DB のユーザーを変更します。
  - テーブルを手で作るときは、ログ送信プロセスが作る形（`records-ship/src/store/pgsql.rs`、`records-ship/src/store/mysql.rs` の `CREATE TABLE`）のとおりに作ります。
    バージョンのテーブルには、1 の行も入れます。
    バージョンの行が無いと、ログ送信プロセスはテーブルを作ろうとするので、作る権限が必要になります。
- `tukuyomi_records_schema` に、このログ送信プロセスより新しいバージョンがあれば、ログ送信プロセスはその DB にログを送りません（`the schema of the database is newer than this program`）。
- 1 つのログのディレクトリには、ログ送信プロセスを 1 つだけ動かします。
  別のホストにあるプロキシのログを同じテーブルへ送るときは、`records.dir` のパスを変えるか、別のスキーマや DB にします。
  送った位置を `records.dir` のパスで分けるためです。
- **PostgreSQL**: テーブルを作る間は、アドバイザリーロックを取得します。
- **MySQL**: テーブルは InnoDB で作ります。
  文字は `utf8mb4`、照合順序は `utf8mb4_bin`、行フォーマットは `DYNAMIC` で、時刻は UTC の `DATETIME(3)` です。
  接続ごとに、`sql_mode` を厳格な設定（`STRICT_ALL_TABLES` を含む）にし、タイムゾーンを UTC にします。
  テーブルを作る間は、`GET_LOCK` でロックを取得します。
  サーバーの `max_allowed_packet` は 2 MiB 以上にしてください（1 つの `INSERT` に 100 行まで入ります）。
  `records.dir` のパスは 512 文字までにしてください。
  超えると、ログ送信プロセスは `a value does not fit the database` の行を出して止まります。

### 送信の仕組み

- 1 回の処理では、ログファイルの行を `batch` 個まで読みます。
  1 つのトランザクションの中で、読んだ行を入れて位置のテーブルを進めます。
  コミットの後に `ship.state` を書きます。
  ログ送信プロセスが落ちても、次の回は DB の位置から続けます。
- `batch` 個そろった回の後は、すぐに次の回へ進みます。
  送る行が無かった回の後は、`interval_ms` 待ちます。
  失敗の後は、待つ時間を `interval_ms` から倍ずつ 1 分まで延ばします。うまくいった回の後は、元に戻します。
- DB に接続できない間も、送る行が無い間も、`ship.state` を 1 秒に 1 回は書き直します。
  プロキシはこれを見て、ログ送信プロセスが動作中であると判断します。
- ログファイルは名前ではなく inode と作成時刻で追跡するので、ローテーションでリネームされても続きから読みます。
  使用中のファイルの最後にある改行の無い行は、プロキシが書いている途中かもしれないので、次の回に回します。
- すべての `type` の行を送ります。
  JSON のオブジェクトの行で、`type` がログ送信プロセスの知っている種類のときは、その項目を同じ名前の列に入れます。
  無い項目の列と、型の違う項目の列は空です。
  それ以外の行は、`type` を `unknown` にして入れます。
  行そのものは、いつも `raw` に残ります。
- 列の長さは、プロキシが書く上限に合わせてあります。
  長い値は切ります（`method` 32、`host` 255、`path` 1024、`request_id` 128 バイト）。
  UTF-8 でない行は、`raw` では不正なバイトを U+FFFD にします。`line_hash` は元のバイトのハッシュです。
- `line_hash` が UNIQUE なので、二重に送った行も同じバイト列の行も 1 つになります。
- `retention_days` が 0 でなければ、それより古い行を 1 分に 1 回、1000 行まで削除します。
  1000 行を削除できたときは、続けて削除します。
  古さはログの `ts`（プロキシの時計）で決めます。

### 送れないログ

- ログ送信プロセスが読む前にローテーションで消えたログファイルの行は、失われます。
  - ログ送信プロセスが開いていたファイルなら、失われた行を数えて位置の `lost_lines` に加えます。
    `records-ship: a record file was removed before it was shipped, <count> lines lost` の行も出します。
  - ログ送信プロセスが開く前に消えたファイルの行は、数えられません。
    `lines may be lost` を含む行だけを出します。この行は何も失われていないときにも出ることがあります。
    ログ送信プロセスが開く前にファイルが消えるのは、DB に長く接続できない間に、プロキシが `files` より多くローテーションしたときなどです。
- プロキシの `required` のルートは、そうなる前にリクエストを拒否します（上の「ログの残し方」）。`best_effort` と `security` のルートは拒否しません。
- ログ送信プロセスは切り詰めたファイルを同じファイルとみなし、その先頭の行を送らないことがあります。
  ログファイルは切り詰めないでください（logrotate の `copytruncate` など）。ローテーションはプロキシが自分で行います。

### ログ送信プロセスのエラー

- ログ送信プロセスのログは、プロキシと同じ 1 行 1 件の JSON で、標準エラーに出ます。
  `type` は `line` で、文は `records-ship:` で始まります。
  文には、接続文字列、ログ、サーバーが返した文の値を入れません。
  DB のエラーは、決まった文と、サーバーが返した SQLSTATE で示します（例: `records-ship: the database refused or failed a request (SQLSTATE 42000)`）。
- DB がログインを拒否したときは、待っても直らないので、`records-ship: stop: the login is refused, which waiting does not mend` の行を出して終わります（exit 1）。
  ログインの拒否に当たるのは、PostgreSQL では SQLSTATE が 28 で始まるもの、MySQL では 1045 です。
- ほかの拒否のときは、上の待ち時間を置いて再試行し、そのたびに行を出します。
  DB が無い、DB への権限が無いといった拒否も、MySQL の 1130（そのホストからの接続を許可しない）と 3118（アカウントがロックされている）もこれに当たります。

## 監視

設定に `status` を書くと、そのループバックアドレスで監視のリクエストに応答します。応答に認証はありません。
監視のリクエストは次の 3 つです。

| リクエスト | 応答 |
|---|---|
| `GET /healthz` | 200 `ok`。プロキシが応答できることだけを示します |
| `GET /readyz` | 準備ができていれば 200 `ready`。できていなければ 503 と理由の語: `starting`（リスナーをバインドする前）、`inspector down`（起動しているエンジンの、どれかの検査プロセスが稼働していない。再起動の間も含みます）、`stopping`（停止が始まった後） |
| `GET /metrics` | 200 と、下の表のメトリクス（Prometheus のテキスト形式、`text/plain; version=0.0.4`） |

- 準備ができているのは、起動しているすべてのエンジンの検査プロセスが稼働していて、リスナーをすべてバインドし、停止が始まっていないときです。
  世代を切り替えている間は、古い世代が応答するので、準備ができた状態のままです。
- `HEAD` には同じステータスコードで、ボディを付けずに応答します。
  ほかのメソッドには 405 で応答します。
  ほかのリクエストターゲットには、クエリの付いたものも含めて 404 で応答します。
  HTTP/1.1 でないリクエストと、4 KiB に収まらないヘッダー部には、400 で応答します。
- 1 つの接続で 1 つのリクエストに応答し、応答したら閉じます。
  同時に応答する接続は 8 つまでで、転送の `max_conns` とは別に数えます。
  それを超えた接続は、受け付けてすぐに閉じます。
  ヘッダー部を待つのは 2 秒まで、応答を書くのも 2 秒までです。
- 監視のリクエストは検査も転送もせず、ログにも記録しません。
  全体の `access` と `rate_limit`、ホストごとの設定も適用されません。
- 監視用のリスナーは検査プロセスより前にバインドし、停止の 3 の後に閉じます。それまで `/healthz` は 200 を返します。

### メトリクス（`/metrics`）

メトリクスの値はプロキシのメモリの中にあり、再起動すると 0 から数えます。
ラベルの値は、決まった語、設定の名前、アップストリームの中でのサーバーの番号（10 進数）だけで、リクエストから来る値はラベルにしません。

| 名前 | 型 | ラベル | 内容 |
|---|---|---|---|
| `tukuyomi_requests_total` | `counter` | `class` | リクエストの数。ログを書かないリクエストも数えます（`class` はログと同じ 7 つ） |
| `tukuyomi_waf_rule_hits_total` | `counter` | `decision`（`block`、`detect`） | `block` はルールがブロックしたリクエスト、`detect` は検知のみのモードでルールがブロックするはずだったリクエストのうち、アップストリームの応答を返したものです。どちらも、WAF 検出ヘッダーを付けた応答の数ではありません |
| `tukuyomi_uninspectable_total` | `counter` | `reason` | 検査できなかったリクエスト（`invalid`、`queue_full`、`unavailable`、`wait_deadline`、`verdict_deadline`、`inspector_lost`、`protocol`、`inspector_error`、`not_created`、`cancelled`） |
| `tukuyomi_policy_refusals_total` | `counter` | `policy`（`access`、`rate_limit`） | アクセス制御とレート制限で拒否したリクエスト（全体の設定とホストごとの設定の、アクセス制御の 403 とレート制限の 429）。ルートの `access` と `admin.route.access` の 403 は数えません |
| `tukuyomi_proxy_protocol_refusals_total` | `counter` | `reason`（`untrusted`、`invalid`、`timeout`、`closed`） | `proxy_protocol` のあるリスナーで、リクエストの前に閉じた接続。相手が `trusted_cidrs` に入らない、ヘッダーを受け付けない、時間内にヘッダーがそろわない、ヘッダーがそろう前に接続が閉じた、のどれかです（上の「PROXY protocol（`proxy_protocol`）」）。リスナーごとには分けません |
| `tukuyomi_rate_limit_keys` | `gauge` | | レート制限が今数えているクライアントの数。全体とホストごとの設定のすべてのテーブルの合計（`keys` のうち使っている分）。レート制限が無ければ 0 |
| `tukuyomi_rate_limit_evicted_total` | `counter` | | カウントが残っているのに、場所を空けるためにテーブルから外したクライアントの数。すべてのテーブルの合計で、設定のリロードでテーブルが切り替わっても減りません。レート制限が無ければ 0 |
| `tukuyomi_connections_accepted_total` | `counter` | | 受け付けた接続（QUIC の接続を含みます） |
| `tukuyomi_connections_open` | `gauge` | | 開いている接続（QUIC の接続を含みます） |
| `tukuyomi_connection_permit_waits_total` | `counter` | | 接続を受け付けるときに接続の枠を待った回数（`max_conns` に達した回数の目安）。QUIC の接続の試みは待たないので、ここには数えません（`tukuyomi_quic_refusals_total` を参照） |
| `tukuyomi_tls_handshake_failures_total` | `counter` | | TCP 上の TLS のハンドシェイクの失敗とタイムアウト。QUIC のハンドシェイクの失敗は `tukuyomi_quic_handshake_failures_total` に入ります |
| `tukuyomi_quic_retries_total` | `counter` | | 送信元のアドレスを確かめていないクライアントから来た QUIC の接続の試みのうち、Retry を送ったもの |
| `tukuyomi_quic_refusals_total` | `counter` | | 拒否した QUIC の接続の試み。`max_conns` の枠が残っていなかったとき、または Retry を送れなかったときです |
| `tukuyomi_quic_handshake_failures_total` | `counter` | | 失敗した、または時間内に終わらなかった QUIC のハンドシェイク |
| `tukuyomi_body_buffer_bytes` | `gauge` | | ボディなどのバッファリングに使っている予算のバイト数（`max_buffered_bytes` のうち使っている分） |
| `tukuyomi_inspections_waiting` | `gauge` | | 検査のスロットを待っているリクエスト（エンジンごとの `wait_queue` のうち使っている分の、全エンジンの合計） |
| `tukuyomi_inspector_up` | `gauge` | | 起動しているエンジンの検査カーネルがすべて準備できていれば 1、そうでなければ 0 |
| `tukuyomi_inspector_restarts_total` | `counter` | | 検査プロセスの再起動（全エンジンの合計） |
| `tukuyomi_inspector_engine_up` | `gauge` | `engine`（`coraza`、`modsecurity`） | エンジンの検査カーネルの準備ができていれば 1、そうでなければ 0。起動しているエンジンごとに 1 つ |
| `tukuyomi_inspector_engine_restarts_total` | `counter` | `engine`（`coraza`、`modsecurity`） | エンジンの検査プロセスの再起動。起動しているエンジンごとに 1 つ |
| `tukuyomi_rules_generation_info` | `gauge` | `generation`（フィンガープリントの先頭 16 桁）、`mode`、`engine` | リクエストを受けている世代。値はいつも 1。起動しているエンジンごとに 1 つ |
| `tukuyomi_rules_switches_total` | `counter` | `result`（`switched`、`refused`、`failed`） | SIGUSR1 と制御ソケットによる世代の切り替え |
| `tukuyomi_certificate_reloads_total` | `counter` | `result`（`replaced`、`refused`） | SIGUSR2 による証明書の再読み込み |
| `tukuyomi_config_reloads_total` | `counter` | `result`（`replaced`、`refused`） | SIGHUP と制御ソケットの `reload` による設定のリロード。リロードの途中に受けて無視した SIGHUP と、リロードを始めなかった `reload` の依頼（`busy`、`unmanaged`、`error` の応答）は数えません |
| `tukuyomi_upstream_failures_total` | `counter` | `group` | アップストリームのサーバーの失敗。設定のリロードで、除外を続けるサーバーがあっても、0 から数え直します（「SIGHUP（設定のリロード）」） |
| `tukuyomi_upstream_server_usable` | `gauge` | `group`、`server` | 今そのサーバーを選べれば 1、drain しているか、異常と判定しているか、除外していれば 0。`server` は、アップストリームの中でのサーバーの番号です。名前を解決した後の並びで 0 から数えます（制御ソケットの `servers` の依頼の `index` と同じ）。設定のすべてのアップストリームの、すべてのサーバーに 1 つずつ |
| `tukuyomi_upstream_server_excluded` | `gauge` | `group`、`server` | 失敗のためにそのサーバーを除外していれば 1、そうでなければ 0。サーバーが 1 つだけのアップストリームは除外しないので 0 で、`max_fails` が 0 のサーバーも 0 です |
| `tukuyomi_upstream_server_draining` | `gauge` | `group`、`server` | 運用者がそのサーバーを drain していれば 1、そうでなければ 0。drain しているサーバーは `tukuyomi_upstream_server_usable` も 0 で、`tukuyomi_upstream_server_excluded` は失敗による除外だけを示します |
| `tukuyomi_upstream_server_unhealthy` | `gauge` | `group`、`server` | アップストリームのヘルスチェックで、そのサーバーを異常と判定していれば 1、そうでなければ 0。`health` が無いアップストリームのサーバーと、まだヘルスチェックしていないサーバーは 0 です。異常のサーバーは `tukuyomi_upstream_server_usable` も 0 で、`tukuyomi_upstream_server_excluded` は失敗による除外だけを示します |
| `tukuyomi_upstream_server_requests_in_progress` | `gauge` | `group`、`server` | そのサーバーで処理中のリクエストの数（「`forward`」の `balance` の `least_conn`） |
| `tukuyomi_records_dropped_total` | `counter` | | 捨てたログ（上の「ログを書けないとき」） |
| `tukuyomi_record_write_errors_total` | `counter` | | 書き込みに失敗したログ |
| `tukuyomi_record_file_errors_total` | `counter` | | ログファイルに書けなかったログと、失敗した同期（上の「ログファイル」） |
| `tukuyomi_records_refused_total` | `counter` | | `required` のルートで、ログを残せないために 503 で拒否したリクエスト（上の「ログの残し方」） |
| `tukuyomi_records_healthy` | `gauge` | | ログファイルへの最後の書き込みが通り、ログを書くスレッドが動作中なら 1、そうでなければ 0 |
| `tukuyomi_records_admitting` | `gauge` | | `required` のルートのリクエストを今受け付けるなら 1、拒否するなら 0（上の「ログの残し方」の 3 つの条件）。`required` のルートが無くても出ます |
| `tukuyomi_records_unshipped_bytes` | `gauge` | | ログ送信プロセスがまだ送っていない、ログファイルのバイト数。`records.ship` があるときだけ出ます。ログ送信プロセスの遅れが分からない間は、値がありません |
| `tukuyomi_start_time_seconds` | `gauge` | | 起動した時刻（Unix 時間の秒） |

- `tukuyomi_upstream_server_` で始まる 5 つのメトリクスは、設定のすべてのアップストリームの、すべてのサーバーに 1 行ずつあります。
  64 のアップストリームに 64 台ずつサーバーがあれば、64 × 64 × 5 行です。
  管理画面のルートのためにプロキシが作るアップストリームは出ません。

### systemd への通知

環境に `NOTIFY_SOCKET` があれば、そのソケットへ通知を 1 回ずつ送ります。
リスナーをすべてバインドした後に `READY=1` を、停止が始まったときに `STOPPING=1` を送ります。

- `NOTIFY_SOCKET` は、絶対パスか、`@` で始まる名前（Linux の抽象名前空間の名前）です。
  ほかの値なら、`start:` の文を 1 行出し、通知を送らずに動きます。
- 送れなかったときは、`notify:` の文を 1 行出すだけで、動作は変えません。
  待たずに送るので、受ける側が読まなくてもプロキシは止まりません。
- 検査プロセスの環境は空なので、検査プロセスは通知を送りません。
- ユニットを `Type=notify` にすると、`systemctl start` は検査カーネルの準備とリスナーのバインドまで待ちます（[ビルドと配置](../build/binary-deployment.ja.md) の「systemd」）。

## ACME

`acme renew` は、証明書を発行・更新するコマンドです（RFC 8555）。使うチャレンジは HTTP-01 だけです。

### 必要なもの

- CA は証明書のホストのポート 80 に平文の HTTP で接続してチャレンジを取得するので、ポート 80 で待ち受ける通常のリスナーかリダイレクトのリスナーが必要です。
  - プロキシはポートの番号を検証しません。
  - そのリスナーに `proxy_protocol` があるときは、CA の接続もロードバランサーを通って届く必要があります（上の「PROXY protocol（`proxy_protocol`）」）。
  - TLS のリスナーはチャレンジに応答しません。
- 通常のリスナーとリダイレクトのリスナーは、管理画面のルート、ポリシー（全体の設定とホストごとの設定）、ルート、ルートの `access`、検査、転送、リダイレクトのどれよりも先に、次の形のリクエストに応答します。
  - メソッドが `GET` か `HEAD` です。
  - リクエストターゲットが `/.well-known/acme-challenge/<token>` で、後ろに何もありません（クエリやエスケープもありません）。
    トークンは 1〜128 文字の英数字・`-`・`_` です。
  - `Host` が、`acme` を持つ証明書のホストです。
    大文字と小文字は区別せず、ポートと末尾の `.` は見ません。
    `managed` のある設定では、`acme` を持つ管理画面のルートのホストと、稼働中のバージョンにある ACME のサイトのホストです（上の「ACME のサイト」）。
- 上の形でないリクエストはチャレンジとして扱わず、ほかのリクエストと同じようにルートと検査へ回ります。
- 応答は、`challenge_dir` の `<token>` のファイル（1 KiB までの通常のファイル）をボディにした 200 か、404 です。シンボリックリンクはたどりません。
- CA はどのアドレスからも来るため、`admin.route.access` はチャレンジには適用されません。
- `ca_file` には、CA の API のサーバー証明書を発行したルート証明書だけを入れます。
  入れられるのは 100 枚までなので、OS のルート証明書のバンドルをそのまま使うことはできません。

### 初回の発行

1. 設定に `acme` と、`acme` を持つ証明書を書きます。証明書のファイルはまだ無くてかまいません。
   - `managed` の無い設定では、リスナーの証明書に `acme` を付けます。
     `managed` のある設定では、管理画面のルートの証明書（`admin.route.certificate`）と、バージョンのサイト（上の「ACME のサイト」）に付けます。
   - プロキシは `start: tls certificate not issued yet (<place>)` の行を出し、その証明書をハンドシェイクから外したまま起動します。
   - 試すときは、CA のテスト用の ACME ディレクトリを `directory_url` に書きます。Let's Encrypt では、ステージングがこれに当たります。
2. プロキシを起動します。
3. サービスの OS ユーザーで `acme renew` を実行します。

   ```bash
   sudo -u tukuyomi /opt/tukuyomi-core/bin/tukuyomi-proxy acme renew /etc/tukuyomi-core/config.json
   ```

   `2.1 renewed` のような行が出ます。
   `managed` のある設定では、`admin route renewed`、`site www renewed` のような行です。
4. `systemctl kill -s SIGUSR2 --kill-whom=main tukuyomi-core.service` で SIGUSR2 を送ると、プロキシが証明書を使い始めます。
5. テスト用の CA で通ったら、本番の CA に切り替えます。
   - テスト用の CA の証明書は有効期限が来ていないため、そのままでは置き換わりません（`valid`）。
     その証明書のファイルを削除します。
     削除するのは、リスナーと管理画面のルートの証明書では `cert_file` と `key_file`、ACME のサイトでは managed ストアの `acme/<hosts-sha256>/` にある `chain` と `key` です。
   - `directory_url` を本番の CA のものに変更します。
     本番の CA で、API のサーバー証明書を発行したルート証明書が違うときは、`ca_file` も変更します。
   - もう一度 `acme renew` を実行してから、SIGUSR2 を送ります。
     ファイルを削除してから `acme renew` が終わるまでの間に SIGUSR2 を送ると、その証明書はハンドシェイクから外れます。証明書も読む設定のリロードでも同じです。
     この順を守れば、その間もプロキシは読み込み済みの証明書を使い続けます。
   - `directory_url`・`ca_file`・`contact_email` など、`acme` の多くの設定キーはコマンドだけが読むので、プロキシの再起動は必要ありません。
     `challenge_dir` と、`acme` を持つ証明書のホストはプロキシも読むので、変更したときはプロキシに設定をリロードさせます（SIGHUP、`systemctl reload`）。
     ACME のサイトのホストはバージョンの反映で切り替わります。
6. 毎日動くタイマーを置きます（[ビルドと配置](../build/binary-deployment.ja.md) の「証明書の更新のタイマー」）。

### 注意

- 同時実行を防ぐ仕組みはありません。同じ設定で `acme renew` を 2 つ同時に実行しないでください。
- コマンドの後に SIGUSR2 を送らないと、新しい証明書は使われません。
- 鍵と証明書は別のファイルに書いて同期してから、鍵、証明書の順に置き換えます。
  - 2 つの置き換えの間で止まると、鍵が証明書に対応しない組み合わせが残ります。
    動作中のプロキシは、SIGUSR2 を受けてもその組み合わせを拒否し、現在のものを使い続けます。
    組み合わせは、次に実行するコマンドが作り直します。
    ただし、その間にプロキシを起動すると、その組み合わせを拒否して起動しません（exit 1）。
  - 2 つの置き換えの間に、設定のリロード（SIGHUP、制御ソケットの `reload`）、`managed activate`、`config check`、起動が重なると、証明書の検証で拒否されることがあります（`tls refused`）。
    そのときは、もう一度実行してください。
    管理画面と管理 API の反映での扱いは、[管理リファレンス](admin-reference.ja.md) の「制御ソケット」を参照してください。
- `cert_file`・`key_file`・`challenge_dir` を置くディレクトリと managed ストアには、サービスの OS ユーザーが書き込める必要があります（[ビルドと配置](../build/binary-deployment.ja.md) の「OS ユーザーとディレクトリ」）。
  - 鍵は 0600、証明書は 0644 で書きます（umask の分は引かれます）。
- ACME のサイトでホストの組み合わせを変更したバージョンを反映したときと、前のバージョンに戻したときは、すぐに `acme renew` を実行してください（上の「ACME のサイト」）。

## バージョンの更新

tukuyomi-core のバージョンを上げる手順と、前のバージョンへ戻す手順です。

1.0 までは、直前のリリースからの更新だけをサポートします。
2 つ以上先のリリースへ上げるときは、間のリリースを 1 つずつ順に更新してください。
前のバージョンへ切り戻すときは、更新前に取ったバックアップを戻します（下の「前のバージョンへの切り戻し」）。
ユニットの書き方は、[ビルドと配置](../build/binary-deployment.ja.md) の「systemd」を参照してください。

### 更新前のバックアップ

更新の前に、次のもののバックアップを取ります。

- 設定ファイル
- ルールストア（`rules.store.dir`）
- managed ストア（`managed.dir`。managed 設定を使う場合）
- 管理データの保存先（`admin.store.dir`。管理プロセスを使う場合）

バックアップを取る間は、管理プロセス、プロキシ、ログ送信プロセスと、証明書の更新のタイマーを止めておきます。
ルールストアなどは所有者と権限が検証されるため、どちらもそのまま保ちます。

バックアップには、管理データの保存先にあるパスワードのハッシュと API トークン、managed ストアの秘密鍵なども入ります。
root だけが読めるディレクトリに置いてください。

次は、[ビルドと配置](../build/binary-deployment.ja.md) のディレクトリとユニットの例に合わせた、バックアップの取り方です。

```bash
sudo systemctl stop tukuyomi-core-admin.service tukuyomi-core.service tukuyomi-core-records-ship.service tukuyomi-core-acme.timer
sudo install -d -m 0700 /var/backups/tukuyomi-core
sudo tar -C / -cpf /var/backups/tukuyomi-core/before-update.tar etc/tukuyomi-core/config.json var/lib/tukuyomi-core/store var/lib/tukuyomi-core/managed var/lib/tukuyomi-core/admin
```

ログのディレクトリ（`records.dir`）、証明書と鍵、作業ディレクトリ（`kernel.tmp_root`）は、バックアップに含めません。
使っていないディレクトリは、上の例の引数から外してください。

### 0.1.0 からの更新

- 上の「更新前のバックアップ」を取ってから、実行ファイルを入れ替えます。
- 0.1.0 の設定ファイル、ルールストア、managed ストアは、実行ファイルを入れ替えるだけで、そのまま読めます。
  0.1.0 で ModSecurity の世代を選択していたときは、下のとおり `kernel.default_engine` が必要です。
  新しい設定キー（`kernel.default_engine`、アップストリームの `engine`）を書かなければ、0.1.0 と同じように 1 つのエンジンだけで稼働します。
- **0.1.0 で Coraza の世代を選択していたとき**: `kernel.default_engine` を書く必要はありません。
  0.1.0 が書いた `current` は Coraza の選択中の世代として読まれます。
  `config check` は `accepted` を出し、起動すると `start: rules engine coraza` の行が 1 つだけ出ます。
  `current` は書き換わらず、`current.*` も増えません。
- **0.1.0 で ModSecurity の世代を選択していたとき**: `kernel.default_engine` に `modsecurity` を書きます。
  - 書かないと、`config check` も起動も、`rules store refused: no generation is chosen for kernel.default_engine, but one is chosen for another engine` の行を出して受け付けません（exit 1）。ルールストアは変わりません。
  - `modsecurity` を書いた設定ファイルは `config check` を通り、起動すると `start: rules engine modsecurity` の行が 1 つだけ出ます。
    `current` は書き換わらず、`current.*` も増えません。
    ModSecurity の検査プロセスは、0.1.0 のときから、設定の `kernel.engines` に必要です。
- **管理プロセス、プロキシ、ログ送信プロセスは、同じビルドにそろえてください。**
  - 更新後の管理プロセスは、以前のバージョンのプロキシに対しては、世代の選択とロールバックを行いません（409）。
    詳しくは、[管理リファレンス](admin-reference.ja.md) の「選択とロールバック」と「管理画面」を参照してください。
  - ログ送信プロセスは設定ファイルにある未知の設定キーを受け付けません。
    `kernel.default_engine` やアップストリームの `engine` を書く前に、ログ送信プロセスを同じビルドに入れ替えてください。
    0.1.0 のプロキシも、`kernel.default_engine` のある設定ファイルを `configuration has an unknown key` で受け付けません（exit 2）。
  - 実行ファイルをすべて同じリリースのものに入れ替えてから、管理プロセス、プロキシ、ログ送信プロセスの順に再起動します（「managed 設定への移行」の手順 8 と同じ順です）。
    管理プロセスを先に再起動すると、入れ替えの間、更新後の管理プロセスは以前のプロキシに対する世代の選択とロールバックを 409 で拒否します。
    拒否するだけなので、ルールストアと切り替えの履歴は変わりません。

### 0.3.0 からの更新

- 更新の前に、選択中の Coraza の世代で、運用者のルールがルール ID 4000004 を使っていないことと、ルールに `reserved_xml_error` という文字列がないことを確かめてください。`msg` の中も対象です。
  新しい検査プロセスは、該当する世代を組み立てられない（exit 11）ので、その世代ではプロキシが起動できず、その世代への切り替えも失敗します。
  該当するときは、ルールを直し、世代をインポートし直して、`rules activate` で修正した世代を選択してから更新してください。
- 同じように、運用者のルールに、値の無い `setvar`（`setvar:tx.name`・`setvar:!tx.name`）とマクロ `%{JSON}` がないことも確かめてください。
  0.3.0 はこのようなルールも受け付けますが、実行すると検査プロセスが異常終了し、そのプロセスの判定を待っているリクエストは 503 になります。
  新しい検査プロセスは、ルールを読むときに拒否します（exit 11）。
  `setvar:tx.name` は `setvar:tx.name=1` に、`setvar:!tx.name` は `setvar:!tx.name=1` に直し、`%{JSON}` は取り除きます。
  そのうえで、上の「更新前のバックアップ」を取ってから、実行ファイルを入れ替えます。
- 設定ファイル、ルールストア、managed ストアは、そのまま読めます。XML のために書く設定キーはありません。
  Coraza の世代へ向かうルートは、これまで 415 にしていた XML のボディを検査し、通れば転送します（上の「XML のボディの検査」）。
  ModSecurity の世代へ向かうルートは、これまでどおり 415 にします。
- XML を受けたくないときは、ブロックする世代に、この型を断る自分のルールを入れます。
  たとえば次のルールです。新しいプロキシを起動する前に、その世代を `rules activate` で選択してください。

  ```text
  SecRule REQUEST_HEADERS:Content-Type "@rx (?i)^\s*(?:text/xml|application/(?:[a-z0-9][a-z0-9.-]*\+)?xml)\s*(?:;|$)" "id:100020,phase:1,deny,status:415,msg:'XML bodies are not accepted'"
  ```

  - このルールが働くのは、検査するルートの、ブロックする世代で、先に実行されるルールにスキップされないときだけです。
    検知のみの世代では検知するだけで、検査除外のルートでは実行しません。
  - `Content-Type` ヘッダーを見るルールなので、空のボディでもこの型が指定されていれば一致し、ボディの中身から XML かどうかは判定しません。
    このルールがブロックした 415 は、ログの `reason` に `blocked by a rule` と記録され、`block_response` を設定していればその本文が付くことがあります。
  - 0.3.0 の実行ファイルでインポートするときは、事前検証に XML のリクエストはありません。
    新しい実行ファイルでインポートすると、このルールが事前検証の XML のリクエストもブロックするので、インポートが失敗します。
    出力で、ルール 100020 が `POST / with an XML body` をブロックしていることを確かめ、`--accept-block` を付けてインポートし直します（管理 API では `accept_block`）。
    この指定は事前検証のすべてのリクエストのブロックを受け入れるので、標準エラーに出る `rules import: accepted a block:` の行（たとえば `rules import: accepted a block: POST / with an XML body: rule 100020 in phase 1, status 415`）をすべて確かめてください。
  - `crs-setup.conf` の `tx.allowed_request_content_type` から `application/xml` を外した世代も、CRS が事前検証の XML のリクエストをブロックするときは、インポートし直すと同じように失敗します。
  - 選択している世代をインポートし直さずに使い続けるときは、事前検証をしません。事前検証は、インポートのときだけです。
- **プロキシと検査プロセス（`tukuyomi-inspector`）は、同じビルドにそろえてください。**
  新しいプロキシと 0.3.0 の検査プロセスを組み合わせると、事前検証の XML のリクエストを検査できません。
  先にルールがブロックしない限り、XML を使わないルールセットでも、Coraza の世代の `rules import` が失敗します（`rules import: the trial failed: POST / with an XML body: could not be inspected` の後ろに、理由が括弧で続きます）。
  `--accept-block` でも、検査できないことは受け入れられません。
  ルールが先にブロックしたときは、事前検証に通っても、ビルドがそろっているとは限らず、稼働中のプロキシへ送った XML のボディが 503 になることがあります。
  古いプロキシに新しい検査プロセスを組み合わせると、プロキシは XML をこれまでどおり 415 で拒否しますが、新しい検査プロセスが受け付けないルール（上のルール ID、変数名、値の無い `setvar`、`%{JSON}`）の制限は適用されます。

### 前のバージョンへの切り戻し

更新前のバックアップを戻して、前のバージョンの実行ファイルで起動します。バージョンごとに違う手順はありません。

1. 管理プロセス、プロキシ、ログ送信プロセスと、証明書の更新のタイマーを止めます。
2. 今の設定ファイルと、バックアップを取ったディレクトリは、削除せずに別の名前に変えて退避します。
3. バックアップを戻します。
4. 実行ファイルを前のバージョンに戻し、前のバージョンの `config check` が `accepted` を出すことを確認します。
5. 管理プロセス、プロキシ、ログ送信プロセスの順に起動し、証明書の更新のタイマーを起動します。

上の「更新前のバックアップ」の例で取ったバックアップの場合、2 と 3 は次のとおりです。

```bash
sudo mv /etc/tukuyomi-core/config.json /etc/tukuyomi-core/config.json.after-update
sudo mv /var/lib/tukuyomi-core/store /var/lib/tukuyomi-core/store.after-update
sudo mv /var/lib/tukuyomi-core/managed /var/lib/tukuyomi-core/managed.after-update
sudo mv /var/lib/tukuyomi-core/admin /var/lib/tukuyomi-core/admin.after-update
sudo tar -C / -xpf /var/backups/tukuyomi-core/before-update.tar
```

- 更新の後に変更したものは失われます。
  インポートや選択をした世代、managed 設定のバージョンと反映、作成したユーザー、API トークン、セッション、管理データの保存先にある監査ログの行が、これに当たります。
  監査ログの行は標準エラー（ジャーナル）にも出ています。
- ログのディレクトリは戻さないので、更新の後のログは残ります。
- 前のビルドは、`expose_waf_debug_headers`、`block_response`、`upstream_error_response` を、値にかかわらず受け付けません。
  更新前のバックアップにはこれらの設定キーが無いので、上のとおりバックアップを戻せば足ります。
  更新の後に変更した設定のまま戻すときは、先に、設定ファイルと、バージョンとして取り込む文書から、これらの設定キーを消します。最上位と、すべてのホストごとの設定が対象です。
  `access` も `rate_limit` も残らないホストごとの設定は、項目ごと消します。前のビルドは、そのような項目を受け付けないためです。
  消すと、そのホストに適用される設定が変わるので、その確認もしてください。
  そのあと、文書を `managed import` で取り込み、できたバージョンを `managed activate` で選択します。
  保存したバージョンは変わらず、管理画面は、バージョンの最上位にすでにある `expose_waf_debug_headers` の `false` を残すので、管理画面ではできません。
  最後に、前のビルドの `config check` でファイルを確かめます。
- managed ストアの `acme/` にある ACME のサイトの証明書は、バックアップを取ったときのものに戻ります。
  次の `acme renew` で、有効期間の残りに応じて更新されます（上の「ACME」）。
