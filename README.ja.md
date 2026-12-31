# tukuyomi-core

Coraza/ModSecurity 搭載の WAF リバースプロキシ

[English](README.md) | [日本語](README.ja.md)

![管理画面の概要](docs/images/ui-samples/01-overview.png)

## 概要

`tukuyomi-core` は、WAF（Web Application Firewall）を組み込んだ HTTP/HTTPS のリバースプロキシです。
受信したリクエストを Coraza または ModSecurity v3 で検査し、アップストリームへ転送します。
検査には、OWASP Core Rule Set（CRS）などのルールセットを使います。
[tukuyomi](https://github.com/vril-dev/tukuyomi) から派生した製品で、WAF の機能に特化することを目指しています。

主な機能は次のとおりです。

- HTTP/1.1 と、TLS 上の HTTP/2・HTTP/3 のリクエストの受信と、アップストリームへの転送
- Coraza または ModSecurity v3 によるリクエストの検査（ルールの世代の管理、検知のみのモード）
- OpenAPI の定義書から作るルール（`rules openapi`）。定義書のパス、メソッド、パラメーター、メディアタイプ（Coraza では JSON ボディのスキーマも）に合わないリクエストを、検知するか、ブロックを指示したときは拒否する
- 一致したルールの ID を応答のヘッダーで知らせる機能（`X-WAF-Hit`、`X-WAF-RuleIDs`。既定では無効）
- ルールのブロックと、アップストリームの障害の 502 に付ける応答本文（既定では無効）
- IP アドレスと国によるアクセス制御、レート制限（全体とホストごと）
- 運用者がインポートするか、取得した（timer から実行できるコマンドで取得します）リストに載っている IP アドレスからのリクエストを 403 で拒否する IP レピュテーション（既定では無効）
- ルールがブロックしたリクエストと、検知のみのモードでブロックするはずだったリクエストを、クエリ、ヘッダー、ボディの先頭とともに、専用のファイルに書くリクエストのキャプチャ（既定では無効）
- 一定の時間の拒否数がしきい値に達したとき、検査が使えないとき、プロキシが起動中か停止処理中のとき、状態を読めないときに、別のプロセスが webhook へ通知する機能（届くことは保証しません。既定では無効）
- ACME（HTTP-01）による証明書の発行と更新
- systemd のソケットアクティベーション（任意）: ソケットユニットを使うと、プロキシを再起動しても新しい接続を拒否しません（一部の接続とメモリにある状態は、それでも失われます）
- 管理 API と管理画面（managed 設定の編集と、プロキシを止めずに行う反映、ルールの世代の操作、ログの検索、誤検知の候補の集計と除外の作成、監査ログ）
- ログファイルへの出力と、PostgreSQL/MySQL へのログ送信

どの機能が実装済みで、どの機能が未実装かは、[システム概要](docs/detailed-design/00_overview/system-overview.ja.md) の「現在の状態」で確認してください。

> 製品全体のセキュリティ評価は、まだ行っていません。

## インストール

動作を確認しているのは、Landlock と seccomp のフィルターが有効な Linux x86_64 だけです。

事前に、次のものが必要です。

- Linux 5.13 以上で、Landlock と seccomp のフィルターが有効になっていること
- リリースのバイナリを使う場合は、glibc 2.39 以上であること。
  ModSecurity の検査プロセスには、libstdc++ も必要です。

[GitHub のリリース](https://github.com/vril-dev/tukuyomi-core/releases) から、tarball とチェックサムのファイルをダウンロードします。
チェックサムを確認してから、展開してください。

```bash
sha256sum -c tukuyomi-core_v0.5.2_linux_amd64.tar.gz.sha256
tar -xzf tukuyomi-core_v0.5.2_linux_amd64.tar.gz
```

CRS は同梱していません。展開したディレクトリで、サービスの OS ユーザーとして `scripts/fetch-crs.sh <new-dir>` を実行してください。
`<new-dir>` には、まだ存在しないディレクトリを指定します（[docs/build/binary-deployment.ja.md](docs/build/binary-deployment.ja.md) の「CRS の取得」）。

配置、初回の起動、ソースからのビルドの手順は、[docs/build/binary-deployment.ja.md](docs/build/binary-deployment.ja.md) にあります。
ソースからビルドするには、Rust 1.94.1 と Go 1.27.2 が必要です。

## ドキュメント

ドキュメントは英語と日本語で用意しています。

- ドキュメントの索引: [docs/README.ja.md](docs/README.ja.md)
- ビルドと配置: [docs/build/binary-deployment.ja.md](docs/build/binary-deployment.ja.md)
- 運用ガイド（最初から順に読める書籍）: [docs/guide/ja/index.md](docs/guide/ja/index.md)
- 運用リファレンス: [docs/operations/operator-reference.ja.md](docs/operations/operator-reference.ja.md)
- 管理リファレンス: [docs/operations/admin-reference.ja.md](docs/operations/admin-reference.ja.md)
- システム概要: [docs/detailed-design/00_overview/system-overview.ja.md](docs/detailed-design/00_overview/system-overview.ja.md)

## ライセンス

tukuyomi-core は BSD 2-Clause License で公開しています。詳しくは、[LICENSE](LICENSE) を参照してください。

実行ファイルにはサードパーティのソフトウェアが含まれています。
そのライセンスと著作権表示は、[NOTICE](NOTICE) と [THIRD-PARTY-LICENSES](THIRD-PARTY-LICENSES) にあります。
