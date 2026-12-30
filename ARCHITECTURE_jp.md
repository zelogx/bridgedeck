# 仕組み

[English](ARCHITECTURE.md)

入れる前に、「自分の Proxmox VE のホストで何が動くのか」を知りたい人のためのページです。どんなプロセスがあり、それぞれ何ができて、もし乗っ取られたら何が起きるかを書いています。パケットの数え方は [COUNTING_jp.md](COUNTING_jp.md) にあります。

## 考え方

- **見るだけで、触らない。** PVE のネットワーク・ファイアウォール・ゲストの設定は変えません
- **動き続けるプロセスに、root はありません。** 特権の要る仕事は小さなプログラムに分け、必要な権限だけを渡しています
- **ブラウザから届く部分は、特権を持ちません**
- **止まっても、通信は止まりません**

## プロセス

```mermaid
flowchart TB
  browser["ブラウザ<br>描画と配置"]
  subgraph host["Proxmox VE のホスト"]
    web["<b>web</b><br>特権なし"]
    collector["<b>collector</b><br>CAP_BPF、CAP_NET_ADMIN"]
    capture["<b>capture</b><br>CAP_NET_RAW、頼まれたときだけ動く"]
    block["<b>block</b><br>CAP_BPF、CAP_NET_ADMIN、既定ではオフ"]
    pve["PVE の API"]
    ebpf["各ゲストの NIC に付けた eBPF<br>（カーネル）"]
  end
  browser -->|"HTTPS / WebSocket"| web
  web -->|"見るだけのトークン"| pve
  collector -->|"Unix ソケット"| web
  web -.->|"Unix ソケット"| capture
  web -.->|"Unix ソケット"| block
  collector --- ebpf
  block -.- ebpf
```

| プロセス | 役目 | Linux の権限（capability） | いつ動くか |
| --- | --- | --- | --- |
| `bridgedeck-web` | 画面を配る。ログインを確かめる。PVE の設定を API で読む | **なし** | いつも |
| `bridgedeck-collector` | eBPF を読み込み、2 秒ごとに合計を受け取る。効いているファイアウォールのルールを読む | `CAP_BPF`、`CAP_NET_ADMIN` | いつも |
| `bridgedeck-capture` | tcpdump で 1 回だけキャプチャして、終わる | `CAP_NET_RAW` | キャプチャの間だけ |
| `bridgedeck-block` | 選んだ相手から始まる TCP の接続を止める | `CAP_BPF`、`CAP_NET_ADMIN` | `bridgedeck block enable` の後だけ |
| `bridgedeck-mcp` | 見るだけの答えを AI に渡す | なし（入力を読む前に、すべて捨てる） | AI がつないでいる間だけ |

サービスは、それぞれ別のユーザーで動きます。ユーザーは、動いている間だけ systemd が作ります（`DynamicUser`）。後から権限を増やすことはできず、システムは読み取り専用で、ホームディレクトリは読めません。設定は [`packaging/units`](packaging/units) で確かめられます。

root で動くものは、2 つあります。

- `bridgedeck` コマンド（`setup`、`uninstall` など）。自分で実行したとき
- 証明書の期限が近ければ更新する、1 日 1 回の確認（`bridgedeck-cert.service`）

## プロセスどうしのつなぎ方

**TCP や IP は使いません。** Unix ドメインソケットでつないでいます。ホストの中だけにあり、ファイルのように見えるものです。ポートもアドレスもないので、ほかの機器からはつなげません。Bridgedeck が開くポートは、画面（8787、HTTPS）だけです。

プロセスの間に、合言葉はありません。代わりに、カーネルがファイルの権限を確かめます。それぞれのソケットを開けるのは、必要なプロセス（グループ `bridgedeck`、または `bridgedeck-web` だけ）と root です。ホストのふつうのユーザーは開けません。

| つなぐ相手 | 流れるもの |
| --- | --- |
| `collector` と `web` | 1 行に 1 件の JSON。逆向きは、決まった 4 つの要求だけ |
| `web` と `capture` | 要求を 1 つ送り、取れたパケット（pcap）を小分けで受け取る |
| `web` と `block` | HTTP |
| `mcp` と `web` | HTTP。見るだけの答え |

## カーネルの中

- [`flows.bpf.c`](bpf/flows.bpf.c) は、各ゲストの NIC のホスト側に付きます。ヘッダーを読んで数え、パケットは必ずそのまま通します
- [`dns.bpf.c`](bpf/dns.bpf.c) は、「DNS の応答から名前を表示」がオンの間だけ読み込みます。既定ではオフです
- [`block.bpf.c`](bpf/block.bpf.c) は、`bridgedeck-block` だけが読み込みます。パケットを止められるのは、これだけです

どれも、カーネルに残しません。読み込んだプロセスが終わると、異常終了でも、カーネルが外します。

## データの流れ

1. カーネルが、NIC ごと、接続ごとに数える
2. `collector` が合計を受け取り、Unix ソケットで `web` に渡す
3. `web` が、PVE から分かること（名前、ブリッジ、SDN ゾーン、ファイアウォール）を足して、ブラウザに送る
4. ブラウザが、配置を決めて描く

逆向きに `collector` が受け付けるのは、決まった 4 つの要求だけです。DNS の名前のオン・オフ、ブリッジの名前を教える、ゲストの MAC アドレスを教える、効いている nftables のルールを返す。コマンドは受け付けません。

- **パケットの中身**を読むのは、頼まれたときだけです。自分で始めたキャプチャ（選ばなければヘッダーだけ）と、DNS の応答から名前を覚える機能です。キャプチャは 24 時間で消えます
- **記録**は、ホストの中だけに残ります。[残す記録](README_jp.md#残す記録)を見てください
- **外のサーバーに聞くこと**は、[外への問い合わせ](README_jp.md#外への問い合わせ)にあります。止めることもできます

## ログイン

- PVE の画面と同じアカウントでログインします。Linux PAM（`root@pam`）、PVE の認証（`user@pve`）、そのほかパスワードを使うレルムです。ワンタイムコード（TOTP）と回復キーも使えます。別のサイトでログインするレルム（OpenID Connect）と、セキュリティキー（WebAuthn）には対応していません
- Bridgedeck 独自のユーザーはありません。`web` がパスワードを PVE の API に渡し、判断するのは PVE です。パスワードは保存せず、PVE が返すチケットも捨てます
- ログインの失敗には上限があります。10 分間に、1 つの IP アドレスから 10 回、1 人のユーザーで 20 回までです。超えると、時間がたつまでログインを断ります
- セッションの Cookie は、スクリプトから読めず、ほかのサイトからは送られません。1 時間使わないか、12 時間たつと終わります
- 権限は、30 秒ごとに PVE に確かめ直します。画面を見るには、PVE のすべてを見られる権限と、グループ `bridgedeck-view` が要ります（`root@pam` は、はじめから見られます）。キャプチャとブロックには、それぞれ PVE のグループに入る必要があり、最初はだれも入っていません
- 設定を読むために、`web` は専用の API トークンを使います。ロールは `PVEAuditor`（見るだけ）です

## もし乗っ取られたら

バグのないプログラムはないので、それぞれが悪用されたときに何ができてしまうかを書いておきます。

| 部分 | できてしまうこと | 妨げになるもの |
| --- | --- | --- |
| `web` | 画面に出るものを見る。見るだけのトークンで PVE の設定を読む。キャプチャを始める。ブロックがオンなら相手を止める。その間にログインした人のパスワードを見る | 特権がない。自分のディレクトリの外に書けない。トークンでは PVE の設定を変えられない |
| `collector` | **ホストのネットワークを変える。** `CAP_NET_ADMIN` でできることで、この eBPF を付けるのに、これより小さい権限はありません | ネットワークからは届かない。受け付ける要求は 4 つだけ。パケットから取ったものは、すべて信頼できない入力として扱う |
| `capture` | どの NIC のパケットも読む | キャプチャの間しか動かない |
| `block` | `collector` と同じ | 既定ではオフ |

画面は、管理用のネットワークか VPN からだけ届くようにしてください。問題を見つけたら、[SECURITY.md](SECURITY.md) を見てください。

## ソースのどこを見るか

リンクは、ファイルに直接つながっています。AI の道具には、GitHub のファイルは読めても、フォルダのページは読めないものがあります。AI にコードを確かめてもらうときは、ここから始めてください。

| 知りたいこと | ファイル |
| --- | --- |
| 外に何を送るか | [`exits.go`](internal/exits/exits.go)（パブリック IP）、[`line.go`](internal/line/line.go)（STUN と、最初の数ホップ）、[`names.go`](internal/names/names.go)（逆引き）、[`packaging/bridgedeck`](packaging/bridgedeck)（国のデータ。`setup` のとき） |
| カーネルの中で何をするか | [`flows.bpf.c`](bpf/flows.bpf.c)、[`dns.bpf.c`](bpf/dns.bpf.c)、[`block.bpf.c`](bpf/block.bpf.c)、[`parse.h`](bpf/parse.h) |
| どう取り付けて、何を読むか | [`collector/main.go`](cmd/bridgedeck-collector/main.go)、[`flow.go`](internal/flow/flow.go) |
| 特権のある部分に、何を頼めるか | [`feed.go`](internal/feed/feed.go) |
| ログインと権限をどう確かめるか | [`auth.go`](internal/auth/auth.go)、[`pve.go`](internal/auth/pve.go) |
| web サーバーに何があるか | [`web/main.go`](cmd/bridgedeck-web/main.go) |
| パケットの中身をいつ読むか | [`capture/main.go`](cmd/bridgedeck-capture/main.go)、[`captures.go`](cmd/bridgedeck-web/captures.go)、[`dnsnames.go`](internal/dnsnames/dnsnames.go) |
| ブロックの仕組み | [`block/main.go`](cmd/bridgedeck-block/main.go)、[`engine.go`](internal/block/engine.go) |
| AI に何が見えるか | [`mcp/main.go`](cmd/bridgedeck-mcp/main.go)、[`mcp.go`](internal/mcp/mcp.go)、[`connect.go`](internal/connect/connect.go) |
| 何を入れて、何を消すか | [`packaging/bridgedeck`](packaging/bridgedeck)、[`cleanup.sh`](packaging/cleanup.sh)、[`auth-setup.sh`](deploy/auth-setup.sh)、[`build-deb.sh`](packaging/build-deb.sh) |
| サービスに何が許されているか | [`collector`](packaging/units/bridgedeck-collector.service)、[`web`](packaging/units/bridgedeck-web.service)、[`capture`](packaging/units/bridgedeck-capture.service)、[`block`](packaging/units/bridgedeck-block.service) |

`cmd` の `bridgedeck-line` は、回線の種類を手で調べるための道具で、自動では動きません。`-probe` を付けて実行したときだけ、Zelogx のサーバーが、着信が届くかを見るために、パブリック IP の 3 つのポートへ接続します。

## 作り方と、確かめ方

コードは、AI の開発ツールである Claude Code が書いています。何を作るかを決め、本物の Proxmox VE で使って確かめるのは人間です。コードを 1 行ずつ読むことよりも、結果で確かめています。

- 数えた通信量を、同じ通信の tcpdump と突き合わせる
- コードを変えるたびに、自動テストと、使っている部品の既知の弱点の検査を動かす
- コードを変えてリリースするたびに、静的解析と、動かした画面への攻撃の検査を、複数の道具で行う
- 権限を小さく分け、1 か所の間違いが、ほかに広がりにくくする
