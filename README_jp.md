# Zelogx Bridgedeck

[English](README.md)

Proxmox VE の通信を、ブラウザで見る道具です。VM・CT の中には何も入れません。

![ゲスト、ブリッジ、インターネットの間の通信が動いて見える Bridgedeck の画面](assets/bridges.webp)

| トポロジー | 地図 |
| --- | --- |
| ![トポロジー](assets/topology-ja.png) | ![地図](assets/map-ja.png) |

このページの画面は、作り物のデータで撮った、かなりにぎやかな例です。ふつうの家では、ここまで動くことはなかなかありません。特に地図は、外からの接続をルーターが先に捨てるので、そのままではほとんど出ません（見たいときは「[外から何が来ているかを見る](#外から何が来ているかを見る受け皿)」へ）。

- VM・CT どうし、LAN、インターネットとの通信を、動く図と地図で表示
- ゲストごとの CPU 使用率（丸の大きさ）と、CPU・ディスク・メモリを待たされている割合（PSI、丸の色）。ホスト全体の値も出し、ゲストの割り当てとホストのどちらを疑うかの見当を付けます
- 受信が追いつかないことを伝える TCP の ZeroWindow を、線の上に表示
- ゲストが待ち受けている TCP のポート（スキャンはせず、実際の SYN-ACK から）
- VM・CT が起動すると、丸が図に入ってきます
- 外から始まった接続と、ポートスキャンの検出
- 選んだ通信のキャプチャと、結果の説明
- 選んだ相手を一時的に止める（既定では使いません）

> 試作中です（0.2）。

VM や CT がいくつか動いている環境に入れるのがおすすめです。入れたばかりの Proxmox VE のように通信が少ない環境では、画面はあまり動きません。

## 必要なもの

- Proxmox VE 9（9.0.3 と 9.3.1 で確認）、1 台のノード
- クラスタでは、1 つのノードにだけ入れられます

## ホストへの影響

- **見るだけです。** ゲストの NIC のホスト側に付けた小さな eBPF のプログラムが、パケットを数えて、そのまま通します。PVE のネットワーク・ファイアウォール・ゲストの設定は変えません。例外は、ブロック（有効にするまで動きません）と、受け皿の CT（`bridgedeck sink create` を実行したときだけ作ります）の 2 つです
- **軽いです。** サービスの CPU は、VM と CT の間で約 65 Gbps を流している間も 1 コアの 0.1% 未満、メモリは合計で 30〜50 MB ほどです。eBPF は、パケットごとに少しだけ仕事を増やします。この試験では、VM から CT への最高速度が 1 割ほど下がり（70 → 64 Gbps）、逆向きでははっきりした差がありませんでした。小さなパケットが大量に来る場合は、まだ測っていません
- **ディスクを削りません。** 動いているデータはメモリだけに置きます。書くのは、小さな集計（1 時間に 1 回）と、取ったキャプチャだけです。集計の中身は「[残す記録](#残す記録)」にあります
- **止まっても、通信は止まりません。** ゲストの通信は続き、ブロックしていたものは通るようになります

## 入れる

[Releases](https://github.com/zelogx/bridgedeck/releases) から deb を PVE のホストにダウンロードして、root で実行します。

```bash
apt install ./bridgedeck_<版>_amd64.deb
bridgedeck setup
```

setup は、先に環境を確かめます。合わなければ、何も変えずに終わります。

### ダウンロードしたものを確かめる

Releases に置くファイルは GitHub Actions で作り、どこで作ったかを示す署名付きの証明を付けています。確かめるには、[GitHub CLI](https://cli.github.com/) の入った PC で次を実行します（PVE でなくてもかまいません）。

```bash
gh attestation verify bridgedeck_<版>_amd64.deb --repo zelogx/bridgedeck --signer-workflow zelogx/bridgedeck/.github/workflows/build.yml
```

このリポジトリから作られ、その後に変えられていないことが分かります。入っている部品の一覧（SBOM、CycloneDX）は、deb と同じ場所と、導入後の `/usr/share/doc/bridgedeck/sbom.cdx.json` にあります。

### 更新する

新しい deb を、同じように入れます（`apt install ./bridgedeck_<版>_amd64.deb`）。設定と記録は残ります。

## 開く

setup の最後に出る 1 行を、**ブラウザを使う PC の hosts** に足します（社内の DNS に登録してもかまいません）。

```
192.0.2.10 bridgedeck-<ノード名>.internal
```

- Windows: `C:\Windows\System32\drivers\etc\hosts`（管理者として開く）
- macOS・Linux: `/etc/hosts`

`https://bridgedeck-<ノード名>.internal:8787/` を開き、PVE のアカウントでログインします。名前は `bridgedeck setup --name` で変えられます。

証明書は PVE の CA で署名しています。PVE の CA を信頼していない PC では、PVE の画面と同じように警告が出ます。

### IP アドレスでは開けません。なぜですか？

**PVE 本体のログイン情報（Cookie）が、Bridgedeck に届かないようにするためです。**

ブラウザの Cookie は、ポート番号を区別しません。PVE の画面を `https://192.0.2.10:8006` で開いていると、`https://192.0.2.10:8787` にも、PVE のログイン情報が送られます。もし Bridgedeck に弱点が見つかって乗っ取られると、PVE の管理者としてのログインまで奪われるおそれがあります。

PVE と違う名前で開けば、ブラウザは PVE の Cookie を送りません。同じ理由で、PVE と同じホスト名も使えません。Bridgedeck へのログインも、PVE の画面とは別に行います。

hosts を変えられないときは、SSH の転送でも開けます。

```bash
ssh -L 8787:localhost:8787 root@<PVE の IP>
```

この状態で `https://localhost:8787/` を開きます。

## 使える人

| できること | 条件 |
| --- | --- |
| 見る | PVE のすべてを見られる権限（PVEAuditor など） |
| キャプチャ | グループ `bridgedeck-capture` |
| 相手を止める | グループ `bridgedeck-block`。先に `bridgedeck block enable` |

```bash
pveum user modify <ユーザー> --append --groups bridgedeck-capture
```

## 表示の言語

画面は、ブラウザの言語で日本語か英語になります。ログイン画面と、右上の歯車（設定）で選べます。コマンドは、ログイン中の言語か PVE のデータセンターの言語に合わせます。`bridgedeck --lang ja status` のように指定もできます。ログは英語です。

## 外への問い合わせ

既定では、次の問い合わせをします。`bridgedeck setup --local-only` か、`/etc/bridgedeck/bridgedeck.conf` の `WEB_OPTS` を空にすると、しません。

- 自分のパブリック IP（Cloudflare）
- 回線の種類（Cloudflare と Google の STUN サーバー）
- 相手の名前の逆引き（このホストが使っている DNS サーバー）

国と運営元は、手元のデータ（DB-IP Lite）で調べるので、このために相手の IP を外に送ることはありません。データは、setup でたずねてから取ってきます。

## 残す記録

このホストの `/var/lib/bridgedeck-web` にだけ残します。外には送りません。

| 記録 | 期間 |
| --- | --- |
| 外から始まった接続の回数と、相手の IP・ポート | 1 時間ごとの数は 8 週間。相手は最大 2 万件 |
| ゲストごとの待ち受けポート | 使われなくなってから 30 日 |
| ゲストごとの通信量と CPU 時間（1 時間ごとの合計。通信相手は残しません） | 4 週間 |

通信量と CPU 時間の記録は、いまは画面に出ません。次の版で「いつもと比べて混んでいるか」を出すために、先に記録だけ始めています。下の 2 つを残さないようにするには、`/etc/bridgedeck/bridgedeck.conf` の `WEB_OPTS` に `-history=false` を足して、`systemctl restart bridgedeck` を実行します。それまでに残した分は `/var/lib/bridgedeck-web/guests.json.gz` で、消してもかまいません。

## 外から何が来ているかを見る（受け皿）

ふつうの家では、外からのスキャンはルーターが先に捨てるので、Bridgedeck には出ません。見たいときは、何も入っていない小さな CT（受け皿）を作り、ルーターの DMZ をそこに向けます。

```bash
bridgedeck sink create --ip 192.0.2.250/24   # LAN の空いている IP
bridgedeck sink status                       # 閉じているか、何回来たか
bridgedeck sink remove                       # 先にルーターの DMZ を外してから
```

- 受け皿は何も待ち受けず、来た TCP 接続をすべて断ります。コマンドは、閉じていることを外側から確かめてから、DMZ を向ける案内を出します
- **DMZ は、この CT 以外に向けないでください。** PC や NAS に向けると、中のものが外に公開されます
- 見える量は回線によります。しばらく何も出なくても、故障とは限りません

  | 回線 | 届くもの | 参考: 1 日に来た TCP 接続 |
  | --- | --- | --- |
  | 専用のグローバル IPv4（PPPoE など） | 全ポート | 約 13,000 回 |
  | IPv4 を共有（MAP-E など） | 割り当てられたポートだけ（この例では 240 個） | 約 15 回 |
  | DS-Lite、CGNAT | 届かない | 0 回 |

  2026 年 12 月に、日本の 1 軒の家の PPPoE で約 2 日間測った値です。MAP-E の回数は、その記録のうち割り当てのポートに来た分から計算しました。回線や時期で変わります
- PVE のカーネルは、7.0.14-25 以降をお勧めします（`uname -r` で確認できます。上げた後は再起動が必要です）。Bridgedeck はそれより前でも動きますが、古いカーネルには、IP オプション付きの SYN を使った攻撃を受けうる不具合（CVE-2026-98432）があります。受け皿の CT は IP オプション付きの TCP を捨てますが、守れるのは受け皿だけです。公開サーバーなどほかの CT は、ホストのカーネルをそのまま使うので影響を受けます。VM は、中の OS のカーネルが対象です
- CT は PVE の上に 1 つ増えます。`bridgedeck uninstall` で一緒に消えます

## 操作

```bash
bridgedeck status               # 動いているか
systemctl stop bridgedeck       # すべて止める
systemctl restart bridgedeck    # 設定（/etc/bridgedeck/bridgedeck.conf）を変えた後
bridgedeck uninstall            # すべて消す
```

uninstall は、サービス、記録、設定、PVE に作ったユーザー・トークン・グループを消します。残るのは journal の記録と、一緒に入ったパッケージ（tcpdump など、なかった場合）です。

## この版でできないこと

- 1 台のノードだけで動きます。Bridgedeck が動く前からあった接続は、途中のルーターを通る経路が分からないことがあります
- **PVE のファイアウォールがゲストの手前で捨てたものは、見えません。** Bridgedeck は、ファイアウォールの後ろにあるゲストの NIC で数えているためです
- ブロックできるのは、IPv4 の TCP 接続だけです。ゲストで PVE のファイアウォールが効いているときは、「RST を返す」を選んでも、相手には無応答に見えます。PVE のファイアウォールが RST を捨てるためで、ゲスト自身が返す RST も同じです
- Linux ブリッジ（PVE のファイアウォールの有無、VLAN タグ、VLAN aware のブリッジ、NIC 32 枚）と、Open vSwitch（CT で、PVE のファイアウォールの有無と VLAN タグ）で確かめています。SDN の VNet は、まだ確かめていません
- パケットがホストの tap・veth を通らない NIC（PCI パススルー、SR-IOV、DPDK の vhost-user）は見えません

## ライセンス

© 2026 Zelogx

- 本体は **AGPL-3.0**（[LICENSE](LICENSE)）。会社での利用も含めて、無料で使えます。配るときや、改造したものをネットワーク越しに他の人に使わせるときは、改造した部分を含むソースを、同じ条件で提供する必要があります
- eBPF のプログラム（`bpf/`）は、GPL-2.0 か BSD-2-Clause のどちらかを選べます
- AGPL の条件では使えない場合（ソースを出さずに製品に組み込むなど）のために、**商用ライセンス**も用意します。[zelogx.com](https://www.zelogx.com/) から問い合わせてください
- 「Zelogx」「Bridgedeck」の名前とロゴを使う許可は、ライセンスに含まれません
- 国と運営元のデータは [DB-IP](https://db-ip.com) の Lite 版（CC BY 4.0）です。ほかに使っている部品とライセンスは、deb の `/usr/share/doc/bridgedeck/copyright` にあります

不具合の報告や要望は、Issue で歓迎します。コードの寄稿は、いまは受けていません（[CONTRIBUTING.md](CONTRIBUTING.md)）。

Proxmox は Proxmox Server Solutions GmbH の登録商標です。Bridgedeck は、Proxmox 社の製品ではなく、同社の承認を受けたものでもありません。
