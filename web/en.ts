// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

// 画面の英語。鍵は日本語の文で、{0} は入れる値。複数形や順番で困るものは関数で書く。
import type { Entry } from "./i18n";

const s = (n: string, one: string, many = `${one}s`) => `${n} ${n === "1" ? one : many}`;
export const EN: Record<string, Entry> = {
  // 共通
  "不明": "unknown", "、": ", ", "・": ", ", "と": " and ", " など": " etc.", " ほか": ", …", "以上": "+", "（{0}）": " ({0})", "{0}（{1}）": "{0} ({1})",
  "{0}・{1}": "{0} · {1}", "・{0}": " · {0}", "{0}　{1}": "{0}  {1}", "{0}　{1}　{2}": "{0}  {1}  {2}", "{0} → {1}（{2}）": "{0} → {1} ({2})",
  "{0} 秒": "{0} s", "{0} 分": "{0} min", "{0} 時間": "{0} h", "30 秒": "30 s", "5 分": "5 min", "1 時間": "1 hour", "1 日": "1 day", "7 日": "7 days", "24 時間": "24 hours", "全期間": "All time",
  "たった今": "just now", "{0} 分前": "{0} min ago", "{0} 時間前": "{0} h ago", "{0} 日前": a => `${s(a, "day")} ago`, "{0} 回": "{0}×", "{0} だけ": "Only {0}",
  "閉じる": "Close", "やめる": "Cancel", "消す": "Delete", "止める": "Stop", "すべて": "all", "なし": "none", "できませんでした": "That did not work", "Bridgedeck につながりません": "Cannot reach Bridgedeck",

  // 図
  "ゲスト（大きさは CPU 使用率）": "Guest (size: CPU usage)", "LAN の相手": "LAN peer", "外部の相手": "External peer", "インターネット": "Internet", "このホスト": "This host", "一斉送信": "Broadcast", "ほかの相手": "Other peers", "途中のルーター": "Router in between",
  "自分のパブリック IP{0}": "Your public IP{0}", "{0} の出口": "{0} exit", "（FW）": " (FW)", "戻りが見えない": "No return seen", "出口が見えない": "No exit seen", "{0} 件を止めています": "Blocking {0}", "{0} 断片": "{0} fragment",
  "国が不明": "Unknown country", "国のデータがありません": "No country data", "外から始まった接続は、まだありません": "No inbound connections yet", "{0}  {1} 回": "{0}  {1}×",
  "トポロジー": "Topology", "ブリッジ": "Bridges", "地図": "Map", "図の種類": "Type of view", "位置は、IP から推定した国の中心です": "Positions are country centers estimated from IPs",
  "ゲストと通信相手の図。同じ内容を通信の一覧でも読めます": "Diagram of guests and their peers. The traffic list shows the same information",

  // ICMP
  "{0} が、{1} {2} 宛てを、{3}": "{0} reported on {1} {2}: {3}", "自分への": "itself,", "{0} の": "{0}",
  "大きすぎて通せないと知らせました": "too big to pass", "通れるルーターの数（TTL）を使い切ったため捨てました": "dropped, TTL ran out", "経路がないため届けられませんでした": "not delivered, no route",
  "管理上の理由で拒否しました（ICMP admin prohibited）": "rejected by policy (ICMP admin prohibited)", "そのポートでは待ち受けていないと断りました（ICMP port unreachable）": "nothing listens on that port (ICMP port unreachable)", "届けられませんでした": "not delivered",
  "宛先の機器が見つからず、届けられませんでした（ICMP host unreachable）": "not delivered, host not found (ICMP host unreachable)", "そのプロトコルは使えないと断りました（ICMP protocol unreachable）": "protocol not supported (ICMP protocol unreachable)",

  // ポートと運営元
  "S7（制御機器）": "S7 (industrial)", "Modbus（制御機器）": "Modbus (industrial)", "Web（開発用）": "Web (dev)", "プロキシ": "Proxy", "Android のデバッグ": "Android debug", "ルーターの管理": "Router management", "Redis の監視": "Redis monitoring",
  "調査会社": "Scanner company", "クラウド": "Cloud",

  // 上の数字と一覧
  "通信量（全体）": "Traffic (all)", "全体": "All", "相手": "Peers", "その他（ARP、ほかのゲスト宛てなど）": "Other (ARP, not for this guest, etc.)", "NIC とつなぎ先、通信量": "NICs, what they connect to, and traffic",
  "{0}{1}から": "From {0}", "{0}{1}へ": "To {0}", "{0} の通信量（NIC ごと）": "Traffic of {0} (per NIC)", "（件数の上限あり）": " (list is limited)", "すべての通信": "All traffic", "{0} との通信": "Traffic with {0}", "{0} の通信": "Traffic of {0}", "すべて表示": "Show all",
  "PVE の FW": "PVE FW", "送 {0}": "out {0}", "受 {0}": "in {0}", "停止中": "idle", "NAT・推定": "NAT, estimated", "確認中": "checking",
  "インターネットに出たあと、戻ってくるのが見えません。回線、ルーターの転送、FW のどこかで止まっている可能性があります": "It went out to the Internet but does not come back. The Internet connection, port forwarding or a firewall may be stopping it",
  "{0} に入ったあと、出ていくのが見えません。FW や経路の設定で止まっている可能性があります": "It entered {0} but does not come out. A firewall or routing setting may be stopping it",
  "届く範囲の目安: {0} の {1}": "Estimated reach on {0}: {1}", "ほかのゲストはなし": "no other guests",
  "最初のデータを待っています": "Waiting for the first data", "取り付けているゲストがありません": "Not attached to any guest", "いまは通信がありません": "No traffic right now",

  // 状態
  "データ形式の版が合いません。Bridgedeck を更新してください": "Data format mismatch. Please update Bridgedeck", "Bridgedeck につなぎ直しています": "Reconnecting to Bridgedeck", "collector の起動を待っています": "Waiting for the collector", "受信中": "Live",
  "切り替えられませんでした。collector が動いているか確かめてください": "Could not switch. Check that the collector is running", "ログアウトしました。続けるには、もう一度ログインしてください": "You have been logged out. Please log in again to continue",

  // 出口
  "設定": "Settings", "この画面だけに効くもの": "Only for this browser", "見ている全員に効くもの": "For everyone who is viewing", "表示の言語": "Language", "DNS の名前": "DNS names", "自分の IP は非表示": "Your IP is hidden", "自分の IP が写るかもしれません": "Your IP may still be visible",
  "インターネットへの出口": "Internet exits", "{0} か所": "{0}", "パブリック IP": "Public IP", "ゲートウェイ": "Gateway", "ホストの IP": "Host IP", "起動時に指定": "set at startup", "最近は確かめられていません": "not verified recently",
  "CPU {0}（{1} コア）": (p, n) => `CPU ${p} (${s(n, "core")})`,
  "待ち（PSI）": "Waiting (PSI)", "待ち: CPU {0}%、ディスク {1}%、メモリ {2}%": "Waiting: CPU {0}%, disk {1}%, memory {2}%",
  "{0} が ZeroWindow を送りました。{1} の受信バッファーに空きがなく、{2} に送るのを止めるよう伝えています": "{0} sent ZeroWindow. The receive buffer of {1} is full, and it is telling {2} to stop sending",
  "ホスト（{0} コア）": n => `Host (${s(n, "core")})`, "メモリ {0}": "memory {0}", "ディスク {0}": "disk {0}",
  "直近 10 秒のうち、CPU・ディスク・メモリを待たされた処理があった時間の割合です。中の VM・CT の待ちも入ります": "Share of the last 10 seconds in which something had to wait for CPU, disk or memory. Includes the waiting of the VMs and CTs on this host",
  "→ ホスト全体の CPU が埋まっています": "→ The CPU of the whole host is full", "→ ホストの CPU には空きがあります。コア数か上限の不足かもしれません": "→ The host has free CPU. This guest may need more cores or a higher limit",
  "→ ほかの {0} 台もディスクを待っています。ホストのディスクの混雑かもしれません": n => `→ ${s(n, "other guest")} also waiting for disk. The disk of the host may be busy`,
  "起動しました": "started", "{0} が止まりました": "{0} stopped",
  "待ち受けているポート": "Listening ports", "まだありません。ゲストが接続を受け入れると出ます": "None yet. They appear when a guest accepts a connection",
  "SYN に SYN-ACK を返した TCP のポートです。スキャンはしていないので、使われていないポートは出ません。オレンジ色は、外部の相手にも返したもの": "TCP ports that answered SYN with SYN-ACK. Nothing is scanned, so unused ports do not appear. Orange: also answered peers on the internet",
  "{0}: {1} ポート": (g, n) => `${g}: ${s(n, "port")}`, "{0} 台、{1} ポート": (g, n) => `${s(g, "guest")}, ${s(n, "port")}`, "外部 {0}": "internet {0}",
  "ほか {0} 台は、丸を選ぶと出ます": a => `${a} more: select a circle to see its ports`, "ほか {0}": "{0} more",
  "CT・VM が SYN-ACK を返した回数: {0}": "SYN-ACK sent: {0}", "最後: {0}": "Last: {0}", "外部の相手に最後に返した: {0}": "Last sent to the internet: {0}", "外部の相手には、まだ返していない": "Never sent to the internet",
  "回線種別（想定）: {0}": "Connection type (estimated): {0}", "使えるポート（{0}）": "Usable ports ({0})",

  // 外から始まった接続
  "外から始まった接続": "Inbound connections", "その他の外部との通信": "Other external traffic", "期間": "Period", "並び": "Order",
  "{0} 件{1}の相手、{2} 回": (a, b, c) => `${a}${b} ${a === "1" && !b ? "peer" : "peers"}, ${c}×`, "海外から {0} 回（全体の {1}%）": "{0} from abroad ({1}% of all)",
  "ポートスキャンの疑い（{0} か所）": a => `Suspected port scans (${s(a, "network")})`, "速い": "fast", "間隔を空ける": "slow", "IP を分ける": "distributed", "止めています": "blocked", "スキャン": "scan",
  "{0} の IP から {1} 種類のポート": (a, b) => `${s(b, "port")} from ${s(a, "IP")}`, "最近のポート: {0}": "Recent ports: {0}", "特徴が分かる {0} の IP のうち、{1} が同じ特徴{2}": "{1} of {0} fingerprinted IPs look the same{2}",
  "同じ /24（IPv6 は /64）から 10 種類以上のポートを試したもの。別々の利用者が混ざることもあります": "10 or more ports tried from the same /24 (/64 for IPv6). This may mix unrelated users",
  "1 時間ごとの回数。最大 {0} 回": "Connections per hour, peak {0}", "{0}: {1} 回": "{0}: {1}×", "この 1 時間": "This hour", "1 時間ごと（最大 {0} 回）": "Per hour (peak {0})", "狙われたポート（{0} 種類{1}）": "Targeted ports ({0}{1})",
  "Proxmox VE の画面（8006）を狙ったもの: {0} 回": "Aimed at the Proxmox VE web interface (8006): {0}×", "Proxmox VE の画面（8006）を狙ったものは、まだありません": "Nothing has aimed at the Proxmox VE web interface (8006) yet",
  "国": "Countries", "運営元": "Operators", "{0} から数えています。{1}目印は、番号や名前からの推定です": "Counting since {0}. {1}Labels are guesses based on port numbers and names", "通信が多く、数えきれなかった時間があります。": "Some hours had too much traffic to count fully. ",
  "相手の一覧（{0} 件のうち {1} 件）": "Peers ({1} of {0})", "回数の多い順": "Most connections", "新しい順": "Newest", "回数は、期間の中だけでなく、数え始めてからの合計です": "Counts are totals since counting began, not only for this period",
  "接続を受け入れた": "accepted the connection", "接続を断った": "refused the connection", "返信なし（DROP など）": "no reply (e.g. DROP)", "何も返していない。ファイアウォールが捨てた（DROP）か、ゲストが止まっている": "nothing was sent back. A firewall dropped it, or the guest is not running",

  // SYN の特徴
  "この相手の SYN の特徴は、まだ記録していません。次に来たときに記録します。": "No SYN details recorded for this peer yet. They will be recorded next time it connects.",
  "道具の見当": "Likely tool", "目印は見当たりません": "No telltale signs", "ウィンドウサイズ": "Window size", "TCP オプション": "TCP options", "ポート": "Ports", "記録した時刻": "Recorded at", "分割禁止": "don't fragment", "分割可": "may fragment", "長さ {0}": "length {0}",
  "{0}（初期値 {1} なら、途中のルーターは約 {2} 台）": "{0} (about {2} routers away if it started at {1})", "壊れている": "malformed", "SACK 可": "SACK permitted", "タイムスタンプ": "Timestamps", "ウィンドウ倍率 {0}": "Window scale {0}", "種類 {0}": "Kind {0}",
  "Mirai 系": "Mirai-like", "自作のパケット": "crafted packet", "ZMap と見られます（IP の ID が既定の 54321）": "Looks like ZMap (IP ID is its default, 54321)", "masscan と見られます（IP の ID が、宛先と SEQ から作った値と一致）": "Looks like masscan (IP ID matches the value it derives from destination and SEQ)",
  "Mirai の系統のマルウェアと見られます（SEQ が宛先の IP と同じ）": "Looks like Mirai-family malware (SEQ equals the destination IP)", "OS ではなく、道具が組み立てたパケットと考えられます（TCP オプションがない）": "Probably built by a tool, not an OS (no TCP options)",

  // キャプチャ
  "キャプチャ": "Capture", "{0} をキャプチャ": "Capture {0}", "{0} の {1}{2}・{3}": "{0} {1}{2} · {3}", "どれだけ取りますか？": "How long?", "止めるまで": "Until stopped", "中身も含める（パスワードなどが入ることがあります）": "Include payload (may contain passwords)",
  "どの時間でも、1 万パケットか 20 MB で終わります。「止めるまで」は最長 12 時間です。": "Always ends at 10,000 packets or 20 MB. \"Until stopped\" lasts 12 hours at most.",
  "時間が来たので終了": "Time is up", "1 万パケットに達したので終了": "Reached 10,000 packets", "20 MB に達したので終了": "Reached 20 MB", "止めました": "Stopped",
  "{0} パケット、{1}": (a, b) => `${s(a, "packet")}, ${b}`, "中身も含む": "with payload", "ヘッダーだけ": "headers only", "キャプチャ中… {0}（{1}、{2}）": "Capturing… {0} ({1}, {2})", "{0}経過": "{0} elapsed", "残り約 {0}": "about {0} left",
  "キャプチャできませんでした: {0}": "Capture failed: {0}", "{0}（{1}）。{2}": "{0} ({1}). {2}", "統計を見る": "View statistics", "pcap をダウンロード": "Download pcap", "中身も含めて取り直す": "Capture again with payload", "前のキャプチャ（{0} 件、24 時間で消えます）": "Earlier captures ({0}, deleted after 24 hours)",
  "読み込んでいます": "Loading", "統計を作れませんでした": "Could not create statistics", "統計を作れませんでした。pcap はダウンロードできます": "Could not create statistics. You can still download the pcap",

  // 統計
  "キャプチャの統計": "Capture statistics", "0.1% 未満": "under 0.1%", "0 秒": "0 s", "最大 {0}": "peak {0}", "通信量の推移": "Traffic over time", "通信量の推移。最大 {0}": "Traffic over time, peak {0}", "{0} 秒: {1}、{2} パケット": "{0} s: {1}, {2} packets", "{0} パケット": a => s(a, "packet"), "{0} 以上": "{0}+", "{0}〜{1}": "{0}–{1}",
  "この間、当てはまるパケットはありませんでした": "No matching packets in this time", "目立った問題は見つかりませんでした": "No obvious problems found",
  "{0} など {1} の相手": "{1} peers including {0}", "{0} 回{1}": "{0}×{1}", "、{0}{1}": ", {0}{1}", "{0}です。": "{0}. ", "一番多いのは {0}です。": "Most: {0}. ",
  "{0} パケットを取りこぼしました": a => `${s(a, "packet")} missed`, "通信が多く、キャプチャが追いつかなかったようです。下の数字、とくに再送は目安として見てください。": "The capture could not keep up with the traffic. Treat the numbers below, especially retransmissions, as rough.",
  "{0} が SYN に何も返しませんでした（{1}）": "{0} sent nothing back to SYN ({1})", "{0} から SYN への返信がありませんでした（{1}）": "No reply to SYN from {0} ({1})",
  "SYN は {0} の NIC まで届いています。{1} の中のファイアウォールが捨てた（DROP）か、{2} が返せない状態と考えられます。": "The SYN packets reached the NIC of {0}. Probably a firewall inside {1} dropped them (DROP), or {2} is unable to reply.",
  "SYN は、このゲストから出ています。相手側か途中（PVE の FW を含む）で捨てられた（DROP）か、相手が止まっていると考えられます。": "The SYN packets left this guest. Probably they were dropped (DROP) at the peer or on the way (including the PVE firewall), or the peer is down.",
  "{0} が SYN に RST を返しました（{1}）": "{0} answered SYN with RST ({1})", "{0} から SYN に RST が返りました（{1}）": "Got RST to SYN from {0} ({1})",
  "{0} の中で、そのポートを待ち受けているものがないか、{1} の中のファイアウォールが拒否した（REJECT）と考えられます。": "Probably nothing inside {0} listens on that port, or a firewall inside {1} rejected it (REJECT).",
  "相手がそのポートで待ち受けていないか、相手側や途中のファイアウォールが、拒否（REJECT）として RST を返したと考えられます。": "Probably the peer does not listen on that port, or a firewall at the peer or on the way rejected it (REJECT) with RST.",
  "ICMP unreachable（届けられないという知らせ）が {0} 回ありました": a => `${s(a, "ICMP \"unreachable\" message")}`, "経路がないか、ポートが閉じているか、途中のファイアウォールが拒否を返していると考えられます。": "Probably there is no route, the port is closed, or a firewall on the way rejects it.",
  "TCP の送り直しなどが {0} 回（データの {1}）": "TCP retransmissions etc.: {0} ({1} of data packets)", "ここを通ったあとで失われているものが多いようです。": "Most seem to be lost after passing this point.", "ここに届く前に失われたか、順番が入れ替わったものが多いようです。": "Most seem to be lost or reordered before reaching this point.", "この割合なら、ふつうは気にしなくてよい程度です。": "At this rate it is usually nothing to worry about.",
  "つながった後などの切断（RST）が {0} 回": "Resets (RST) after connecting etc.: {0}", "接続を始めた側から {0} 回、受けた側から {1} 回。{2}アプリが急いで閉じただけのことも多くあります。": "{0} from the opening side, {1} from the accepting side. {2}Often an application simply closed in a hurry.",
  "会話（{0} 件{1}）": "Conversations ({0}{1})", "のうち、量の多い {0} 件": ", showing the {0} largest", "始めた側": "Opened by", "受けた側": "Accepted by", "種類": "Type", "送り直しなど": "Retrans. etc.", "結果": "Result", "プロトコル": "Protocols",
  "SYN に返信なし": "No reply to SYN", "SYN に RST": "RST to SYN", "返信待ちのまま終了": "Ended while waiting for a reply", "つながった": "Connected", "途中から見た通信": "Already in progress",
  "SYN {0} 回のうち {1} 回。{2}": "{1} of {0} SYN. {2}", "SYN {0} 回のうち {1} 回": "{1} of {0} SYN", "RST も返していない": "No RST either", "始めた側が {0} 回": "the opener {0}×", "受けた側が {0} 回": "the accepter {0}×", "RST を{0}送った": "RST sent by {0}",
  "パケットの大きさ（バイト）": "Packet sizes (bytes)", "1519 以上は、分割や結合を NIC に任せているため、まとめて渡されたものです。異常ではありません。": "Sizes of 1519 and above are packets handed over in bulk because the NIC does the splitting and merging. This is normal.",

  // ブロック
  "ブロック": "Block", "{0} を止める": "Block {0}", "{0} への接続を止める": "Block connections to {0}", "{0} を止めました": "Blocked {0}", "{0} を解除しました": "Unblocked {0}", "解除": "Unblock", "すべて解除": "Unblock all", "すべて解除しました": "All blocks removed", "止めているもの（{0} 件）": "Blocked ({0})",
  "すべてのゲスト": "All guests", "範囲": "Range", "守るゲスト": "Guest to protect", "返し方": "Response", "期限": "Duration", "期限なし": "No expiry", "{0}（256 個の IP）": "{0} (256 IPs)", "RST を返す（閉じていると伝える）": "Send RST (looks closed)", "捨てる（何も返さない）": "Drop (no reply)", "捨てる": "Drop",
  "この範囲からは、これまでに {0} の IP から {1} 回来ています。": "So far {1} connections from {0} IPs in this range.", "この範囲から来た記録はありません。": "Nothing recorded from this range.", "そのうち {0} の IP には、ゲストが SYN-ACK を返していました。使っている人がいるかもしれません。": "A guest sent SYN-ACK to {0} of these IPs. They may be legitimate users.",
  "止めるのは、相手から始まる TCP の接続だけです。つながっている通信と、ゲストから始める通信は止まりません。": "Only TCP connections opened by the peer are blocked. Existing connections and those opened by the guest are not affected.",
  "あと {0} 秒": "{0} s left", "あと {0} 分": "{0} min left", "あと {0} 時間": "{0} h left", "あと {0} 日": a => `${s(a, "day")} left`, "{0}・{1}・{2}・止めた回数 {3}{4}": "{0} · {1} · {2} · blocked {3}×{4}",
  "ずっと止めるには": "To block permanently", "足す相手": "Peer to add", "止めているものすべて（{0} 件）": "Everything blocked now ({0})", "最初に 1 回だけ（IPSet とルールを作る）": "Once, at first (create the IPSet and rules)", "相手を IPSet に足す": "Add peers to the IPSet",
  "PVE の FW に入れます。Bridgedeck は実行しません。データセンター・ゲスト・NIC で FW が有効なときだけ効きます。FW を初めて有効にすると、ほかの通信も止まることがあるので、先に設定を確かめてください。": "Put them in the PVE firewall. Bridgedeck does not run these commands. They only work when the firewall is enabled for the datacenter, the guest and the NIC. Enabling it for the first time can stop other traffic too, so check your settings first.",
  "pvesh create /cluster/firewall/ipset --name {0} --comment \"Bridgedeck で見つけた相手\"": "pvesh create /cluster/firewall/ipset --name {0} --comment \"Peers found with Bridgedeck\"",

  // ログインと設定
  "Proxmox VE のアカウントでログインします": "Log in with your Proxmox VE account", "ユーザー名": "User name", "パスワード": "Password", "レルム": "Realm", "2 要素認証のコード": "Two-factor code", "ログイン": "Log in", "ログアウト": "Log out", "ログイン中": "Logged in",
  "PVE の API につながりません": "Cannot reach the PVE API", "ログインできませんでした": "Login failed", "{0}ができます": a => `can ${a.toLowerCase()}`, "見るだけ": "view only", "操作の記録": "Audit log", "読み込めませんでした": "Could not load",
  "web を起動してからの、直近 200 件です。すべての記録は、ホストの journal にあります": "The last 200 entries since the web service started. The full log is in the host's journal",
  "DNS の応答から名前を表示": "Show names from DNS replies", "オンの間だけ、ゲストが受け取った DNS の応答から、名前と IP の対応をメモリに覚えます。オフにすると消えます。ゲストが前に調べて覚えている名前は、次に調べ直すまで出ません。": "While on, names and IPs in DNS replies to your guests are kept in memory. Turning it off erases them. Names a guest has already cached appear only after its next lookup.",
  "デモ用の表示": "Demo view", "記事や画面の共有のために、自分のパブリック IP、その名前、IPv6 の先頭、使えるポート、ユーザー名、VM・CT の名前を隠します。相手の IP、LAN の IP、ホスト名はそのまま出ます。この画面の表示だけが変わり、pcap の中身は変わりません。": "For articles and screen sharing: hides your public IPs and their names, your IPv6 prefix, usable ports, user name and the names of VMs and CTs. Peer IPs, LAN IPs and the host name stay visible. Only this page changes, not the contents of pcap files.",
  "自分のパブリック IP がまだ分かりません。分かるまでは、図や一覧に写ることがあります": "Your public IP is not known yet. Until then it may appear in the diagram and lists", "{0} のパブリック IP がまだ分かりません。分かるまでは、図や一覧に写ることがあります": "The public IP of {0} is not known yet. Until then it may appear in the diagram and lists", "（自分の名前）": "(hidden name)",
  "ソースコード（AGPL-3.0）": "Source code (AGPL-3.0)",
};
