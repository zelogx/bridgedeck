// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

// Package schema は、Bridgedeck が外に出すデータの形式（v1）を定める。
package schema

import (
	"slices"

	"github.com/zelogx/bridgedeck/internal/line"
)

const Version = "v1"

type Envelope struct {
	Schema string `json:"schema"`
	Type   string `json:"type"`
	Node   string `json:"node"`
	TS     int64  `json:"ts"` // ミリ秒の UNIX 時刻
	Seq    uint64 `json:"seq"`
	Data   any    `json:"data"`
}

// FlowsDelta は、前回からの増分。
type FlowsDelta struct {
	IntervalMS int64  `json:"interval_ms"`
	Flows      []Flow `json:"flows"`
	Others     Count  `json:"others"`    // フローとして出していない分
	Truncated  bool   `json:"truncated"` // 件数の上限で others にまとめたものがある
}

type Count struct {
	Bytes uint64 `json:"bytes"`
	Pkts  uint64 `json:"pkts"`
}

type Flow struct {
	VMID  int      `json:"vmid"`
	NIC   string   `json:"nic"`
	Dir   string   `json:"dir"` // ゲストから見た向き（out / in）
	Proto uint8    `json:"proto"`
	Src   string   `json:"src"`
	Dst   string   `json:"dst"`
	Sport uint16   `json:"sport"`
	Dport uint16   `json:"dport"`
	Bytes uint64   `json:"bytes"`
	Pkts  uint64   `json:"pkts"`
	Flags TCPFlags `json:"tcp_flags"`
	// TCP の接続の印。NAT の前後で同じ値になる。SYN を見ていなければ空。
	// 元の SEQ は推測の材料になるので出さず、起動ごとの鍵でハッシュにする
	Conn string `json:"conn,omitempty"`
}

type TCPFlags struct {
	SYN    uint32 `json:"syn"`
	SYNACK uint32 `json:"synack"`
	RST    uint32 `json:"rst"`
	// ZeroWindow（受信バッファーに空きがないので、送るのを止めてほしい）を送った数
	ZeroWin uint32 `json:"zwin,omitempty"`
}

// NICsSnapshot は、いま取り付けている NIC の全体。接続時と、変化があったときに送る。
type NICsSnapshot struct {
	NICs []NIC `json:"nics"`
}

type NIC struct {
	VMID int    `json:"vmid"`
	NIC  string `json:"nic"`
	Name string `json:"name"` // ホスト側の名前
	Kind string `json:"kind"` // tap / veth
	// つながっている先のブリッジや VNet。分からなければ空
	Bridge   string `json:"bridge"`
	Firewall bool   `json:"firewall"`        // PVE の FW 用のブリッジを通る
	Named    bool   `json:"named,omitempty"` // bridge は、web が PVE の設定から当てた名前（Open vSwitch）
}

// ICMPErrors は、届けられなかった通信についての ICMP の知らせ（icmp.errors）。前回からの分。
type ICMPErrors struct {
	Errors []ICMPError `json:"errors"`
}

type ICMPError struct {
	VMID  int    `json:"vmid"`
	NIC   string `json:"nic"`
	Dir   string `json:"dir"`
	From  string `json:"from"` // 知らせてきた相手
	Type  uint8  `json:"type"`
	Code  uint8  `json:"code"`
	V6    bool   `json:"v6"`
	Dst   string `json:"dst"` // 元の通信の宛先
	Proto uint8  `json:"proto"`
	Dport uint16 `json:"dport"`
	N     uint32 `json:"n"`
}

// Neighbors は、ゲストが ARP・ND で名乗った IP の全体。古いものから並ぶ。
type Neighbors struct {
	Neighbors []Neighbor `json:"neighbors"`
}

type Neighbor struct {
	VMID int    `json:"vmid"`
	NIC  string `json:"nic"`
	IP   string `json:"ip"`
}

// Addrs は、PVE に聞いた、NIC ごとのゲストの IP（guests.addrs）。通信から分かったもの（neighbors.learned）を補う。
type Addrs struct {
	NICs []NICAddrs `json:"nics"`
}

type NICAddrs struct {
	VMID    int      `json:"vmid"`
	NIC     string   `json:"nic"`
	IPs     []string `json:"ips"`
	Gateway string   `json:"gateway,omitempty"` // PVE の設定に書いてあるもの。DHCP なら空
}

// Silent は、ゲストが ARP で聞いているのに、返事がない相手（arp.unanswered）。変わったときだけ送る。
type Silent struct {
	Items []Unanswered `json:"items"`
}

type Unanswered struct {
	VMID    int    `json:"vmid"`
	NIC     string `json:"nic"`
	IP      string `json:"ip"`
	Gateway bool   `json:"gateway,omitempty"` // ゲストのゲートウェイだと分かっている。web が付ける
}

// Stopped は、ゲストの間で止まった接続を、PVE の FW のどこが止めるか（/api/stopped の答え）。
type Stopped struct {
	At     string `json:"at"` // out: 送る側のゲスト / host: ホストかブリッジ / in: 受ける側のゲスト。分からなければ空
	Reason string `json:"reason,omitempty"`
	MSL    bool   `json:"made_by_msl_setup,omitempty"`
}

// HubStatus は、web から見た collector との接続の状態。
type HubStatus struct {
	Collector bool   `json:"collector"`
	Version   string `json:"version"`
	Storage   string `json:"storage,omitempty"` // low: 保存先の空きが少ない / failed: 保存できなかった
}

// Request は、web から collector への要求（dns_names.set・bridges.set・macs.set・nft.get）。
type Request struct {
	Schema string      `json:"schema"`
	Type   string      `json:"type"`
	Data   RequestData `json:"data"`
}

type RequestData struct {
	Enabled bool `json:"enabled,omitempty"` // dns_names.set
	// bridges.set: ホスト側の NIC の名前 → つなぎ先。ホストから分からないもの（Open vSwitch）だけに使う
	Bridges map[string]string `json:"bridges,omitempty"`
	// macs.set: ホスト側の NIC の名前 → ゲストの MAC。起動してから黙ったままのゲスト宛ても、見分けられるようにする
	MACs map[string]string `json:"macs,omitempty"`
}

// NFTRuleset は nft.get への答え。いま効いている nftables のルール全体（nft list ruleset の文字）。ブラウザには渡さない。
type NFTRuleset struct {
	Text  string `json:"text"`
	Cut   bool   `json:"cut,omitempty"` // 長すぎて、途中で切った
	Error string `json:"error,omitempty"`
}

// NamesLearned は、通信相手の IP の名前。新しく分かった分と、接続時の全体。
type NamesLearned struct {
	Names []Name `json:"names"`
}

// Name の Name は信頼できない入力（IP の持ち主が自由に決められる）。
type Name struct {
	IP       string `json:"ip"`
	Name     string `json:"name"`
	Verified bool   `json:"verified"` // 正引きしても同じ IP になる
	Source   string `json:"source"`   // ptr = 逆引き、dns = ゲストが受け取った DNS の応答
}

// DNSNames は、DNS の応答から名前を覚える機能の状態（dns_names.status）と、
// 切り替えの要求（dns_names.set）。オフにすると、覚えた名前（source = dns）は消える。
type DNSNames struct {
	Enabled bool `json:"enabled"`
}

// GeoStatus は、国と運営元の表示の状態。
type GeoStatus struct {
	Enabled bool   `json:"enabled"`
	Built   string `json:"built"` // データの年月
	Home    string `json:"home"`  // このホストのある国。分からなければ空
}

// GeoLearned は、IP の国と運営元。新しく見えた分と、接続時の全体。
type GeoLearned struct {
	Items []Geo `json:"items"`
}

type Geo struct {
	IP      string `json:"ip"`
	Country string `json:"country"` // 2 文字の国コード。分からなければ空
	ASN     uint32 `json:"asn"`
	Org     string `json:"org"`
}

// Inbound は、外から始まった TCP の接続（SYN）のまとめ（inbound.snapshot）。時刻は UNIX 秒。
type Inbound struct {
	Since   int64             `json:"since"`   // 数え始めた時刻
	Windows map[string]Window `json:"windows"` // day / week / all
}

// SYNsSeen は、外からゲストに届いた SYN の特徴（syns.seen）。collector から web にだけ送り、ブラウザには渡さない。
type SYNsSeen struct {
	SYNs []SYN `json:"syns"`
}

type SYN struct {
	Src string `json:"src"`
	Dst string `json:"dst"`
	Seq uint32 `json:"seq"` // 道具の見当に使ったら捨てる。保存も表示もしない
	Packet
}

// Packet は、相手ごとに記録した最初の SYN のヘッダーの特徴。
type Packet struct {
	At    int64  `json:"at"` // UNIX 秒
	Sport uint16 `json:"sport"`
	Dport uint16 `json:"dport"`
	V6    bool   `json:"v6,omitempty"`
	TTL   uint8  `json:"ttl"`
	TOS   uint8  `json:"tos"`
	Len   uint16 `json:"len"` // IPv6 では、IPv6 ヘッダーの後ろの長さ
	ID    uint16 `json:"id"`
	DF    bool   `json:"df"`
	Win   uint16 `json:"win"`
	Opts  string `json:"opts"`           // TCP オプション（16 進）
	Tool  string `json:"tool,omitempty"` // 道具の見当。zmap / masscan / mirai / crafted
}

// InSources は、相手の一覧（GET /api/inbound）。
type InSources struct {
	Total   int        `json:"total"` // 絞った後の件数
	Sources []InSource `json:"sources"`
}

type Window struct {
	Syn       uint64      `json:"syn"`
	Sources   uint64      `json:"sources"`
	More      bool        `json:"more"`      // 送信元が多すぎて、sources に数え漏れがある
	Truncated bool        `json:"truncated"` // collector が送りきれず、数え漏れがある
	Hours     []uint64    `json:"hours,omitempty"`
	Countries []InCountry `json:"countries"`
	Ports     []KeyCount  `json:"ports"`
	PortKinds int         `json:"port_kinds"`
	Orgs      []KeyCount  `json:"orgs"`
	PVE       uint64      `json:"pve"` // PVE の画面（8006）あて
	ScanNets  int         `json:"scan_nets"`
	Scans     []Scan      `json:"scans"` // 種類の多い順に 8 件まで
}

// Scan は、多くの種類のポートを試したまとまり（IPv4 は /24、IPv6 は /64）。数は期間の中のもの。
type Scan struct {
	Net     string   `json:"net"`
	Country string   `json:"country"`
	Org     string   `json:"org"`
	VMID    int      `json:"vmid"`    // 最後に狙われたゲスト
	Kinds   int      `json:"kinds"`   // 試したポートの種類
	Sources int      `json:"sources"` // 送信元の IP
	First   int64    `json:"first"`
	Last    int64    `json:"last"`
	Ports   []uint16 `json:"ports"` // 新しい順に 5 件まで
	Fast    bool     `json:"fast"`  // 短い時間に多くのポートを試した
	Slow    bool     `json:"slow"`  // 間隔を空けている
	Split   bool     `json:"split"` // 多くの IP に分かれている
	Known   int      `json:"known"` // SYN の特徴が分かっている IP
	Same    int      `json:"same"`  // そのうち、一番多い特徴が一致する IP
	Tool    string   `json:"tool"`  // その特徴から見た道具の見当
}

type InCountry struct {
	Code    string `json:"code"`
	Syn     uint64 `json:"syn"`
	Sources uint64 `json:"sources"`
	Last    int64  `json:"last"`
}

type KeyCount struct {
	Key string `json:"key"`
	Syn uint64 `json:"syn"`
}

type InSource struct {
	IP       string   `json:"ip"`
	Country  string   `json:"country"`
	Org      string   `json:"org"`
	Syn      uint64   `json:"syn"`
	Answered uint64   `json:"answered"` // ゲストが返した SYN-ACK
	Reset    uint64   `json:"reset"`    // ゲストが SYN-ACK なしで返した RST
	First    int64    `json:"first"`
	Last     int64    `json:"last"`
	Ports    []uint16 `json:"ports"` // 新しい順に 20 件まで
	VMID     int      `json:"vmid"`
	Scan     bool     `json:"scan"` // 多くのポートを試したまとまり（/24 など）の中の IP
	Packet   *Packet  `json:"packet,omitempty"`
}

// ExitsSnapshot は、ホストから見たブリッジの出口（exits.snapshot、collector が送る）。
type ExitsSnapshot struct {
	Exits []Exit `json:"exits"`
}

// PublicIPs は、ブリッジから外に出るときのパブリック IP（public_ips.status、web が送る）。
type PublicIPs struct {
	Exits []Exit `json:"exits"`
}

// Exit の Line は、その出口の回線で、外からの着信がどこまで見えるか。調べていなければ空。
type Exit struct {
	Line     *line.Report `json:"line,omitempty"`
	LineText string       `json:"line_text,omitempty"`
	LineName string       `json:"line_name,omitempty"` // 回線種別（想定）
	Bridge   string       `json:"bridge"`
	IP       string       `json:"ip,omitempty"`      // ブリッジに付いているホストの IP
	Gateway  string       `json:"gateway,omitempty"` // 次に渡す先
	Public   string       `json:"public,omitempty"`  // 外から見える IP
	Source   string       `json:"source,omitempty"`  // パブリック IP の出どころ。host = ホストで調べた、set = 起動時に指定した、file = ほかの道具が確かめ続けている、old = 最近は確かめられていない
}

// CaptureStatus は、キャプチャの状態と、残っている結果（新しい順）。
type CaptureStatus struct {
	Enabled  bool      `json:"enabled"`
	Captures []Capture `json:"captures"`
}

type Capture struct {
	ID      string `json:"id"`
	State   string `json:"state"` // running / done / error
	Started int64  `json:"started"`
	VMID    int    `json:"vmid"`
	NIC     string `json:"nic"`
	Peer    string `json:"peer"`
	Proto   uint8  `json:"proto"`
	Port    uint16 `json:"port"`
	Full    bool   `json:"full"`
	Seconds int    `json:"seconds"`
	Ended   int64  `json:"ended"`
	By      string `json:"by"` // 始めた人
	Packets int    `json:"packets"`
	Bytes   int64  `json:"bytes"`
	Dropped int    `json:"dropped"` // 取りこぼした数。分からなければ -1
	Reason  string `json:"reason"`
	Error   string `json:"error"`
}

// GuestsSnapshot は、このホストの VM・CT の名前とコアの数（guests.snapshot）。
type GuestsSnapshot struct {
	Guests []Guest `json:"guests"`
}

// Guest の Name は、VM の設定を変えられる人が決めた文字列。解釈せず、そのまま文字として出す。
type Guest struct {
	VMID int     `json:"vmid"`
	Name string  `json:"name"`
	CPUs float64 `json:"cpus"` // 使えるコアの数。分からなければ 0
}

// GuestsCPU は、直前の間に使ったコアの数（guests.cpu）。1.5 なら 1 コア半。
type GuestsCPU struct {
	CPU []GuestCPU `json:"cpu"`
}

type GuestCPU struct {
	VMID int     `json:"vmid"`
	Used float64 `json:"used"`
	// PSI: 直近 10 秒のうち、CPU・ディスク・メモリを待たされた時間の割合（%）。読めなければ 0
	WaitCPU float64 `json:"wait_cpu,omitempty"`
	WaitIO  float64 `json:"wait_io,omitempty"`
	WaitMem float64 `json:"wait_mem,omitempty"`
}

// Listening は、ゲストが SYN に SYN-ACK を返したことのあるポート（listening.snapshot）。スキャンはしていない。
type Listening struct {
	Guests []ListenGuest `json:"guests"`
}

type ListenGuest struct {
	VMID  int          `json:"vmid"`
	Ports []ListenPort `json:"ports"`
}

type ListenPort struct {
	Port  uint16 `json:"port"`
	First int64  `json:"first"` // UNIX 秒
	Last  int64  `json:"last"`
	Wan   int64  `json:"wan"` // 最後に外部の相手に返した時刻。なければ 0
	N     uint64 `json:"n"`   // 返した SYN-ACK の数
}

// HostLoad は、ホスト全体の負荷（host.load）。PSI には、中の VM・CT の待ちも入る。
type HostLoad struct {
	CPUs     int     `json:"cpus"`
	Used     float64 `json:"used"` // 使ったコアの数
	MemTotal uint64  `json:"mem_total"`
	MemUsed  uint64  `json:"mem_used"` // すぐには空けられない分（ZFS の ARC も入る）
	WaitCPU  float64 `json:"wait_cpu"`
	WaitIO   float64 `json:"wait_io"`
	WaitMem  float64 `json:"wait_mem"`
}

// NICDrops は、ゲストに渡す手前で捨てられた数（nics.drops）。増えた NIC だけを、増えたときだけ送る。
type NICDrops struct {
	Drops []NICDrop `json:"drops"`
}

// NICDrop の Queue は、ゲストの受け取りが追いつかずに捨てた数。Qdisc は、その手前の送信待ちで捨てた数。
// どちらも NIC ごとの数で、どの通信のものかは分からない。
type NICDrop struct {
	VMID  int    `json:"vmid"`
	NIC   string `json:"nic"`
	Queue uint64 `json:"queue"`
	Qdisc uint64 `json:"qdisc"`
}

// Diagnosis は、つながらなかった接続と、最近捨てられたパケット（GET /api/diagnose）。時刻は UNIX 秒。
type Diagnosis struct {
	Help      string    `json:"help"`      // 読み方の場所
	Collector bool      `json:"collector"` // 集計が動いているか。false なら、ほかは空
	Problems  []Problem `json:"problems"`  // 新しい順
	// 失敗していたのに、いまはつながるもの。新しい順
	Recovered []Recovered `json:"recovered"`
	// 待った秒数と、その間に新しく試された接続があったか。false なら、待つ間に再現していない
	Waited int       `json:"waited_seconds,omitempty"`
	Tried  *bool     `json:"new_attempt_while_waiting,omitempty"`
	Drops  []NICDrop `json:"drops"` // 直近 1 分の合計
	// 「つながるのに、一部の転送が固まる」もと。problems には出ない種類の故障なので、別に知らせる
	MTU []MTUMismatch `json:"mtu_mismatches"`
	// 接続が始まる前に止まっているもの。ARP に返事がないと、SYN も出ないので、problems には出ない
	Silent   []Unanswered `json:"arp_unanswered"`
	Firewall *Firewall    `json:"firewall,omitempty"` // PVE の FW の設定。読めなければない
	Seconds  int          `json:"seconds"`            // 調べ始めてからの時間
}

// AICalls は、AI が道具を呼んだ記録（ai.calls）。1 件ずつの知らせは ai.call で、同じ ID のものを置き換える。
type AICalls struct {
	Calls []AICall `json:"calls"`
}

// AICall には、AI に渡した答えの要点だけを入れる。人がチャットに書いた文や、AI の考えは、ここには届かない。
type AICall struct {
	ID        uint64      `json:"id"`
	Conn      string      `json:"conn"`           // 接続の番号。SSH の先からなら "ssh"
	User      string      `json:"user,omitempty"` // その接続を作った人
	Tool      string      `json:"tool"`
	Wait      int         `json:"wait"`    // 新しい接続を待つ上限（秒）
	Started   int64       `json:"started"` // UNIX ミリ秒
	Done      bool        `json:"done"`
	Failed    bool        `json:"failed,omitempty"` // 答えられなかった
	Took      int64       `json:"took,omitempty"`   // ミリ秒
	Count     int         `json:"count"`            // 失敗の数。network なら NIC の数
	Tried     *bool       `json:"tried,omitempty"`  // 待つ間に、新しく試されたか
	Problems  []AIProblem `json:"problems,omitempty"`
	Recovered []Recovered `json:"recovered,omitempty"` // この接続に、はじめて伝えた分
}

type AIProblem struct {
	Client string `json:"client"`
	From   int    `json:"from,omitempty"`
	Dst    string `json:"dst"`
	Port   uint16 `json:"port"`
	Kind   string `json:"kind"`
	At     int    `json:"at,omitempty"`
	To     int    `json:"to,omitempty"`
	Path   []int  `json:"path"` // 通ったゲスト
}

// Recovered は、失敗していたのに、いまはつながる接続。
type Recovered struct {
	Client string `json:"client"`
	Dst    string `json:"dst"`
	Port   uint16 `json:"port"`
	Ago    int    `json:"seconds_ago"` // 最初につながったのが何秒前か
}

// Problem は、つながらなかった TCP の接続。同じ相手から同じ宛先への分をまとめる。
// Kind は見えた事実で、原因ではない。
//
//	refused       RST が返った。At が返した側（0 なら、このホストの外）
//	no_reply      宛先のゲスト At まで届いたが、返事がない
//	router_stop   中継するはずのゲスト At に入ったまま、出てこない
//	stopped_in    ゲスト At に入った後、何も見えない。At が宛先か中継役かは、まだ分からない
//	left_no_reply At から出たが、返事がない。宛先は、このホストの外
//	not_delivered At から出たが、このホストにいる宛先のゲスト To に届いていない
//	reply_stop    返事は来ているが、中継するはずのゲスト At から先に戻っていない
//	reply_lost    返事は At を出たが、次のゲスト To に届いていない
type Problem struct {
	// 次の 3 つは、読む側（人や AI）が考え直さなくてよいようにするための文（英語）
	Seen     string   `json:"seen,omitempty"`     // 見えたこと
	Proves   []string `json:"proves,omitempty"`   // それで言えること。もう調べなくてよい
	Possible []string `json:"possible,omitempty"` // まだ残る原因。確からしい順
	// 上の 3 つが、この番号（1 から）のものと同じ。くり返さないために省いたとき
	Same   int    `json:"same_explanation_as_problem,omitempty"`
	Path   []Hop  `json:"path,omitempty"` // SYN が見えた場所を、進んだ順に
	Kind   string `json:"kind"`
	Client string `json:"client"`         // つなごうとした側の IP
	From   int    `json:"from,omitempty"` // そのゲスト。このホストの外なら 0
	Dst    string `json:"dst"`            // つなごうとした側から見た宛先
	Port   uint16 `json:"port"`
	At     int    `json:"at,omitempty"`
	NIC    string `json:"nic,omitempty"` // At のどの NIC で最後に見えたか
	To     int    `json:"to,omitempty"`
	Tries  int    `json:"tries"`
	First  int64  `json:"first"`
	Last   int64  `json:"last"`
	Ago    int    `json:"last_seconds_ago"` // 直した時刻より前なら、直した後はまだ試されていない
	// At の NIC に渡す手前で、この前後に捨てられた数。0 でなければ、At は受け取っていない可能性がある
	Dropped uint64     `json:"dropped,omitempty"`
	ICMP    *ICMPError `json:"icmp,omitempty"`      // 同じ宛先について届いた知らせ
	Partial bool       `json:"partial,omitempty"`   // 通信が多く、見落としがありうる
	Between *HostPath  `json:"host_path,omitempty"` // 2 つのゲストが別々のネットワークにいるとき、ホストが中継できるか
	// 2 つが、MSL Setup の別々のテナントらしいとき、その VNet。名前だけで見ているので、断定はしない
	Tenants []string `json:"separate_tenants,omitempty"`
}

// HostPath は、ホストがルーターだった場合の、宛先への道。ホストが本当にルーターかは分からない。
type HostPath struct {
	Forwarding bool   `json:"forwarding"`
	IPv6       bool   `json:"ipv6"`
	Route      *Route `json:"route"`            // main の表で当てはまる経路。なければ null
	Sure       bool   `json:"route_is_certain"` // 別の表や、省いた経路がなければ true
}

// Firewall は、PVE の FW の設定。書いていない項目は、PVE の既定値で埋めてある。
// ルールの中身は出さず、数だけにする（コメントなどに環境の情報が入りうるため）。
type Firewall struct {
	// データセンターの段。Enable が false なら、ほかの段の設定にかかわらず、FW は何も止めない
	Enable     bool            `json:"enable"`
	PolicyIn   string          `json:"policy_in"`  // ホストあての既定
	PolicyOut  string          `json:"policy_out"` // ホスト発の既定
	Forward    string          `json:"policy_forward"`
	ForwardOn  bool            `json:"policy_forward_used"` // nftables 版でだけ効く
	Rules      int             `json:"rules"`               // 有効なルールの数
	Host       bool            `json:"host_enable"`         // ホストの段。ポリシーはこの段にはない
	HostRules  int             `json:"host_rules"`
	NFTables   bool            `json:"nftables"`             // false なら iptables 版
	Unanswered int             `json:"unanswered,omitempty"` // 設定を読めなかったゲストの数
	Guests     []GuestFirewall `json:"guests,omitempty"`
}

type GuestFirewall struct {
	VMID      int             `json:"vmid"`
	Enable    bool            `json:"enable"`
	PolicyIn  string          `json:"policy_in"`
	PolicyOut string          `json:"policy_out"`
	Rules     int             `json:"rules"`
	NICs      map[string]bool `json:"nics"`   // NIC ごとの「ファイアウォール」のチェック
	Active    []string        `json:"active"` // 実際に FW が効いている NIC
}

// FirewallPath は、ある IP からある IP への新しい接続に、PVE の FW のどのルールが当てはまるか。当てはまらないルールは入れない。
type FirewallPath struct {
	From    string          `json:"from"`
	To      string          `json:"to"`
	Proto   string          `json:"proto"`
	Port    uint16          `json:"port,omitempty"`
	Verdict string          `json:"verdict"` // ACCEPT / DROP / REJECT / unsure
	By      string          `json:"decided_by"`
	Stages  []FirewallStage `json:"stages"`  // 通る順
	Skipped []string        `json:"skipped"` // 効いていない段と、その理由
	Note    string          `json:"note"`
	Unseen  string          `json:"-"` // ゲストの網の中なのに、だれの IP か分からないもの。あれば、通るとは言い切らない
}

type FirewallStage struct {
	Where     string         `json:"where"`
	Condition string         `json:"condition,omitempty"` // この段が効くための、確かめられなかった条件
	Result    string         `json:"result"`
	Reason    string         `json:"reason,omitempty"`
	Rules     []FirewallRule `json:"matching_rules,omitempty"`
	More      int            `json:"more_matching_rules,omitempty"`
	Others    int            `json:"other_rules_checked,omitempty"` // 見たが、当てはまらなかった数
	Default   string         `json:"default,omitempty"`             // 最後まで決まらなかったときの動作
	Error     string         `json:"error,omitempty"`
	Loaded    *Loaded        `json:"loaded_nftables,omitempty"`
	Hook      string         `json:"-"` // nftables のどこと比べるか（out / vnet / forward / in）。iptables 版では空
}

// Loaded は、いまカーネルに入っている nftables のルールから調べた結果。設定と食い違えば、こちらが実際の動き。
type Loaded struct {
	Result  string   `json:"result"`
	Lines   []string `json:"matching_lines,omitempty"`
	Differs string   `json:"differs_from_settings,omitempty"`
}

// FirewallRule に、コメントは入れない（人が自由に書く文なので、環境の情報や、AI への指示が混ざりうる）。
type FirewallRule struct {
	Level  string `json:"level"`
	Pos    int    `json:"pos"`
	Group  string `json:"security_group,omitempty"`
	Action string `json:"action"`
	Source string `json:"source,omitempty"`
	Dest   string `json:"dest,omitempty"`
	Proto  string `json:"proto,omitempty"`
	Dport  string `json:"dport,omitempty"`
	Macro  string `json:"macro,omitempty"`
	Match  string `json:"match"` // yes / maybe
	MSL    bool   `json:"made_by_msl_setup,omitempty"`
}

// Hop は、SYN が見えた 1 か所。Src・Dst は、そこでのアドレス（NAT で変わる）。
type Hop struct {
	VMID     int    `json:"vmid"`
	NIC      string `json:"nic"`
	Dir      string `json:"dir"` // ゲストから見た向き（out / in）
	Src      string `json:"src"`
	Dst      string `json:"dst"`
	Answered string `json:"answered,omitempty"` // ここを逆向きに通った返事（SYN-ACK / RST）
}

// Network は、ゲストの NIC と、つなぎ先・IP（GET /network）。
type Network struct {
	Help      string       `json:"help"`
	Collector bool         `json:"collector"`
	NICs      []NetworkNIC `json:"nics"`
	Bridges   []Bridge     `json:"bridges"`
	Routing   *Routing     `json:"host_routing,omitempty"` // このホストの経路。まだ読めていなければない
	Firewall  *Firewall    `json:"firewall,omitempty"`
	Answered  []Answered   `json:"answered_tcp_ports"`
}

// Answered は、ゲストが SYN-ACK を返したことのあるポート。つながった実績で、待ち受けの全部ではない。
type Answered struct {
	VMID  int            `json:"vmid"`
	Ports []AnsweredPort `json:"ports"`                     // 新しい順
	More  int            `json:"older_not_shown,omitempty"` // 多すぎて省いた数
}

type AnsweredPort struct {
	Port uint16 `json:"port"`
	Ago  int64  `json:"last_seconds_ago"`
	N    uint64 `json:"syn_acks"`
	Wan  bool   `json:"to_internet,omitempty"` // 外部の相手に返したことがある
}

type NetworkNIC struct {
	VMID   int      `json:"vmid"`
	NIC    string   `json:"nic"`
	Host   string   `json:"host_name"` // ホスト側の名前。tcpdump などで使う
	Bridge string   `json:"bridge"`
	IPs    []string `json:"ips"` // ゲストが ARP・ND で名乗ったもの
	Active bool     `json:"pve_firewall_active"`
	// ARP で聞いているのに、返事がない相手。ゲートウェイなら、ゲストは外に何も送れない
	Silent []Unanswered `json:"arp_unanswered,omitempty"`
	MTU    int          `json:"mtu_seen_from_guest,omitempty"` // ゲストが SYN で伝えた MSS から。見ていなければ 0
}

// Bridge は、ゲストのつなぎ先（ブリッジ、または SDN の VNet）。
type Bridge struct {
	Name      string   `json:"name"`
	Type      string   `json:"type"` // linux-bridge / open-vswitch / unknown
	MTU       int      `json:"mtu"`
	VLANAware bool     `json:"vlan_aware"`
	VXLAN     bool     `json:"vxlan"`   // VXLAN のポートがつながっている
	Uplinks   []string `json:"uplinks"` // 物理 NIC、VLAN、ボンド
	Zone      string   `json:"sdn_zone,omitempty"`
	ZoneType  string   `json:"sdn_zone_type,omitempty"` // simple / vlan / qinq / vxlan / evpn
	Notes     []string `json:"notes"`                   // この種類で、知らないと間違えること
}

// BridgesSnapshot は、画面のための、つなぎ先の種類と、ホストの IPv4 の経路（bridges.snapshot）。
type BridgesSnapshot struct {
	Bridges []BridgeKind `json:"bridges"`
	Routes  []BridgeNet  `json:"routes"`
}

type BridgeKind struct {
	Name      string   `json:"name"`
	Type      string   `json:"type"`
	VLANAware bool     `json:"vlan_aware,omitempty"`
	VXLAN     bool     `json:"vxlan,omitempty"`
	Uplinks   []string `json:"uplinks"`
	Zone      string   `json:"zone,omitempty"`
	ZoneType  string   `json:"zone_type,omitempty"`
	IPs       []string `json:"ips,omitempty"`    // ホスト自身がここに持つ IPv4
	Routed    bool     `json:"routed,omitempty"` // ホストがこの網に IP を持ち、ここから入ったものを中継する
}

type BridgeNet struct {
	To  string `json:"to"`
	Dev string `json:"dev"`
}

// MTUMismatch は、ゲストの MTU が、つなぎ先より大きいもの。
type MTUMismatch struct {
	VMID      int    `json:"vmid"`
	NIC       string `json:"nic"`
	GuestMTU  int    `json:"guest_mtu"`
	Bridge    string `json:"bridge"`
	BridgeMTU int    `json:"bridge_mtu"`
	Meaning   string `json:"meaning"`
}

// Routing は、PVE のホストの経路（routes.snapshot）。ゲストの中の経路は入らない。
type Routing struct {
	Forward4 bool `json:"ipv4_forwarding"`
	Forward6 bool `json:"ipv6_forwarding"`
	// 全体の設定と違う NIC があるときだけ、転送が有効な NIC を並べる。PVE の SDN は、全体を 0 のままにして、VNet ごとに有効にする
	On4     []string `json:"ipv4_forwarding_interfaces,omitempty"`
	On6     []string `json:"ipv6_forwarding_interfaces,omitempty"`
	Rules   int      `json:"extra_policy_rules"` // 既定の 3 つのほかの、経路の表を選ぶ規則の数
	Routes  []Route  `json:"routes"`
	Omitted int      `json:"omitted,omitempty"` // 多すぎて省いた数
	// ホスト自身の IPv4（To に IP）。画面で、ゲートウェイの札に線をつなぐのに使う。network の答えには出さない
	Own []BridgeNet `json:"host_addresses,omitempty"`
}

// Forwards は、dev から入ったパケットを、ホストが中継するか。カーネルは、入ってきた NIC の設定を見る。
func (r *Routing) Forwards(dev string, v6 bool) bool {
	all, l := r.Forward4, r.On4
	if v6 {
		all, l = r.Forward6, r.On6
	}
	if len(l) > 0 {
		return slices.Contains(l, dev)
	}
	return all
}

type Route struct {
	To     string `json:"to"`
	Via    string `json:"via,omitempty"`
	Dev    string `json:"dev,omitempty"`
	Kind   string `json:"kind,omitempty"` // blackhole / unreachable / prohibit / throw。ふつうの経路は空
	Table  int    `json:"table"`          // 254 が main
	Metric int    `json:"metric,omitempty"`
	Down   bool   `json:"link_down,omitempty"`
}

// Events は、見つけたこと。events.snapshot は残っているもの全部、events.changed は増えたか変わったもの。
type Events struct {
	Events []Event `json:"events"` // 古い順
}

type Event struct {
	ID      uint64 `json:"id"`
	Kind    string `json:"kind"`  // zero_window / failed / refused / recovered / gateway / port_scan / masscan / zmap / mirai
	First   int64  `json:"first"` // UNIX 秒
	Last    int64  `json:"last"`
	Count   int    `json:"count"`
	VMID    int    `json:"vmid,omitempty"`
	NIC     string `json:"nic,omitempty"`
	Src     string `json:"src,omitempty"` // した側。スキャンは /24（IPv6 は /64）
	Dst     string `json:"dst,omitempty"`
	Port    uint16 `json:"port,omitempty"`
	Ports   int    `json:"ports,omitempty"` // 試したポートの種類
	Why     string `json:"why,omitempty"`   // failed: Problem の Kind
	At      int    `json:"at,omitempty"`    // failed: 止まった所のゲスト
	Country string `json:"country,omitempty"`
	Org     string `json:"org,omitempty"`
}
