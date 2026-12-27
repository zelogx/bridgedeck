// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

// Package schema は、Bridgedeck が外に出すデータの形式（v1）を定める。
package schema

import "github.com/zelogx/bridgedeck/internal/line"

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

// HubStatus は、web から見た collector との接続の状態。
type HubStatus struct {
	Collector bool   `json:"collector"`
	Version   string `json:"version"`
}

// Request は、web から collector への要求（dns_names.set と bridges.set）。
type Request struct {
	Schema string      `json:"schema"`
	Type   string      `json:"type"`
	Data   RequestData `json:"data"`
}

type RequestData struct {
	Enabled bool `json:"enabled,omitempty"` // dns_names.set
	// bridges.set: ホスト側の NIC の名前 → つなぎ先。ホストから分からないもの（Open vSwitch）だけに使う
	Bridges map[string]string `json:"bridges,omitempty"`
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
