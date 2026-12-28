// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

package diagnose

import (
	"fmt"
	"net"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/zelogx/bridgedeck/internal/schema"
)

// kind ごとの、見えたこと、それで言えること、まだ残る原因（確からしい順）。
// %[1]s = At、%[2]s = To。言えることは、数える場所（in は PVE の FW の後・ゲストの手前、out は PVE の FW の手前）から導く。
type saying struct {
	seen             string
	proves, possible []string
}

var says = map[string]struct{ ja, en saying }{
	"refused": {
		saying{"%[1]sが拒否しました（RST）", []string{"行きも帰りも、道は通っています。経路や、黙って捨てる FW の問題ではありません"},
			[]string{"そのポートで、サービスが動いていない。または 127.0.0.1 だけで待ち受けている（ゲストの中で ss -ltn）", "そのゲストの中の FW が、拒否する設定になっている"}},
		saying{"%[1]s refused it (RST)", []string{"The path works in both directions. This is not a routing problem and nothing drops it silently"},
			[]string{"No service is listening on that port, or it listens on 127.0.0.1 only (check inside the guest: ss -ltn)", "The firewall inside that guest is set to reject"}},
	},
	"refused_outside": {
		saying{"このホストの外の相手が拒否しました（RST）。または、PVE の FW が REJECT しました", []string{"返事は、つなごうとした側まで戻っています。黙って捨てられてはいません"},
			[]string{"相手のポートで、サービスが動いていない", "途中か相手の FW が、拒否する設定になっている", "PVE の FW のポリシーかルールが REJECT になっている"}},
		saying{"Something outside this host refused it (RST), or the PVE firewall rejected it", []string{"The answer came back to the client. Nothing drops it silently"},
			[]string{"No service is listening on the far end", "A firewall on the way or on the far end is set to reject", "A policy or rule of the PVE firewall is set to REJECT"}},
	},
	"no_reply": {
		saying{"%[1]sまで届きましたが、返事がありません", []string{"途中のルーター、ブリッジ、VLAN、PVE の FW は、行きの SYN を通しています（PVE の FW の後で数えているため）", "ゲストは、この NIC から SYN-ACK も RST も出していません（PVE の FW の手前で数えるため、FW に隠れたのでもありません）"},
			[]string{"そのゲストの中の FW が、黙って捨てている", "チェックサムが壊れている（ping は通って TCP だけ通らないとき。virtio のオフロードを疑う）", "（ルーターで、このポートを中へ転送するはずなら）転送のルール、その転送先、それを許可する FW ルール", "返事を、別の NIC から出している（NIC が 2 枚以上のとき）"}},
		saying{"It reached %[1]s, but there was no answer", []string{"Every router, bridge, VLAN and the PVE firewall let the SYN through (it is counted after the PVE firewall)", "The guest sent neither SYN-ACK nor RST from this NIC (that would be counted before the PVE firewall, so the firewall is not hiding it)"},
			[]string{"The firewall inside that guest drops it silently", "The checksum is broken (if ping works but TCP does not; suspect virtio offloading)", "If it is a router that should forward this port inside (DNAT): the forward rule, its target address and port, or the firewall rule for it", "The guest answers from another NIC (if it has more than one)"}},
	},
	"router_stop": {
		saying{"%[1]sに入ったまま、出てきません", []string{"そこまでのブリッジ、VLAN、PVE の FW は通っています", "どの NIC からも出ていません。原因は、このゲストの中にあります"},
			[]string{"宛先への経路がない、捨てる経路（blackhole）がある、または転送が無効（その中で、宛先への経路を先に見る: route -n get / ip route get）", "その中の FW ルールが捨てている（ログを取らないルールは、ログに出ない。画面だけでなく、効いているルールを見る: pfctl -sr と pfctl -sn / nft list ruleset）", "次に渡す相手の ARP に、返事がない"}},
		saying{"It went into %[1]s and did not come out", []string{"The bridge, the VLAN and the PVE firewall up to there let it through", "It left from none of its NICs. The cause is inside this guest"},
			[]string{"Inside it: no route to the destination, a blackhole route, or forwarding is off (look up the route to the destination there first: route -n get / ip route get)", "A firewall rule inside it drops the packet. Rules without logging do not show in its log, so read the rules in use, not only its GUI: pfctl -sr and pfctl -sn / nft list ruleset. Look at the route and the rules together", "No ARP answer from the next hop"}},
	},
	"stopped_in": {
		saying{"%[1]sに入った後、何も見えません。このゲストはまだ IP を名乗っていないので、宛先なのか、中継役なのかは分かりません", []string{"そこまでのブリッジ、VLAN、PVE の FW は通っています", "このゲストは、返事も、中継したパケットも出していません。原因は、このゲストの中にあります"},
			[]string{"その中の FW が、黙って捨てている", "（中継役なら）宛先への経路がないか、転送が無効か、次に渡す相手の ARP に返事がない", "（宛先なら）チェックサムが壊れている"}},
		saying{"It went into %[1]s, and nothing was seen after that. This guest has not announced an IP address yet, so it may be the destination or a router", []string{"The bridge, the VLAN and the PVE firewall up to there let it through", "This guest sent neither an answer nor a forwarded packet. The cause is inside this guest"},
			[]string{"The firewall inside it drops the packet silently", "If it is a router: no route, forwarding is off, or no ARP answer from the next hop", "If it is the destination: a broken checksum"}},
	},
	"left_no_reply": {
		saying{"%[1]sから、このホストの外の相手に向けて出ましたが、返事がありません", []string{"このゲストは、パケットを正しく送り出しています"},
			[]string{"相手か、途中の FW が捨てている", "相手からの戻りの経路がないか、NAT がかかっていない（送信元のアドレスを path で確かめる）"}},
		saying{"It left %[1]s for something outside this host, but there was no answer", []string{"This guest did send the packet out"},
			[]string{"The far end, or a firewall on the way, drops it", "The far end has no route back, or NAT is missing (check the source address in path)"}},
	},
	"not_delivered": {
		saying{"%[1]sから出ましたが、%[2]sに届いていません", []string{"止まったのは、このホストの中の、2 つのゲストの間です。どちらのゲストの中でもありません"},
			[]string{"ブリッジか VLAN のつなぎ違い", "NIC の帯域制限（rate）", "宛先の MAC アドレスが違う（ARP の古い記憶、IP の重複）"}},
		saying{"It left %[1]s, but did not reach %[2]s", []string{"It stopped on this host, between the two guests. Neither guest is the cause of the loss itself"},
			[]string{"Wrong bridge or VLAN", "The rate limit of the NIC", "Wrong destination MAC address (stale ARP entry, duplicate IP)"}},
	},
	"reply_stop": {
		saying{"返事は%[1]sまで戻りましたが、その先に渡されていません", []string{"行きは最後まで届き、相手は返事をしています。サービスと、行きの FW は問題ありません", "止まったのは、このゲストの中です"},
			[]string{"このゲストの FW が、対応する行きの接続を知らない（行きと帰りで道が違う）", "つなごうとした側への経路がない"}},
		saying{"The answer came back to %[1]s, which did not pass it on", []string{"The way out works and the far end answered. The service and the firewalls on the way out are fine", "It stopped inside this guest"},
			[]string{"The firewall in this guest does not know the connection (asymmetric routing)", "No route back to the client"}},
	},
	"reply_lost": {
		saying{"返事は%[1]sを出ましたが、%[2]sに届いていません", []string{"行きは最後まで届き、相手は返事をしています", "止まったのは、このホストの中の、2 つのゲストの間です"},
			[]string{"帰りの宛先（ゲートウェイ）が違い、別の道を通っている", "ブリッジか VLAN のつなぎ違い"}},
		saying{"The answer left %[1]s, but did not reach %[2]s", []string{"The way out works and the far end answered", "It stopped on this host, between the two guests"},
			[]string{"The answer goes another way, because the gateway of the answering guest is a different one", "Wrong bridge or VLAN"}},
	},
}

func guestName(ja bool, id int, nic string) string {
	switch {
	case ja && nic == "":
		return fmt.Sprintf("ゲスト %d ", id)
	case ja:
		return fmt.Sprintf("ゲスト %d（%s）", id, nic)
	case nic == "":
		return fmt.Sprintf("guest %d", id)
	}
	return fmt.Sprintf("guest %d (%s)", id, nic)
}

// explain は、1 件について、見えたこと・言えること・残る原因を文にする。
func explain(x schema.Problem, f *schema.Firewall, ja bool) (seen string, proves, possible []string) {
	k := x.Kind
	if k == "refused" && x.At == 0 {
		k = "refused_outside"
	}
	s, ok := says[k]
	if !ok {
		return "", nil, nil
	}
	l, t := s.en, func(_, e string) string { return e }
	if ja {
		l, t = s.ja, func(j, _ string) string { return j }
	}
	seen = strings.TrimSpace(strings.NewReplacer("%[1]s", guestName(ja, x.At, x.NIC), "%[2]s", guestName(ja, x.To, "")).Replace(l.seen))
	proves, possible = slices.Clone(l.proves), slices.Clone(l.possible)
	// forward のルールは、NIC のチェックが外れていても効く（MSL Setup のテナントの分離も、これ）
	fwd := f != nil && f.Enable && f.Host && f.NFTables
	certain := false // ホストの経路や転送の設定に、はっきりした原因がある
	switch x.Kind {
	case "not_delivered", "reply_lost", "left_no_reply": // At を出た後は、PVE の FW を通る
		switch on, known := filtered(f, x.At, x.NIC, x.To); {
		case !known:
			possible = append(possible, t("PVE の FW（設定を読めなかったので、効いているか分からない）", "The PVE firewall (its settings could not be read, so it may or may not be active)"))
		case on:
			possible = append([]string{t("この間で効いている、PVE の FW のルールかポリシー", "A rule or policy of the PVE firewall, which is active on this stretch")}, possible...)
		case fwd:
		default:
			proves = append(proves, t("PVE の FW は、この間では効いていないので、原因ではありません", "The PVE firewall is not active on this stretch, so it is not the cause"))
		}
	}
	if b := x.Between; b != nil {
		key := "net.ipv4.ip_forward"
		if b.IPv6 {
			key = "net.ipv6.conf.all.forwarding"
		}
		certain = !b.Forwarding || b.Sure && (b.Route == nil || b.Route.Kind != "")
		s := t("2 つのゲストは別々のネットワークにいるので、間にルーターが要ります。このホストがルーターなら: ", "The two guests are on different networks, so a router must pass this on. If this host is that router: ")
		switch {
		case !b.Forwarding:
			s += t("ホストの転送が無効です（"+key+"=0 で、ゲスト側の NIC でも無効）。これが原因です", "forwarding is OFF on the host ("+key+"=0, and it is off on the interface towards the guest too), and that is the cause")
		case b.Route != nil && b.Route.Kind != "" && b.Sure:
			s += fmt.Sprintf(t("ホストに、捨てる経路があります（%s %s）。これが原因です", "the host has a route that drops it (%s %s), and that is the cause"), b.Route.Kind, b.Route.To)
		case b.Route == nil && b.Sure:
			s += t("ホストに、宛先への経路がありません", "the host has no route to the destination")
		default:
			s += t("転送は有効です。ホストの経路（network の host_routing）、rp_filter、ホストに自分で入れた nftables / iptables のルールを確かめてください", "forwarding is on. Check its routes (host_routing in network), rp_filter, and nftables/iptables rules added by hand")
		}
		possible = append([]string{s}, possible...)
	}
	if x.Kind == "not_delivered" || x.Kind == "reply_lost" || x.Kind == "left_no_reply" {
		if fwd {
			s := t("PVE の FW の forward のルール（データセンターかホストの段、または VNet の段）。NIC の「ファイアウォール」のチェックが外れていても効きます", "A forward rule of the PVE firewall (datacenter, host or VNet level). It works even if the firewall checkbox of the NIC is off")
			if !ja {
				s += fmt.Sprintf(". To see only the rules that apply, call the firewall tool with from=%s to=%s port=%d", x.Client, x.Dst, x.Port)
			}
			if certain {
				possible = append(possible, s)
			} else {
				possible = append([]string{s}, possible...)
			}
		}
	}
	if len(x.Tenants) > 1 {
		possible = append([]string{fmt.Sprintf(t("わざと止めている可能性: %s と %s は、名前から見て MSL Setup の別々のテナントです。MSL Setup はテナントを意識的に分離し、間の通信を止めます。そのとおりなら故障ではありません。つなぐ前に、この 2 つをつなぐ予定があるのかを確かめてください",
			"Probably on purpose: %s and %s are named like two tenants of MSL Setup, which deliberately isolates tenants and blocks traffic between them. If so, nothing is broken. Tell the user this first, and ask if these two are meant to connect before you suggest a way to connect them"), x.Tenants[0], strings.Join(x.Tenants[1:], ", "))}, possible...)
	}
	if x.Dropped > 0 {
		possible = append([]string{fmt.Sprintf(t("処理が追いついていない: この間に、そこへ渡す直前で %d パケットが捨てられています。まずこれを疑ってください（tcpdump では見えません）",
			"Overload: %d packets were lost just before it during the attempts. Suspect this first (tcpdump cannot show it)"), x.Dropped)}, possible...)
	}
	return seen, proves, possible
}

// Explain は、画面やプログラム（AI など）向けの答えに、説明の文を入れる。
func Explain(d *schema.Diagnosis, ja bool) {
	for i := range d.Problems {
		x := &d.Problems[i]
		x.Seen, x.Proves, x.Possible = explain(*x, d.Firewall, ja)
	}
}

// Shorten は、前に出たものと同じ説明を省く。AI のアプリは、長い答えを途中で切ることがあるため。
func Shorten(d *schema.Diagnosis) {
	for i := range d.Problems {
		x := &d.Problems[i]
		for j, y := range d.Problems[:i] {
			if y.Same == 0 && x.Seen == y.Seen && slices.Equal(x.Proves, y.Proves) && slices.Equal(x.Possible, y.Possible) {
				x.Seen, x.Proves, x.Possible, x.Same = "", nil, nil, j+1
				break
			}
		}
	}
}

// Text は、端末で読む形にする。出すのは番号と IP だけで、相手が決められる文字列は入れない。
func Text(d schema.Diagnosis, ja bool, now time.Time) string {
	t := func(j, e string) string {
		if ja {
			return j
		}
		return e
	}
	guest := func(id int, nic string) string { return guestName(ja, id, nic) }
	var b strings.Builder
	p := func(f string, a ...any) { fmt.Fprintf(&b, f+"\n", a...) }
	if !d.Collector {
		p("%s", t("通信の集計が動いていません。bridgedeck status で確かめてください", "The collector is not running. Check with: bridgedeck status"))
		return b.String()
	}
	if len(d.Problems) == 0 {
		p("%s", t("つながらなかった TCP の接続は、見つかっていません", "No failed TCP connections found"))
	} else {
		p(t("つながらなかった TCP の接続: %d 件（新しい順）", "Failed TCP connections: %d (newest first)"), len(d.Problems))
	}
	for i, x := range d.Problems {
		who := x.Client
		if x.From != 0 {
			who = fmt.Sprintf(t("ゲスト %d %s", "guest %d %s"), x.From, x.Client)
		}
		ago := max(0, int(now.Unix()-x.Last))
		p("")
		p(t("%d. %s → %s（%d 回、最後は %d 秒前）", "%d. %s -> %s (%d tries, last %d s ago)"), i+1, who, net.JoinHostPort(x.Dst, strconv.Itoa(int(x.Port))), x.Tries, ago)
		seen, proves, possible := explain(x, d.Firewall, ja)
		if seen == "" {
			continue
		}
		p("   %s: %s  [%s]", t("見えたこと", "seen"), seen, x.Kind)
		for _, w := range proves {
			p("   %s: %s", t("言えること", "proves"), w)
		}
		for n, w := range possible {
			p("   %s %d: %s", t("残る原因", "possible"), n+1, w)
		}
		if len(x.Path) > 0 {
			var l []string
			for _, h := range x.Path {
				l = append(l, fmt.Sprintf("%d %s %s [%s > %s]", h.VMID, h.NIC, h.Dir, h.Src, h.Dst))
			}
			p("   %s: %s", t("通った所", "path"), strings.Join(l, " -> "))
		}
		if x.ICMP != nil {
			p(t("   ICMP: %s が、type %d code %d を返しています", "   ICMP: %s sent type %d code %d"), x.ICMP.From, x.ICMP.Type, x.ICMP.Code)
		}
		if x.Partial {
			p("   %s", t("通信が多く、途中の 1 か所を見落とした可能性があります", "There was a lot of traffic. A hop may have been missed"))
		}
	}
	if len(d.Drops) > 0 {
		p("")
		p("%s", t("直近 1 分に、渡す直前で捨てられたパケット:", "Packets lost just before a guest in the last minute:"))
		for _, x := range d.Drops {
			p("   %s: queue %d, qdisc %d", guest(x.VMID, x.NIC), x.Queue, x.Qdisc)
		}
	}
	if len(d.Recovered) > 0 {
		p("")
		p("%s", t("失敗していたが、いまはつながるもの:", "Failed before, but working now:"))
		for _, x := range d.Recovered {
			p(t("   %s → %s（%d 秒前から）", "   %s -> %s (since %d s ago)"), x.Client, net.JoinHostPort(x.Dst, strconv.Itoa(int(x.Port))), x.Ago)
		}
	}
	if n := Deaf(d.Silent); n > 0 {
		p("")
		p("%s", t("ゲートウェイが ARP に返事をしていません。ゲストは、外に何も送れません（SYN も出ないので、上の一覧には出ません）:", "The gateway does not answer ARP. The guest cannot send anything beyond its own network (not even a SYN, so nothing about it is listed above):"))
		for _, x := range d.Silent {
			if x.Gateway {
				p(t("   %s: %s を聞いているが、返事がない", "   %s: asks for %s, no answer"), strings.TrimSpace(guest(x.VMID, x.NIC)), x.IP)
			}
		}
		p("   %s", t("確かめること: ゲートウェイの機器が動いているか、ゲストに設定した IP が正しいか、ゲストのつなぎ先と VLAN が正しいか", "Check: is the gateway running, is the address set in the guest right, and are the bridge and VLAN of the guest right"))
	}
	if len(d.MTU) > 0 {
		p("")
		p("%s", t("MTU のずれ（つながるのに、データの大きさなどによって固まるもと）:", "MTU mismatches (connections open, but some transfers hang):"))
		for _, x := range d.MTU {
			p(t("   %s: ゲストの中は %d、つなぎ先の %s は %d。ゲストの中の MTU を %d にしてください", "   %s: %d inside the guest, but %s carries only %d. Set the MTU inside the guest to %d"), strings.TrimSpace(guest(x.VMID, x.NIC)), x.GuestMTU, x.Bridge, x.BridgeMTU, x.BridgeMTU)
		}
	}
	if f := d.Firewall; f != nil {
		on := func(b bool) string {
			if b {
				return t("有効", "on")
			}
			return t("無効", "off")
		}
		p("")
		p(t("PVE の FW（設定）: %s", "PVE firewall (settings): %s"), on(f.Enable))
		if !f.Enable {
			p("   %s", t("データセンターの段が無効なので、ホストやゲストの設定にかかわらず、何も止めません", "It is off for the datacenter, so it stops nothing, whatever the host and guests are set to"))
		} else {
			fw := t("（iptables 版なので使われない）", " (not used by the iptables version)")
			if f.ForwardOn {
				fw = ""
			}
			p(t("   データセンター: in %s、out %s、forward %s%s。ルール %d", "   datacenter: in %s, out %s, forward %s%s; %d rules"), f.PolicyIn, f.PolicyOut, f.Forward, fw, f.Rules)
			p(t("   ホスト: %s。ルール %d", "   host: %s; %d rules"), on(f.Host), f.HostRules)
		}
		for _, g := range f.Guests {
			if !f.Enable && !g.Enable {
				continue // 何も設定していないゲストは並べない
			}
			w := strings.Join(g.Active, ", ")
			if w == "" {
				w = t("なし", "none")
			}
			p(t("   ゲスト %d: %s、in %s、out %s。ルール %d。効いている NIC: %s", "   guest %d: %s, in %s, out %s; %d rules; active on: %s"), g.VMID, on(g.Enable), g.PolicyIn, g.PolicyOut, g.Rules, w)
		}
	}
	p("")
	p(t("見ていた時間: %d 秒。TCP だけです。問題が出ていなくても、正常とは限りません", "Watched for %d s, TCP only. No problem listed does not prove that all is well"), d.Seconds)
	p("%s", t("数え方と読み方: bridgedeck explain", "How this is counted and how to read it: bridgedeck explain"))
	return b.String()
}

// Deaf は、ゲートウェイが ARP に答えない NIC の数。
func Deaf(l []schema.Unanswered) (n int) {
	for _, x := range l {
		if x.Gateway {
			n++
		}
	}
	return n
}

// filtered は、ゲスト at の NIC から出て、ゲスト to に入るまでに、PVE の FW が効く NIC があるか。
// to のどの NIC に入るはずだったかは分からないので、1 枚でも効いていれば true にする。
func filtered(f *schema.Firewall, at int, nic string, to int) (on, known bool) {
	if f == nil {
		return false, false
	}
	var a, b bool
	for _, g := range f.Guests {
		if g.VMID == at {
			a = true
			on = on || slices.Contains(g.Active, nic)
		}
		if to != 0 && g.VMID == to {
			b = true
			on = on || len(g.Active) > 0
		}
	}
	return on, on || a && (b || to == 0) // to が 0 なら、このホストの外へ出る
}

// Ask は、画面から AI に貼り付けるための文。Bridgedeck を知らない AI でも、これだけで続けられるようにする。
// ゲストの名前など、だれかが決めた文字列は入れない（AI への指示が紛れ込まないように）。
func Ask(d schema.Diagnosis, n schema.Network, fix Fix, ja bool, now time.Time) string {
	t := func(j, e string) string {
		if ja {
			return j
		}
		return e
	}
	var b strings.Builder
	p := func(f string, a ...any) { fmt.Fprintf(&b, f+"\n", a...) }
	p("%s", t("Proxmox VE のホストで動く Bridgedeck（通信を見るツール）の診断結果です。", "This is the result of Bridgedeck, a network viewer that runs on a Proxmox VE host.")+fix.request(ja))
	p("%s", t(`
前提:
- パケットは、ホスト側のゲストの NIC（tap / veth）で数えています。「out」はゲストが出したもので PVE の FW の手前、「in」はゲストに入る直前で PVE の FW の後です。ゲストの中の FW や経路は見えません
- 出るのは、失敗した TCP の接続だけです。名前解決（DNS）の失敗、UDP、ping、つながるが遅い通信は出ません
- ゲストが処理しきれずに捨てた分は、ホストの tcpdump には「渡った」と見えます`, `
Background:
- Packets are counted on the host side of each guest NIC (tap / veth). "out" was sent by the guest, before the PVE firewall. "in" is about to enter the guest, after the PVE firewall. Firewalls and routes inside guests are not visible
- Only failed TCP connections are listed. Failed name lookups (DNS), UDP, ping and slow connections are not
- Packets that a guest was too slow to take look delivered in tcpdump on the host`))
	p("\n## %s\n", t("診断", "Diagnosis"))
	b.WriteString(Text(d, ja, now))
	p("\n## %s\n", t("ゲストの NIC", "Guest NICs"))
	kind := map[string]schema.Bridge{}
	for _, x := range n.Bridges {
		kind[x.Name] = x
	}
	for _, x := range n.NICs {
		w := kind[x.Bridge]
		l := []string{fmt.Sprintf("%d %s (%s)", x.VMID, x.NIC, x.Host), t("つなぎ先 ", "on ") + x.Bridge}
		if len(x.IPs) > 0 {
			l = append(l, strings.Join(x.IPs, " "))
		}
		if w.ZoneType != "" {
			l = append(l, "SDN "+w.ZoneType)
		}
		if w.Type == "open-vswitch" {
			l = append(l, "Open vSwitch")
		}
		if w.MTU > 0 && w.MTU != 1500 {
			l = append(l, fmt.Sprintf("MTU %d", w.MTU))
		}
		if w.Type == "linux-bridge" && len(w.Uplinks) == 0 && !w.VXLAN {
			l = append(l, t("物理ポートなし", "no physical port"))
		}
		p("- %s", strings.Join(l, ", "))
	}
	if r := n.Routing; r != nil {
		on := map[bool]string{true: t("有効", "on"), false: t("無効", "off")}
		p("\n## %s\n", t("PVE ホストの経路", "Routes of the PVE host"))
		p(t("転送: IPv4 %s、IPv6 %s（ルーターの VM に任せる構成では、無効がふつうです）", "Forwarding: IPv4 %s, IPv6 %s (off is normal if a router VM does it)"), on[r.Forward4], on[r.Forward6])
		if len(r.On4) > 0 {
			p(t("ただし IPv4 は、次の NIC では有効です: %s", "But for IPv4 it is on for these interfaces: %s"), strings.Join(r.On4, ", "))
		}
		for i, x := range r.Routes {
			if i == 40 {
				p(t("- ほかに %d 件", "- and %d more"), len(r.Routes)-i+r.Omitted)
				break
			}
			l := x.To
			for _, y := range []string{x.Kind, x.Via, x.Dev} {
				if y != "" {
					l += " " + y
				}
			}
			if x.Table != 254 {
				l += fmt.Sprintf(" table %d", x.Table)
			}
			p("- %s", l)
		}
	}
	return b.String()
}

// Fix は、画面の操作まで AI に頼むときの条件。URL が空なら、調べて教えてもらうだけにする。
type Fix struct {
	URL  string // AI が操作してよい、ただ 1 つの画面
	Free bool   // 変更のたびの確認を省く（試験用の環境）
}

var goodURL = regexp.MustCompile(`^https?://[A-Za-z0-9.\-]+(:[0-9]{1,5})?/?$`)

// GoodURL は、依頼の文に入れてよい形か。文を紛れ込ませないため、ホスト名とポートだけにする。
func GoodURL(s string) bool { return len(s) <= 200 && goodURL.MatchString(s) }

func (f Fix) request(ja bool) string {
	if f.URL == "" {
		if ja {
			return `原因と、直す手順を教えてください。

お願い:
- 「言えること」は確かめ済みです。調べ直さなくて大丈夫です。「残る原因」を、上から考えてください
- 直す順番に、1 回に 1〜2 個ずつ、画面の場所かコマンドを具体的に書いてください。設定を変える前に、確かめる方法を先に書いてください
- 故障は 1 つとは限りません。1 つ直した後の結果を伝えるので、直るまで続けてください
- 推測は、推測だと分かるように書いてください
- Bridgedeck の道具（diagnose）を使えるなら、下の結果より新しいので、そちらで調べてください。直した後の確認にも使ってください`
		}
		return ` Tell me the cause and how to fix it.

Please:
- Treat "proves" as already verified. Do not ask me to test it again. Work through "possible" from the top
- Give one or two steps at a time, in the order to fix them, with the exact menu or command. Before changing a setting, first tell me how to check it
- There may be more than one fault. I will tell you the result of each step, so continue until everything works
- Say so when you are guessing
- If you have the Bridgedeck tool "diagnose", use it: it is newer than the result below. Use it to check each fix, too`
	}
	ask := "設定を変える前に、何をどう変えるかと、その影響を示して、私の了承を待ってください"
	if f.Free {
		ask = "試験用の環境なので、つながらない原因を直す変更は、1 つずつ確認しなくて構いません。ただし、守りを弱める変更（保護の機能を切る、許可を広げるなど）は、影響を説明して先に聞いてください"
	}
	if ja {
		return `原因を調べて、直すところまでお願いします。

進め方:
- 直すときは、ブラウザで管理画面 ` + f.URL + ` を操作してください。私がログイン済みです。ログインが切れていたら、止めて私に伝えてください。パスワードは渡しません
- ` + ask + `
- 故障は 1 つとは限りません。1 つ直すたびに、何をどう変えたかを 1 行で書き、効果を確かめてから次に進んでください
- 効果は、Bridgedeck の道具 diagnose（wait_seconds は 30）で確かめてください。recovered に出れば、直った証拠です。道具がなければ、Bridgedeck の画面の「直ったか確かめる」の結果を私に聞いてください
- 「言えること」は確かめ済みです。「残る原因」を、上から考えてください。推測は、推測だと分かるように書いてください
- 遅いなど、Bridgedeck で見えないものは、私に測り方を伝えてください

守ってほしいこと:
- 操作してよい画面は ` + f.URL + ` だけです。SSH、Proxmox VE の管理画面、ほかのサイトは使わないでください
- インターフェースの割り当て、機器の IP アドレス、DHCP、ユーザー、証明書、ファームウェア、初期化、再起動、設定の復元には触らないでください。要ると思ったら、私に伝えてください
- ルールや経路は、削除せずに無効にしてください。変える前の値を書き残してください`
	}
	ask = "Before you change a setting, tell me what you will change and what it affects, and wait for my approval"
	if f.Free {
		ask = "This is a test environment. You need not ask before each change that fixes a failed connection. But before any change that weakens protection (turning off a protection, allowing more), explain the effect and ask me first"
	}
	return ` Find the causes and fix them.

How to work:
- To fix things, use the admin page ` + f.URL + ` in the browser. I am already logged in. If the login has expired, stop and tell me. I will not give you the password
- ` + ask + `
- There may be more than one fault. After each fix, write one line on what you changed, and check the effect before going on
- Check the effect with the Bridgedeck tool "diagnose" (wait_seconds 30). "recovered" is the proof that a fix worked. Without the tool, ask me for the result of "Did it work?" on the Bridgedeck page
- Treat "proves" as already verified. Work through "possible" from the top. Say so when you are guessing
- For what Bridgedeck cannot see, such as slow connections, tell me how to measure it

Limits:
- You may use only the page ` + f.URL + `. Do not use SSH, the Proxmox VE interface or other sites
- Do not touch interface assignments, IP addresses of the device, DHCP, users, certificates, firmware, factory reset, reboot or restoring a configuration. If you think one is needed, tell me
- Disable rules and routes instead of deleting them, and write down the old values`
}
