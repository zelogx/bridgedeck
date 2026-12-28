// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

package auth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/zelogx/bridgedeck/internal/schema"
)

// PathQuery は、「この IP からこの IP への通信に、FW のどのルールが当てはまるか」という問い。
type PathQuery struct {
	From, To netip.Addr
	Port     uint16 // 0 なら、ポートは問わない
	Proto    string // tcp / udp
	NICs     []schema.NetworkNIC
	// Routed は、このホストがルーターとして中継するか。Known が false なら分からない
	Routed, Known bool
	Unseen        string
}

type fwRule struct {
	Type, Action, Source, Dest, Proto, Dport, Sport, Macro, Iface, Comment string
	Enable                                                                 flag
	Pos                                                                    int
}

type fwSet struct {
	level string // どこのルールか
	guest string // ゲストの段なら、その API のパス
	rules []fwRule
}

type match int

const (
	no match = iota
	maybe
	yes
)

func both(l ...match) match { return slices.Min(l) }

const maxShown = 20 // 1 つの段で見せるルールの数

// fwReader は、1 回の問いの間だけ、読んだものを覚える。
type fwReader struct {
	ctx  context.Context
	p    *PVE
	q    PathQuery
	seen map[string]json.RawMessage
}

func (f *fwReader) get(path string, v any) error {
	b, ok := f.seen[path]
	if !ok {
		if _, err := f.p.do(f.ctx, http.MethodGet, path, nil, &b); err != nil {
			b = nil
		}
		f.seen[path] = b
	}
	if b == nil {
		return errors.New("cannot read " + path)
	}
	return json.Unmarshal(b, v)
}

// FirewallPath は、問いに当てはまるルールだけを、効く順に返す。全部のルールは返さない（読む側に考えさせないため）。
// 順番は proxmox-firewall 9.2 の実装から: ホストの段の forward → データセンターの段の forward → 既定の動作。最初に当てはまったもので決まる。
func (p *PVE) FirewallPath(ctx context.Context, node string, q PathQuery) (*schema.FirewallPath, error) {
	f := &fwReader{ctx, p, q, map[string]json.RawMessage{}}
	base := "/nodes/" + url.PathEscape(node)
	out := &schema.FirewallPath{From: q.From.String(), To: q.To.String(), Port: q.Port, Proto: q.Proto, Unseen: q.Unseen, Stages: []schema.FirewallStage{}, Skipped: []string{},
		Note: "Settings read now, for a new connection. Replies to an accepted connection always pass. Traffic to or from the Proxmox VE host itself is not covered."}
	var dc, host fwOptions
	if err := f.get("/cluster/firewall/options", &dc); err != nil {
		return nil, err
	}
	if err := f.get(base+"/firewall/options", &host); err != nil {
		return nil, err
	}
	if !dc.Enable.or(false) {
		out.Verdict, out.By = "ACCEPT", "the firewall is off for the datacenter, so it stops nothing"
		return out, nil
	}
	from, to := owner(q.NICs, q.From), owner(q.NICs, q.To)
	skip := func(s string, a ...any) { out.Skipped = append(out.Skipped, fmt.Sprintf(s, a...)) }
	guest := func(n *schema.NetworkNIC, ip, dir string) {
		if n == nil {
			skip("%s: not a known guest on this host, so no guest rules apply here", ip)
			return
		}
		path := fmt.Sprintf("%s/%s/%d", base, map[bool]string{true: "qemu", false: "lxc"}[strings.HasPrefix(n.Host, "tap")], n.VMID)
		s := schema.FirewallStage{Where: fmt.Sprintf("guest %d %s, %s", n.VMID, n.NIC, dir), Hook: map[bool]string{true: dir}[host.NFTables.or(false)]}
		g, err := p.guestFirewall(ctx, path, true)
		set := fwSet{level: fmt.Sprintf("guest %d", n.VMID), guest: path}
		if err == nil {
			err = f.get(path+"/firewall/rules", &set.rules)
		}
		if err != nil {
			s.Result, s.Error = "unsure", "the settings of this guest could not be read"
			out.Stages = append(out.Stages, s)
			return
		}
		if !slices.Contains(g.Active, n.NIC) {
			skip("guest %d %s, %s: the firewall is off for this guest or this NIC", n.VMID, n.NIC, dir)
			return
		}
		f.walk(&s, dir, n.NIC, map[string]string{"in": g.PolicyIn, "out": g.PolicyOut}[dir], set)
		if s.Result == "REJECT" && dir == "in" && host.NFTables.or(false) { // PVE は、この向きの REJECT を drop として登録する（9.2 の実際のルールで確認）
			s.Result, s.Reason = "DROP", s.Reason+". It is set to REJECT, but for traffic into a guest the nftables version drops it silently"
		}
		out.Stages = append(out.Stages, s)
	}

	guest(from, out.From, "out")
	one := from != nil && to != nil && from.Bridge != "" && from.Bridge == to.Bridge
	switch {
	case !host.NFTables.or(false):
		skip("forward rules and VNet rules: this host uses the iptables version, which ignores them")
	case !host.Enable.or(true):
		skip("forward rules: the firewall is off for this host")
	default:
		if one {
			f.vnet(out, from.Bridge)
		}
		if !one && q.Known && !q.Routed {
			skip("forward rules of the host and the datacenter: this host does not route this traffic. If another node is the gateway, ask Bridgedeck there")
			break
		}
		s := schema.FirewallStage{Where: "this host, forward", Hook: "forward"}
		if one {
			s.Condition = "Both are on the same bridge. These rules see such traffic only if net.bridge.bridge-nf-call-iptables (or ip6tables) is 1 on the host"
		} else if !q.Known {
			s.Condition = "Applies only if this host routes the traffic. Bridgedeck cannot tell here"
		}
		node, cluster := fwSet{level: "host"}, fwSet{level: "datacenter"}
		if f.get(base+"/firewall/rules", &node.rules) != nil || f.get("/cluster/firewall/rules", &cluster.rules) != nil {
			s.Result, s.Error = "unsure", "the rules could not be read"
		} else {
			f.walk(&s, "forward", "", or(dc.Forward, "ACCEPT"), node, cluster)
		}
		out.Stages = append(out.Stages, s)
	}
	guest(to, out.To, "in")
	Decide(out)
	return out, nil
}

// Decide は、各段の結果から、全体の答えを決める。
func Decide(out *schema.FirewallPath) {
	if len(out.Stages) == 0 && out.Verdict != "" {
		return // データセンターが無効
	}
	out.Verdict, out.By = "ACCEPT", "no stage blocks it"
	if len(out.Stages) == 0 {
		out.By = "the firewall is not active anywhere on this path"
	}
	for _, s := range out.Stages {
		blocked := s.Result == "DROP" || s.Result == "REJECT"
		if blocked && s.Condition == "" { // 1 か所でも確かに止まれば、ほかが分からなくても結論は同じ
			out.Verdict, out.By = s.Result, s.Where+": "+s.Reason
			break
		}
		if (blocked || s.Result == "unsure") && out.Verdict == "ACCEPT" {
			out.Verdict, out.By = "unsure", s.Where+": depends on what is marked as maybe, or on its condition"
		}
	}
	if out.Verdict == "ACCEPT" && out.Unseen != "" {
		out.Verdict, out.By = "unsure", "nothing seen so far blocks it, but Bridgedeck does not know which guest has "+out.Unseen+" (it has not sent anything since Bridgedeck started, it is on another node, or nobody uses the address), so the rules of that guest are not included"
	}
}

func owner(l []schema.NetworkNIC, ip netip.Addr) *schema.NetworkNIC {
	for i, n := range l {
		if slices.ContainsFunc(n.IPs, func(s string) bool { a, err := netip.ParseAddr(s); return err == nil && a.Unmap() == ip }) {
			return &l[i]
		}
	}
	return nil
}

// vnet は、同じ VNet の中の通信にかかる、VNet の段。
func (f *fwReader) vnet(out *schema.FirewallPath, name string) {
	var all []struct{ VNet string }
	if f.get("/cluster/sdn/vnets", &all) == nil && !slices.ContainsFunc(all, func(v struct{ VNet string }) bool { return v.VNet == name }) {
		return // ただのブリッジ
	}
	path := "/cluster/sdn/vnets/" + url.PathEscape(name) + "/firewall"
	var o fwOptions
	s, set := schema.FirewallStage{Where: "VNet " + name + ", forward", Hook: "vnet"}, fwSet{level: "VNet " + name}
	if f.get(path+"/options", &o) != nil {
		s.Result, s.Error = "unsure", "the settings of this VNet could not be read"
	} else if !o.Enable.or(false) {
		out.Skipped = append(out.Skipped, "VNet "+name+": the firewall is off for this VNet")
		return
	} else if f.get(path+"/rules", &set.rules) != nil {
		s.Result, s.Error = "unsure", "the rules could not be read"
	} else {
		f.walk(&s, "forward", "", or(o.Forward, "ACCEPT"), set)
	}
	out.Stages = append(out.Stages, s)
}

// walk は、ルールを上から見て、確かに当てはまるものに当たったところで止める。
func (f *fwReader) walk(s *schema.FirewallStage, dir, nic, policy string, sets ...fwSet) {
	open := map[string]bool{} // 「当てはまるかもしれない」ルールの動作
	finish := func(action, why string) {
		s.Result, s.Reason = action, why
		for a := range open {
			if a != action {
				s.Result, s.Reason = "unsure", ""
			}
		}
	}
	try := func(set fwSet, level, group, iface string, pos int, r fwRule) bool {
		if !r.Enable.on || r.Type != dir {
			return false
		}
		m := f.match(set, r)
		for _, i := range []string{r.Iface, iface} {
			if i != "" && nic == "" {
				m = both(m, maybe)
			} else if i != "" && i != nic {
				m = no
			}
		}
		if m == no {
			s.Others++
			return false
		}
		if len(s.Rules) < maxShown {
			s.Rules = append(s.Rules, schema.FirewallRule{Level: level, Pos: pos, Group: group, Action: r.Action, Source: r.Source, Dest: r.Dest, Proto: r.Proto, Dport: r.Dport, Macro: r.Macro,
				Match: map[match]string{yes: "yes", maybe: "maybe"}[m], MSL: strings.HasPrefix(r.Comment, "MSLSetup ")})
		} else {
			s.More++
		}
		if m == maybe {
			open[r.Action] = true
			return false
		}
		finish(r.Action, fmt.Sprintf("%s rule %d", level, pos))
		return true
	}
	for _, set := range sets {
		for _, r := range set.rules {
			if r.Type != "group" {
				if try(set, set.level, "", "", r.Pos, r) {
					return
				}
				continue
			}
			if !r.Enable.on {
				continue
			}
			var l []fwRule
			if f.get("/cluster/firewall/groups/"+url.PathEscape(r.Action), &l) != nil {
				s.Error = "the security group " + r.Action + " could not be read"
				open["unread"] = true
				continue
			}
			for _, x := range l {
				if try(set, set.level, r.Action, r.Iface, r.Pos, x) {
					return
				}
			}
		}
	}
	s.Default = policy
	finish(policy, "no rule matches for sure, so the default applies")
}

func (f *fwReader) match(set fwSet, r fwRule) match {
	m := both(f.addr(set, r.Source, f.q.From), f.addr(set, r.Dest, f.q.To))
	if r.Sport != "" {
		m = both(m, maybe)
	}
	if r.Macro != "" {
		return both(m, f.macro(r.Macro))
	}
	if r.Proto != "" && !strings.EqualFold(r.Proto, f.q.Proto) {
		if !slices.Contains([]string{"tcp", "udp", "icmp", "icmpv6", "ipv6-icmp"}, strings.ToLower(r.Proto)) {
			return both(m, maybe) // 番号や、まれな名前
		}
		return no
	}
	return both(m, f.port(r.Dport))
}

func (f *fwReader) port(s string) match {
	if s == "" {
		return yes
	}
	if f.q.Port == 0 {
		return maybe
	}
	out := no
	for x := range strings.SplitSeq(s, ",") {
		a, b, ok := strings.Cut(strings.TrimSpace(x), ":")
		if !ok {
			b = a
		}
		lo, e1 := strconv.Atoi(a)
		hi, e2 := strconv.Atoi(b)
		switch {
		case e1 != nil || e2 != nil:
			out = max(out, maybe) // 名前で書いてある
		case lo <= int(f.q.Port) && int(f.q.Port) <= hi:
			return yes
		}
	}
	return out
}

// よく使うものだけ。ほかは「かもしれない」にする
var macros = map[string]string{"SSH": "tcp 22", "HTTP": "tcp 80", "HTTPS": "tcp 443", "Web": "tcp 80,443", "DNS": "tcp udp 53", "Ping": "icmp "}

func (f *fwReader) macro(name string) match {
	def, ok := macros[name]
	if !ok {
		return maybe
	}
	i := strings.LastIndex(def, " ")
	if !slices.Contains(strings.Fields(def[:i]), f.q.Proto) {
		return no
	}
	return f.port(def[i+1:])
}

// addr は、送信元・宛先の欄に ip が入るか。空なら、すべて。
func (f *fwReader) addr(set fwSet, s string, ip netip.Addr) match {
	if s == "" {
		return yes
	}
	out := no
	for x := range strings.SplitSeq(s, ",") {
		x = strings.TrimSpace(x)
		if name, ok := strings.CutPrefix(x, "+"); ok {
			out = max(out, f.ipset(set, name, ip))
		} else {
			out = max(out, f.one(set, x, ip))
		}
	}
	return out
}

func inside(cidr string, ip netip.Addr) (in, ok bool) {
	if a, b, r := strings.Cut(cidr, "-"); r {
		lo, e1 := netip.ParseAddr(a)
		hi, e2 := netip.ParseAddr(b)
		return e1 == nil && e2 == nil && lo.BitLen() == ip.BitLen() && lo.Compare(ip) <= 0 && ip.Compare(hi) <= 0, e1 == nil && e2 == nil
	}
	if a, err := netip.ParseAddr(cidr); err == nil {
		return a.Unmap() == ip, true
	}
	p, err := netip.ParsePrefix(cidr)
	return err == nil && p.Contains(ip), err == nil
}

func sure(b bool) match {
	if b {
		return yes
	}
	return no
}

// one は、アドレスそのものか、エイリアス（dc/名前、guest/名前、名前）。
func (f *fwReader) one(set fwSet, s string, ip netip.Addr) match {
	if in, ok := inside(s, ip); ok {
		return sure(in)
	}
	for _, path := range scopes(set, &s) {
		var l []struct{ Name, CIDR string }
		if f.get(path+"/firewall/aliases", &l) != nil {
			return maybe
		}
		for _, a := range l {
			if strings.EqualFold(a.Name, s) {
				if in, ok := inside(a.CIDR, ip); ok {
					return sure(in)
				}
			}
		}
	}
	return maybe
}

// scopes は、名前を探す場所。頭の dc/ や guest/ は、name から外す。
func scopes(set fwSet, name *string) []string {
	if n, ok := strings.CutPrefix(*name, "dc/"); ok {
		*name = n
		return []string{"/cluster"}
	}
	if n, ok := strings.CutPrefix(*name, "guest/"); ok {
		*name = n
		return slices.DeleteFunc([]string{set.guest}, func(s string) bool { return s == "" })
	}
	if set.guest != "" {
		return []string{set.guest, "/cluster"}
	}
	return []string{"/cluster"}
}

func (f *fwReader) ipset(set fwSet, name string, ip netip.Addr) match {
	if n, ok := strings.CutPrefix(name, "sdn/"); ok {
		return f.sdn(n, ip)
	}
	for _, path := range scopes(set, &name) {
		var names []struct{ Name string }
		if f.get(path+"/firewall/ipset", &names) != nil {
			return maybe
		}
		if !slices.ContainsFunc(names, func(x struct{ Name string }) bool { return strings.EqualFold(x.Name, name) }) {
			continue
		}
		var l []struct {
			CIDR    string
			NoMatch flag
		}
		if f.get(path+"/firewall/ipset/"+url.PathEscape(name), &l) != nil {
			return maybe
		}
		out, unclear := no, false
		for _, e := range l {
			m := f.one(set, e.CIDR, ip)
			switch {
			case !e.NoMatch.on:
				out = max(out, m)
			case m == yes:
				return no // 除外の印は、ほかより先に効く
			case m == maybe:
				unclear = true
			}
		}
		if unclear {
			out = both(out, maybe)
		}
		return out
	}
	return maybe // management など、PVE が自分で作るもの
}

// sdn は、PVE が VNet ごとに作る IPSet（vnetpj01-all など）。
func (f *fwReader) sdn(name string, ip netip.Addr) match {
	for _, kind := range []string{"-no-gateway", "-gateway", "-all"} {
		vnet, ok := strings.CutSuffix(name, kind)
		if !ok {
			continue
		}
		var l []struct{ CIDR, Gateway string }
		if f.get("/cluster/sdn/vnets/"+url.PathEscape(vnet)+"/subnets", &l) != nil {
			return maybe
		}
		for _, s := range l {
			in, ok := inside(s.CIDR, ip)
			if !ok {
				return maybe
			}
			gw, _ := inside(s.Gateway, ip)
			if kind == "-all" && in || kind == "-gateway" && gw || kind == "-no-gateway" && in && !gw {
				return yes
			}
		}
		return no
	}
	return maybe
}
