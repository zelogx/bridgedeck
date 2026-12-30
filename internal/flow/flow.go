// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

// Package flow は、eBPF の集計を NIC に取り付け、前回からの増分を読み出す。
package flow

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	_ "embed"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"

	"github.com/zelogx/bridgedeck/internal/nic"
	"github.com/zelogx/bridgedeck/internal/num"
	"github.com/zelogx/bridgedeck/internal/schema"
)

//go:embed flows.bpf.o
var flowsObject []byte

// 以下は bpf/ の構造体と同じ並び
type rawKey struct {
	Src, Dst     [16]byte
	Ifindex      uint32
	Sport, Dport [2]byte
	Proto, Dir   uint8
	Family, Pad  uint8
}
type rawVal struct {
	Bytes, Pkts           uint64
	SYN, SYNACK, RST, ISN uint32
	ZeroWin, FIN          uint32 // FIN は、eBPF の中だけで使う印
}
type macKey struct {
	Ifindex uint32
	MAC     [6]byte
	Pad     [2]byte
}
type addrKey struct {
	Ifindex uint32
	IP      [16]byte
	Family  uint8
	Pad     [3]byte
}
type nicKey struct{ Ifindex, Dir uint32 }
type nicVal struct{ Bytes, Pkts, Skbs, OtherBytes, OtherPkts uint64 }

// この回数続けて変化がなかったフローは、マップから消す
const idleRounds = 150

type seen struct {
	val  rawVal
	idle int
}

type attached struct {
	nic   nic.NIC
	links []link.Link
	dns   []link.Link // DNS の応答から名前を覚えている間だけ
}

type Collector struct {
	coll     *ebpf.Collection
	attached map[int]*attached
	known    map[int]nic.NIC // 外した NIC も含む。外す直前の通信を割り当てるため
	flows    map[rawKey]*seen
	nics     map[nicKey]nicVal
	dns      *dnsReader // nil ならオフ
}

func load(object []byte) (*ebpf.Collection, error) {
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(object))
	if err != nil {
		return nil, err
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		return nil, fmt.Errorf("loading eBPF: %w", err)
	}
	return coll, nil
}

// Check は、eBPF をすべて読み込めるかだけを確かめる（取り付けない）。検査にかかった命令の数を返す。
func Check() (map[string]uint32, error) {
	out := map[string]uint32{}
	for _, o := range [][]byte{flowsObject, dnsObject} {
		coll, err := load(o)
		if err != nil {
			return out, err
		}
		for name, p := range coll.Programs {
			if i, err := p.Info(); err == nil {
				n, _ := i.VerifiedInstructions()
				out[name] = n
			}
		}
		coll.Close()
	}
	return out, nil
}

func New() (*Collector, error) {
	coll, err := load(flowsObject)
	if err != nil {
		return nil, err
	}
	return &Collector{coll, map[int]*attached{}, map[int]nic.NIC{}, map[rawKey]*seen{}, map[nicKey]nicVal{}, nil}, nil
}

func (c *Collector) Close() {
	_ = c.SetDNS(false)
	for _, a := range c.attached {
		a.close()
	}
	c.coll.Close()
}

func (a *attached) close() {
	for _, l := range append(a.links, a.dns...) {
		_ = l.Close()
	}
}

// Sync は、取り付け先を want に合わせる。変化を log に渡す。
func (c *Collector) Sync(want []nic.NIC, log func(string, nic.NIC, error)) {
	now := map[int]nic.NIC{}
	for _, n := range want {
		now[n.Index] = n
	}
	for idx, a := range c.attached {
		n, ok := now[idx]
		if ok && n.Name == a.nic.Name {
			if n != a.nic { // つなぎ先だけが変わった
				a.nic, c.known[idx] = n, n
				log("update", n, nil)
			}
			continue
		}
		// 消えた、または名前が変わった
		a.close()
		delete(c.attached, idx)
		log("detach", a.nic, nil)
	}
	for idx, n := range now {
		if c.attached[idx] != nil {
			continue
		}
		a, err := c.attach(n)
		if err == nil {
			c.attached[idx], c.known[idx] = a, n
		}
		log("attach", n, err)
	}
}

// NICs は、取り付け中の NIC を返す。
func (c *Collector) NICs() []schema.NIC {
	out := []schema.NIC{}
	for _, a := range c.attached {
		out = append(out, schema.NIC{VMID: a.nic.VMID, NIC: a.nic.Net, Name: a.nic.Name, Kind: a.nic.Kind, Bridge: a.nic.Bridge, Firewall: a.nic.Firewall, Named: a.nic.Named})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// LearnMACs は、NIC の名前ごとに、ゲストの MAC を教わる（PVE の設定にあるもの）。
// 取り付けたときにブリッジが忘れていて、その後も黙っているゲストに届いたものを、ゲスト宛てと数えるため。
func (c *Collector) LearnMACs(macs map[string]string) {
	for idx, a := range c.attached {
		m, err := net.ParseMAC(macs[a.nic.Name])
		if err != nil || len(m) != 6 || m[0]&1 != 0 { // 個別の宛先だけ
			continue
		}
		_ = c.coll.Maps["bd_macs"].Put(macKey{Ifindex: num.U32(idx), MAC: [6]byte(m)}, uint8(1))
	}
}

func (c *Collector) attach(n nic.NIC) (*attached, error) {
	a := &attached{nic: n}
	// ゲストが何か送る前に届いた通信も、ゲスト宛てと分かるようにする。
	// 読めなくても、ゲストが送信した時点で eBPF が覚えるので続ける
	macs, _ := nic.LearnedMACs(n.Index)
	for _, m := range macs {
		_ = c.coll.Maps["bd_macs"].Put(macKey{Ifindex: num.U32(n.Index), MAC: m}, uint8(1))
	}
	var err error
	if a.links, err = link2(c.coll, n.Index, "bd_in", "bd_eg"); err != nil {
		return nil, err
	}
	if c.dns != nil {
		if a.dns, err = link2(c.dns.coll, n.Index, "bd_dns_in", "bd_dns_eg"); err != nil {
			a.close()
			return nil, err
		}
	}
	return a, nil
}

// link2 は、ingress と egress の両方に取り付ける。
// 先頭に付けるのは、後ろの処理（ブロックなど）が止める前に数えるため。
func link2(coll *ebpf.Collection, index int, in, eg string) ([]link.Link, error) {
	var out []link.Link
	for prog, at := range map[string]ebpf.AttachType{in: ebpf.AttachTCXIngress, eg: ebpf.AttachTCXEgress} {
		l, err := link.AttachTCX(link.TCXOptions{Interface: index, Program: coll.Programs[prog], Attach: at, Anchor: link.Head()})
		if err != nil {
			for _, l := range out {
				_ = l.Close()
			}
			return nil, err
		}
		out = append(out, l)
	}
	return out, nil
}

// Read は、前回からの増分を返す。limit を超えた分は、量の少ないものから others にまとめる。
func (c *Collector) Read(limit int) (schema.FlowsDelta, error) {
	cur := map[rawKey]rawVal{}
	var k rawKey
	var v rawVal
	it := c.coll.Maps["bd_flows"].Iterate()
	for it.Next(&k, &v) {
		cur[k] = v
	}
	// 走査中に LRU で消えると中断される。読めた分だけ使い、残りは次回に回す
	complete := true
	if err := it.Err(); errors.Is(err, ebpf.ErrIterationAborted) {
		complete = false
	} else if err != nil {
		return schema.FlowsDelta{}, err
	}

	var d schema.FlowsDelta
	deltas, idle := c.diff(cur, complete)
	for _, k := range idle {
		_ = c.coll.Maps["bd_flows"].Delete(k)
	}
	for k, v := range deltas {
		n, ok := c.known[int(k.Ifindex)]
		if !ok {
			d.Others.Bytes += v.Bytes
			d.Others.Pkts += v.Pkts
			continue
		}
		d.Flows = append(d.Flows, k.flow(n, v))
	}
	sort.Slice(d.Flows, func(i, j int) bool { return d.Flows[i].Bytes > d.Flows[j].Bytes })
	var cut []schema.Flow
	d.Flows, cut = keep(d.Flows, limit)
	for _, f := range cut {
		d.Others.Bytes += f.Bytes
		d.Others.Pkts += f.Pkts
	}
	d.Truncated = len(cut) > 0
	if d.Flows == nil {
		d.Flows = []schema.Flow{}
	}

	nics, err := c.readNICs()
	if err != nil {
		return d, err
	}
	for k, v := range nics {
		p := c.nics[k]
		if v.Bytes < p.Bytes {
			p = nicVal{}
		}
		d.Others.Bytes += v.OtherBytes - p.OtherBytes
		d.Others.Pkts += v.OtherPkts - p.OtherPkts
	}
	c.nics = nics
	return d, nil
}

// keep は、量の多い順に並んだ l を limit 件に絞る。接続の始まりと拒否は、量が少なくても
// 「つながらない」を調べるのに要るので、limit の半分まで余分に残す。
func keep(l []schema.Flow, limit int) (out, cut []schema.Flow) {
	if len(l) <= limit {
		return l, nil
	}
	out = l[:limit:limit]
	for _, f := range l[limit:] {
		if f.Flags.SYN+f.Flags.SYNACK+f.Flags.RST > 0 && len(out) < limit+limit/2 {
			out = append(out, f)
		} else {
			cut = append(cut, f)
		}
	}
	return out, cut
}

func (c *Collector) readNICs() (map[nicKey]nicVal, error) {
	out := map[nicKey]nicVal{}
	var k nicKey
	var v nicVal
	it := c.coll.Maps["bd_nics"].Iterate()
	for it.Next(&k, &v) {
		out[k] = v
	}
	return out, it.Err()
}

// diff は、前回の値との差と、消してよいフローを返す。
func (c *Collector) diff(cur map[rawKey]rawVal, complete bool) (map[rawKey]rawVal, []rawKey) {
	out := map[rawKey]rawVal{}
	var idle []rawKey
	for k, v := range cur {
		s := c.flows[k]
		if s == nil {
			s = &seen{}
			c.flows[k] = s
		} else if v.Bytes < s.val.Bytes { // 消えてから作り直された
			s.val = rawVal{}
		}
		if v == s.val {
			if s.idle++; s.idle >= idleRounds {
				idle = append(idle, k)
				delete(c.flows, k)
			}
			continue
		}
		p := s.val
		out[k] = rawVal{v.Bytes - p.Bytes, v.Pkts - p.Pkts, v.SYN - p.SYN, v.SYNACK - p.SYNACK, v.RST - p.RST, v.ISN, v.ZeroWin - p.ZeroWin, 0}
		s.val, s.idle = v, 0
	}
	if complete {
		for k := range c.flows {
			if _, ok := cur[k]; !ok {
				delete(c.flows, k)
			}
		}
	}
	return out, idle
}

var connKey = func() (k [32]byte) {
	_, _ = rand.Read(k[:]) // Go 1.24 からは失敗しない
	return
}()

func conn(isn uint32) string {
	if isn == 0 {
		return ""
	}
	h := sha256.Sum256(binary.BigEndian.AppendUint32(connKey[:], isn))
	return hex.EncodeToString(h[:8])
}

const maxNeighbors = 1024

// Neighbors は、ゲストが名乗った IP の全体を、古いものから返す。
func (c *Collector) Neighbors() ([]schema.Neighbor, error) {
	type item struct {
		n  schema.Neighbor
		at uint64
	}
	var all []item
	var k addrKey
	var at uint64
	it := c.coll.Maps["bd_addrs"].Iterate()
	for it.Next(&k, &at) {
		if a := c.attached[int(k.Ifindex)]; a != nil {
			all = append(all, item{schema.Neighbor{VMID: a.nic.VMID, NIC: a.nic.Net, IP: address(k.IP, k.Family)}, at})
		}
	}
	if err := it.Err(); err != nil && !errors.Is(err, ebpf.ErrIterationAborted) {
		return nil, err
	}
	sort.Slice(all, func(i, j int) bool { return all[i].at < all[j].at })
	if len(all) > maxNeighbors {
		all = all[len(all)-maxNeighbors:]
	}
	out := make([]schema.Neighbor, len(all))
	for i, a := range all {
		out[i] = a.n
	}
	return out, nil
}

func address(b [16]byte, family uint8) string {
	if family == 4 {
		return netip.AddrFrom4([4]byte(b[:4])).String()
	}
	return netip.AddrFrom16(b).String()
}

func (k rawKey) flow(n nic.NIC, v rawVal) schema.Flow {
	dir := "out"
	if k.Dir == 1 {
		dir = "in"
	}
	return schema.Flow{
		VMID: n.VMID, NIC: n.Net, Dir: dir, Proto: k.Proto,
		Src: address(k.Src, k.Family), Dst: address(k.Dst, k.Family), Conn: conn(v.ISN),
		Sport: binary.BigEndian.Uint16(k.Sport[:]), Dport: binary.BigEndian.Uint16(k.Dport[:]),
		Bytes: v.Bytes, Pkts: v.Pkts,
		Flags: schema.TCPFlags{SYN: v.SYN, SYNACK: v.SYNACK, RST: v.RST, ZeroWin: v.ZeroWin},
	}
}

// Total は、NIC ごとの累計（NIC のカウンタとの照合用）。
type Total struct {
	Ifindex, Dir          uint32
	Bytes, Pkts, Skbs     uint64
	OtherBytes, OtherPkts uint64
}

func (c *Collector) Totals() []Total {
	m, _ := c.readNICs()
	var out []Total
	for k, v := range m {
		out = append(out, Total{k.Ifindex, k.Dir, v.Bytes, v.Pkts, v.Skbs, v.OtherBytes, v.OtherPkts})
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Ifindex < out[j].Ifindex || out[i].Ifindex == out[j].Ifindex && out[i].Dir < out[j].Dir
	})
	return out
}
