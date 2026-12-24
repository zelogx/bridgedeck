// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

package flow

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"net/netip"
	"sort"

	"github.com/cilium/ebpf"

	"github.com/zelogx/bridgedeck/internal/schema"
)

type synKey struct{ Src [16]byte }
type synVal struct {
	Dst                              [16]byte
	Ifindex                          uint32
	Seq                              [4]byte
	Sport, Dport, Win, ID, Len, Frag [2]byte
	Family, TTL, TOS, OptLen         uint8
	Opts                             [40]byte
}
type arpVal struct {
	IP  [4]byte
	Pad uint32
	At  uint64
}

func (v synVal) schema(k synKey) schema.SYN {
	u := func(b [2]byte) uint16 { return binary.BigEndian.Uint16(b[:]) }
	return schema.SYN{
		Src: address(k.Src, v.Family), Dst: address(v.Dst, v.Family), Seq: binary.BigEndian.Uint32(v.Seq[:]),
		Packet: schema.Packet{
			Sport: u(v.Sport), Dport: u(v.Dport), Win: u(v.Win), ID: u(v.ID), Len: u(v.Len), DF: u(v.Frag)&0x4000 != 0,
			V6: v.Family == 6, TTL: v.TTL, TOS: v.TOS, Opts: hex.EncodeToString(v.Opts[:min(int(v.OptLen), len(v.Opts))]),
		},
	}
}

// SYNs は、前回から届いた SYN の特徴（送信元ごとに 1 つ）を返し、表を空にする。
func (c *Collector) SYNs() ([]schema.SYN, error) {
	m := c.coll.Maps["bd_syns"]
	var keys []synKey
	out := []schema.SYN{}
	var k synKey
	var v synVal
	it := m.Iterate()
	for it.Next(&k, &v) {
		keys, out = append(keys, k), append(out, v.schema(k))
	}
	err := it.Err()
	for _, k := range keys {
		_ = m.Delete(k)
	}
	if errors.Is(err, ebpf.ErrIterationAborted) { // 残りは次回
		err = nil
	}
	return out, err
}

// Gateways は、ゲストが外部との通信に使っている隣のルーターの IPv4 を、ブリッジごとに返す（新しい順）。
// 中継役のゲスト（ゲスト自身の MAC）は、ブリッジの出口ではないので除く。
func (c *Collector) Gateways() map[string][]string {
	bridge := func(i uint32) string {
		if a := c.attached[int(i)]; a != nil {
			return a.nic.Bridge
		}
		return ""
	}
	own := map[[6]byte]bool{}
	var k macKey
	var one uint8
	for it := c.coll.Maps["bd_macs"].Iterate(); it.Next(&k, &one); {
		own[k.MAC] = true
	}
	type at struct {
		bridge string
		mac    [6]byte
	}
	ips := map[at]arpVal{}
	var v arpVal
	for it := c.coll.Maps["bd_arps"].Iterate(); it.Next(&k, &v); {
		if x := (at{bridge(k.Ifindex), k.MAC}); x.bridge != "" && v.At >= ips[x].At {
			ips[x] = v
		}
	}
	hops := map[at]uint64{}
	var t uint64
	for it := c.coll.Maps["bd_hops"].Iterate(); it.Next(&k, &t); {
		if x := (at{bridge(k.Ifindex), k.MAC}); !own[k.MAC] {
			if _, ok := ips[x]; ok {
				hops[x] = max(hops[x], t)
			}
		}
	}
	keys := make([]at, 0, len(hops))
	for x := range hops {
		keys = append(keys, x)
	}
	sort.Slice(keys, func(i, j int) bool { return hops[keys[i]] > hops[keys[j]] })
	out := map[string][]string{}
	for _, x := range keys {
		out[x.bridge] = append(out[x.bridge], netip.AddrFrom4(ips[x].IP).String())
	}
	return out
}
