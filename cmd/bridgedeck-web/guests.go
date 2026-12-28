// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"log"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/zelogx/bridgedeck/internal/auth"
	"github.com/zelogx/bridgedeck/internal/guests"
	"github.com/zelogx/bridgedeck/internal/schema"
)

const (
	cpuEvery   = 2 * time.Second
	guestEvery = time.Minute      // 名前とコアの数を PVE に聞き直す間隔
	guestSoon  = 5 * time.Second  // NIC が変わったときも、これより短い間隔では聞かない
	addrAgain  = 20 * time.Second // NIC が変わった後の addrSettle の間、IP を聞き直す間隔
	addrSettle = 3 * time.Minute
)

func nodeName() string {
	node, _ := os.Hostname()
	node, _, _ = strings.Cut(node, ".")
	return node
}

// watchGuests は、CPU は cgroup から、名前とコアの数は PVE から取る。
// 誰も見ていない間は、どちらも取らない。
func (h *hub) watchGuests(ctx context.Context, list func(context.Context, string) ([]schema.Guest, error), cpu *guests.CPU, host *guests.Host) {
	node := nodeName()
	var asked time.Time
	var nics []byte
	var had []schema.Guest
	failing := false
	tick := time.NewTicker(cpuEvery)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		h.mu.Lock()
		seen, now := len(h.browsers) > 0, h.nics
		h.mu.Unlock()
		if !seen {
			cpu.Reset()
			host.Reset()
			continue
		}
		wait := guestEvery
		if !bytes.Equal(nics, now) {
			wait = guestSoon
		}
		if time.Since(asked) >= wait {
			asked, nics = time.Now(), now
			l, err := list(ctx, node)
			if err != nil && !failing {
				log.Print("names of VMs and CTs: ", err)
			}
			failing = err != nil
			if err == nil && len(l) > 0 { // 0 件は、権限がなくなったときにもなるので、消す理由にしない
				ids := make([]int, len(l))
				for i, g := range l {
					ids[i] = g.VMID
				}
				h.mu.Lock()
				h.record.Keep(ids)
				h.mu.Unlock()
			}
			if err == nil && (had == nil || !slices.Equal(l, had)) {
				had = l
				b := envelope("guests.snapshot", schema.GuestsSnapshot{Guests: l})
				h.mu.Lock()
				h.guests = b
				h.send(b)
				h.mu.Unlock()
			}
		}
		if l, ok := host.Read(); ok {
			b := envelope("host.load", l)
			h.mu.Lock()
			h.send(b)
			h.mu.Unlock()
		}
		if l := cpu.Read(time.Now()); len(l) > 0 {
			b := envelope("guests.cpu", schema.GuestsCPU{CPU: l})
			h.mu.Lock()
			h.send(b)
			h.mu.Unlock()
		}
	}
}

// nameBridges は、ホストから分からないつなぎ先（Open vSwitch）の名前を PVE に聞き、collector に伝える。
// Linux ブリッジだけのホストでは、何も聞かない。
func (h *hub) nameBridges(ctx context.Context, conf func(ctx context.Context, node, kind string, vmid int) (map[string]string, error), tell func(schema.Request) error) {
	node := nodeName()
	var last []schema.NIC
	var asked time.Time
	failing := false
	tick := time.NewTicker(cpuEvery)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		h.mu.Lock()
		nics, seen := h.nicList, len(h.browsers) > 0 && h.nics != nil
		h.mu.Unlock()
		type guest struct {
			kind string
			id   int
		}
		ask, blank := map[guest]bool{}, false
		for _, n := range nics {
			if n.Bridge == "" || n.Named { // 伝える中身は毎回全体なので、前に当てたものも聞く
				ask[guest{n.Kind, n.VMID}] = true
				blank = blank || n.Bridge == ""
			}
		}
		if !blank { // 次に分からないものが出たら、すぐ聞く（collector の再起動では、前と同じ一覧が届く）
			last = nil
		}
		// 名前を当てた後につなぎ替えられることもあるので、見ている人がいる間は、ときどき聞き直す
		fresh, again := blank && !slices.Equal(nics, last), (blank || seen) && time.Since(asked) >= guestEvery
		if len(ask) == 0 || !fresh && !again {
			continue
		}
		last, asked = nics, time.Now()
		names := map[string]string{}
		var fail error
		for g := range ask {
			m, err := conf(ctx, node, g.kind, g.id)
			if err != nil {
				fail = err
			}
			for i, b := range m {
				names[g.kind+strconv.Itoa(g.id)+"i"+i] = b
			}
		}
		if fail != nil && !failing {
			log.Print("bridge names of guests: ", fail)
		}
		failing = fail != nil
		if len(names) > 0 { // 送れなければ、つながり直した後の一覧で、また聞く
			_ = tell(schema.Request{Schema: schema.Version, Type: "bridges.set", Data: schema.RequestData{Bridges: names}})
		}
	}
}

// tellMACs は、ゲストの MAC を PVE に聞いて collector に伝える。NIC の一覧が届くたび（collector の再起動を含む）に 1 回だけ。
// 見ている人がいなくても行う。後で調べるときに、黙っているゲストに届いた分が数えられていないと困るため。
func (h *hub) tellMACs(ctx context.Context, conf func(ctx context.Context, node, kind string, vmid int) (map[string]string, error), tell func(schema.Request) error) {
	node := nodeName()
	var last []byte
	var asked time.Time
	failing := false
	tick := time.NewTicker(cpuEvery)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		h.mu.Lock()
		now, nics := h.nics, h.nicList
		h.mu.Unlock()
		if now == nil || bytes.Equal(now, last) || time.Since(asked) < guestSoon {
			continue
		}
		asked = time.Now()
		macs, done := map[string]string{}, map[int]bool{}
		var fail error
		for _, n := range nics {
			if done[n.VMID] {
				continue
			}
			done[n.VMID] = true
			m, err := conf(ctx, node, n.Kind, n.VMID)
			if err != nil {
				fail = err
			}
			for i, x := range m {
				macs[n.Kind+strconv.Itoa(n.VMID)+"i"+i] = x
			}
		}
		if fail != nil && !failing {
			log.Print("MAC addresses of guests: ", fail)
		}
		failing = fail != nil
		if len(macs) > 0 && tell(schema.Request{Schema: schema.Version, Type: "macs.set", Data: schema.RequestData{MACs: macs}}) != nil {
			continue
		}
		if fail == nil { // 読めなかったものがあれば、次の回に全部聞き直す
			last = now
		}
	}
}

// setOwn は、IP の持ち主を伝える。通信（ARP・ND）で名乗ったものが先で、PVE に聞いた分は、まだ名乗りのない IP だけを補う。
// QEMU ゲストエージェントのない VM は PVE に聞いても分からないので、これまでどおり通信だけで決まる。h.mu を取ってから呼ぶ。
func (h *hub) setOwn() {
	told := toldOwners(h.learned, h.addrList)
	all := append(told[:len(told):len(told)], h.learned...)
	h.tally.SetOwn(all)
	h.record.SetOwn(all)
	h.diag.SetOwn(h.learned, told)
}

// toldOwners は、PVE に聞いた持ち主のうち、使えるもの。複数のゲストに書いてある IP（VNet ごとに同じ IP を使うときなど）は決めない。
// 画面の ownTold（web/model.ts）と同じ決め方。
func toldOwners(learned []schema.Neighbor, addrs []schema.NICAddrs) []schema.Neighbor {
	skip, first := map[string]bool{}, map[string]int{}
	for _, n := range learned {
		skip[n.IP] = true
	}
	for _, a := range addrs {
		for _, ip := range a.IPs {
			if v, ok := first[ip]; ok && v != a.VMID {
				skip[ip] = true
			}
			first[ip] = a.VMID
		}
	}
	out := []schema.Neighbor{}
	for _, a := range addrs {
		for _, ip := range a.IPs {
			if !skip[ip] {
				out = append(out, schema.Neighbor{VMID: a.VMID, NIC: a.NIC, IP: ip})
			}
		}
	}
	return out
}

// watchAddrs は、ゲストの IP を PVE に聞く。通信していないゲストの IP は、通信からは分からないため。
// NIC の一覧が変わったときと、その後しばらく（起動の直後は、まだ IP がない）。それと、見ている人がいる間はときどき。
func (h *hub) watchAddrs(ctx context.Context, ask func(ctx context.Context, node, kind string, vmid int) (map[string]auth.NICAddr, error)) {
	node := nodeName()
	var last, had []byte
	var asked, changed time.Time
	var deaf []schema.Unanswered
	failing := false
	tick := time.NewTicker(cpuEvery)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		h.mu.Lock()
		now, nics, seen, quiet := h.nics, h.nicList, len(h.browsers) > 0, h.quiet
		if h.addrs == nil {
			had = nil
		}
		h.mu.Unlock()
		// ARP に答えない相手が増えたら、それがゲートウェイかを知るために、設定を読み直す
		more := slices.ContainsFunc(quiet, func(q schema.Unanswered) bool { return !slices.Contains(deaf, q) })
		fresh, age := !bytes.Equal(now, last) || more, time.Since(asked)
		if now == nil || age < guestSoon || !fresh && !(time.Since(changed) < addrSettle && age >= addrAgain) && !(seen && age >= guestEvery) {
			continue
		}
		if fresh && !more {
			changed = time.Now()
		}
		asked, last, deaf = time.Now(), now, quiet
		out, done := schema.Addrs{NICs: []schema.NICAddrs{}}, map[int]map[string]auth.NICAddr{}
		var fail error
		for _, n := range nics {
			if _, ok := done[n.VMID]; !ok {
				one, cancel := context.WithTimeout(ctx, 4*time.Second)
				m, err := ask(one, node, n.Kind, n.VMID)
				cancel()
				if err != nil {
					fail = err
				}
				done[n.VMID] = m
			}
			if x := done[n.VMID][strings.TrimPrefix(n.NIC, "net")]; len(x.IPs) > 0 || x.Gateway != "" {
				out.NICs = append(out.NICs, schema.NICAddrs{VMID: n.VMID, NIC: n.NIC, IPs: append([]string{}, x.IPs...), Gateway: x.Gateway})
			}
		}
		if fail != nil && !failing {
			log.Print("IP addresses of guests: ", fail)
		}
		failing = fail != nil
		data, _ := json.Marshal(out)
		h.mu.Lock()
		if h.nics != nil && !bytes.Equal(data, had) {
			had, h.addrList, h.addrs = data, out.NICs, envelope("guests.addrs", out)
			h.send(h.addrs)
			h.setOwn()
		}
		h.mu.Unlock()
	}
}
