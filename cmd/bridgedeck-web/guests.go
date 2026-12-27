// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

package main

import (
	"bytes"
	"context"
	"log"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/zelogx/bridgedeck/internal/guests"
	"github.com/zelogx/bridgedeck/internal/schema"
)

const (
	cpuEvery   = 2 * time.Second
	guestEvery = time.Minute     // 名前とコアの数を PVE に聞き直す間隔
	guestSoon  = 5 * time.Second // NIC が変わったときも、これより短い間隔では聞かない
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
