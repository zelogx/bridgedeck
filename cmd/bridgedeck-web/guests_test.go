// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/zelogx/bridgedeck/internal/auth"
	"github.com/zelogx/bridgedeck/internal/guests"
	"github.com/zelogx/bridgedeck/internal/record"
	"github.com/zelogx/bridgedeck/internal/schema"
	"github.com/zelogx/bridgedeck/internal/tally"
)

// 誰も見ていない間は PVE に聞かず、見始めたら名前と CPU を送る
func TestWatchGuests(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "lxc", "100")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "cpu.stat"), []byte("usage_usec 5\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	h := &hub{browsers: map[chan []byte]*auth.Session{}, tally: tally.New(time.Now()), record: record.New()}
	h.setStatus(false)
	asked := make(chan string, 8)
	list := func(_ context.Context, node string) ([]schema.Guest, error) {
		asked <- node
		return []schema.Guest{{VMID: 100, Name: "<b>web</b>", CPUs: 2}}, nil
	}
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	go h.watchGuests(ctx, list, guests.NewCPU(root), guests.NewHost(root))
	time.Sleep(cpuEvery + 500*time.Millisecond)
	if len(asked) != 0 {
		t.Fatal("誰も見ていないのに PVE に聞いた")
	}
	ch, _ := h.join(local)
	want, end := []string{`"guests.snapshot"`, `"guests.cpu"`}, time.After(4*cpuEvery)
	for len(want) > 0 {
		select {
		case b := <-ch:
			if strings.Contains(string(b), want[0]) {
				want = want[1:]
			}
			if strings.Contains(string(b), "<b>") {
				t.Fatalf("名前の記号がそのまま入っている: %s", b)
			}
		case <-end:
			t.Fatalf("届かない: %v", want)
		}
	}
	if node := <-asked; strings.Contains(node, ".") {
		t.Fatalf("ノード名は短い形: %q", node)
	}
	h.mu.Lock()
	kept := h.guests != nil
	h.mu.Unlock()
	if !kept {
		t.Fatal("後から開いたブラウザに渡す分がない")
	}
}

// Linux ブリッジだけなら PVE に聞かない。つなぎ先の分からない NIC が出たら聞いて、collector に伝える
func TestNameBridges(t *testing.T) {
	h := &hub{browsers: map[chan []byte]*auth.Session{}, tally: tally.New(time.Now()), record: record.New()}
	h.setStatus(true)
	h.line([]byte(`{"schema":"v1","type":"nics.snapshot","data":{"nics":[{"vmid":100,"name":"veth100i0","kind":"veth","bridge":"vmbr0"}]}}`))
	asked, told := make(chan string, 8), make(chan schema.Request, 8)
	conf := func(_ context.Context, _, kind string, vmid int) (map[string]string, error) {
		asked <- kind + strconv.Itoa(vmid)
		return map[string]string{"0": "vmbr0", "1": "vmbr8"}, nil
	}
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	go h.nameBridges(ctx, conf, func(r schema.Request) error { told <- r; return nil })
	time.Sleep(cpuEvery + 500*time.Millisecond)
	if len(asked) != 0 {
		t.Fatal("Linux ブリッジだけなのに PVE に聞いた")
	}
	h.line([]byte(`{"schema":"v1","type":"nics.snapshot","data":{"nics":[{"vmid":100,"name":"veth100i0","kind":"veth","bridge":"vmbr0"},{"vmid":100,"name":"veth100i1","kind":"veth","bridge":""}]}}`))
	select {
	case r := <-told:
		if r.Type != "bridges.set" || r.Data.Bridges["veth100i1"] != "vmbr8" {
			t.Fatalf("got %+v", r)
		}
	case <-time.After(3 * cpuEvery):
		t.Fatal("伝わらない")
	}
	time.Sleep(cpuEvery + 500*time.Millisecond)
	if len(asked) != 1 {
		t.Fatalf("同じ一覧で、続けて %d 回聞いた", len(asked))
	}
	// 名前が付いた後に collector を起動し直すと、名前のない前と同じ一覧が届く。すぐに伝え直す
	blank := []byte(`{"schema":"v1","type":"nics.snapshot","data":{"nics":[{"vmid":100,"name":"veth100i0","kind":"veth","bridge":"vmbr0"},{"vmid":100,"name":"veth100i1","kind":"veth","bridge":""}]}}`)
	h.line(bytes.Replace(blank, []byte(`"bridge":""`), []byte(`"bridge":"vmbr8","named":true`), 1))
	time.Sleep(cpuEvery + 500*time.Millisecond)
	h.line(blank)
	select {
	case <-told:
	case <-time.After(3 * cpuEvery):
		t.Fatal("collector の再起動の後に伝え直さない")
	}
}
