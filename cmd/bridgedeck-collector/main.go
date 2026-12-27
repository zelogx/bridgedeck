// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

// bridgedeck-collector は、ゲストの NIC の通信を集計し、
// flows.delta を Unix ソケット（-socket）か標準出力に出す。
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"maps"
	"os"
	"os/signal"
	"slices"
	"syscall"
	"time"

	"github.com/zelogx/bridgedeck/internal/exits"
	"github.com/zelogx/bridgedeck/internal/feed"
	"github.com/zelogx/bridgedeck/internal/flow"
	"github.com/zelogx/bridgedeck/internal/nic"
	"github.com/zelogx/bridgedeck/internal/notify"
	"github.com/zelogx/bridgedeck/internal/schema"
	"github.com/zelogx/bridgedeck/internal/version"
)

func main() {
	version.Handle()
	guests := flag.String("guests", "", "VMIDs to attach to (comma-separated, or \"all\"; required)")
	interval := flag.Duration("interval", 2*time.Second, "read interval")
	limit := flag.Int("limit", 500, "maximum flows per update")
	socket := flag.String("socket", "", "output Unix socket (standard output if empty)")
	check := flag.Bool("check", false, "only check that the eBPF programs load, then exit (nothing is attached)")
	flag.Parse()
	log.SetFlags(0)
	if *check {
		n, err := flow.Check()
		for _, name := range slices.Sorted(maps.Keys(n)) {
			fmt.Printf("%s: verified %d instructions\n", name, n[name])
		}
		if err != nil {
			log.Fatal(err)
		}
		return
	}
	want, err := nic.ParseGuests(*guests)
	if err != nil {
		log.Fatal(err)
	}
	if *interval < 100*time.Millisecond || *limit < 1 {
		log.Fatal("-interval must be at least 100ms and -limit at least 1")
	}
	if err := run(want, *interval, *limit, *socket); err != nil {
		log.Fatal(err)
	}
}

func run(guests map[int]bool, interval time.Duration, limit int, socket string) error {
	node, err := os.Hostname()
	if err != nil {
		return err
	}
	c, err := flow.New()
	if err != nil {
		return err
	}
	defer c.Close()

	stdout := json.NewEncoder(os.Stdout)
	write := func(v any, sticky string) error { return stdout.Encode(v) }
	requests := make(chan schema.Request, 4)
	if socket != "" {
		s, err := feed.Listen(socket, func(r schema.Request) {
			select {
			case requests <- r:
			default:
			}
		})
		if err != nil {
			return err
		}
		defer s.Close()
		write = s.Send
	}
	var seq uint64
	send := func(typ string, now time.Time, data any, keep bool) error {
		sticky := ""
		if keep {
			sticky = typ
		}
		seq++
		return write(schema.Envelope{Schema: schema.Version, Type: typ, Node: node, TS: now.UnixMilli(), Seq: seq, Data: data}, sticky)
	}

	// 出口は、NIC が変わったときと 30 秒ごとに見直し、変わったときだけ送る
	var out []schema.Exit
	syncExits := func() {
		var bridges []string
		for _, n := range c.NICs() {
			bridges = append(bridges, n.Bridge)
		}
		l, err := exits.Host(bridges, c.Gateways(), out)
		if err != nil {
			log.Print("bridge exits: ", err)
			return
		}
		if out != nil && slices.Equal(l, out) {
			return
		}
		out = l
		if err := send("exits.snapshot", time.Now(), schema.ExitsSnapshot{Exits: l}, true); err != nil {
			log.Print("exits.snapshot: ", err)
		}
	}

	names := map[string]string{} // web から教わった、NIC のつなぎ先（Open vSwitch 用）
	sync := func() {
		defer syncExits()
		nics, err := nic.Find(guests)
		if err != nil {
			log.Print("listing NICs: ", err)
			return
		}
		nic.Name(nics, names)
		changed := false
		c.Sync(nics, func(what string, n nic.NIC, err error) {
			if err != nil {
				log.Printf("%s %s (ifindex %d): NG %v", what, n.Name, n.Index, err)
				return
			}
			changed = true
			log.Printf("%s %s (ifindex %d): OK", what, n.Name, n.Index)
		})
		if changed {
			if err := send("nics.snapshot", time.Now(), schema.NICsSnapshot{NICs: c.NICs()}, true); err != nil {
				log.Print("nics.snapshot: ", err)
			}
		}
	}
	changed := make(chan struct{}, 1)
	if err := nic.Watch(changed); err != nil {
		return err
	}
	sync()
	dnsStatus := func() error {
		return send("dns_names.status", time.Now(), schema.DNSNames{Enabled: c.DNS()}, true)
	}
	if err := dnsStatus(); err != nil {
		return err
	}
	notify.Ready()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGTERM, syscall.SIGINT)
	tick := time.NewTicker(interval)
	defer tick.Stop()
	slow := time.NewTicker(30 * time.Second)
	defer slow.Stop()
	last := time.Now()
	var owners map[string]schema.Neighbor
	count := -1
	emit := func() error {
		d, err := c.Read(limit)
		if err != nil {
			return err
		}
		now := time.Now()
		d.IntervalMS = now.Sub(last).Milliseconds()
		last = now
		return send("flows.delta", now, d, false)
	}
	for {
		select {
		case <-changed:
			sync()
		case <-slow.C:
			syncExits()
		case r := <-requests:
			if r.Type == "bridges.set" {
				names = r.Data.Bridges
				sync()
				continue
			}
			if err := c.SetDNS(r.Data.Enabled); err != nil {
				log.Print("learning names from DNS replies: failed: ", err)
			} else {
				log.Printf("learning names from DNS replies: %v", c.DNS())
			}
			if err := dnsStatus(); err != nil {
				return err
			}
		case <-tick.C:
			// 並びは時刻順なので毎回変わりうる。組の増減と、IP の持ち主の変化があったときだけ送る
			nb, err := c.Neighbors()
			if err != nil {
				return err
			}
			owner := map[string]schema.Neighbor{}
			for _, n := range nb {
				owner[n.IP] = n
			}
			if len(nb) != count || !maps.Equal(owner, owners) {
				owners, count = owner, len(nb)
				if err := send("neighbors.learned", time.Now(), schema.Neighbors{Neighbors: nb}, true); err != nil {
					return err
				}
			}
			if n := c.Names(); len(n) > 0 {
				if err := send("names.learned", time.Now(), schema.NamesLearned{Names: n}, false); err != nil {
					return err
				}
			}
			if err := emit(); err != nil {
				return err
			}
			// 相手の記録は flows.delta で作られるので、その後に送る
			l, err := c.SYNs()
			if err != nil {
				log.Print("SYN details: ", err)
			}
			icmp, err := c.ICMPErrors()
			if err != nil {
				log.Print("ICMP errors: ", err)
			}
			if len(icmp) > 0 {
				if err := send("icmp.errors", time.Now(), schema.ICMPErrors{Errors: icmp}, false); err != nil {
					return err
				}
			}
			if len(l) > 0 {
				if err := send("syns.seen", time.Now(), schema.SYNsSeen{SYNs: l}, false); err != nil {
					return err
				}
			}
		case <-stop:
			if err := emit(); err != nil {
				return err
			}
			for _, t := range c.Totals() {
				log.Printf("total %+v", t)
			}
			return nil
		}
	}
}
