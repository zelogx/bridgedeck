// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

// bridgedeck-line は、インターネット回線で、外からの着信がどこまで見えるかを調べる。特別な権限はいらない。
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/zelogx/bridgedeck/internal/line"
	"github.com/zelogx/bridgedeck/internal/version"
)

func main() {
	version.Handle()
	src := flag.String("src", "", "local IP that uses the line to check (default route if empty)")
	dns := flag.String("dns", "", "DNS server to use, e.g. 1.1.1.1 (system setting if empty)")
	probe := flag.Bool("probe", false, "test inbound connections (the Zelogx probe server connects to 3 ports on your public IP)")
	send := flag.Bool("send-only", false, "with -probe, only report the ports tried (when arrival is checked elsewhere)")
	asJSON := flag.Bool("json", false, "print JSON")
	flag.Parse()
	log.SetFlags(0)
	o := line.Options{DNS: *dns}
	if *src != "" {
		a, err := netip.ParseAddr(*src)
		if err != nil || !a.Is4() {
			log.Fatal("-src must be an IPv4 address")
		}
		o.Src = a
	}
	if *probe {
		o.Probe = &line.Probe{SendOnly: *send}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	r := line.Check(ctx, o)
	if *asJSON {
		_ = json.NewEncoder(os.Stdout).Encode(r)
		return
	}
	if n := r.Name(); n != "" {
		fmt.Println("Line type (estimated):", n)
	}
	fmt.Println(r.Text())
	fmt.Printf("Public IP: %s\nSamples: %d (port unchanged: %d)\nRouters on the way: %s\n", r.Public, r.Samples, r.Kept, strings.Join(r.Hops, " → "))
	if r.Set != nil {
		fmt.Printf("Port set: after the first %d bits, ID %d (%d bits)\nUsable ports: %s\n", r.Set.Offset, r.Set.PSID, r.Set.Bits, strings.Join(r.Ranges, " "))
	}
	if r.Note != "" {
		fmt.Println(r.Note)
	}
}
