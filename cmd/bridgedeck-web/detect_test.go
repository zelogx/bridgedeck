// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

package main

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/zelogx/bridgedeck/internal/auth"
	"github.com/zelogx/bridgedeck/internal/diagnose"
	"github.com/zelogx/bridgedeck/internal/record"
	"github.com/zelogx/bridgedeck/internal/schema"
	"github.com/zelogx/bridgedeck/internal/tally"
)

func TestDetect(t *testing.T) {
	h := &hub{browsers: map[chan []byte]*auth.Session{}, tally: tally.New(time.Now()), record: record.New(), diag: diagnose.New(time.Now(), func(string) bool { return false })}
	flow := func(f string) { h.line([]byte(`{"schema":"v1","type":"flows.delta","data":{"flows":[` + f + `]}}`)) }
	z := func(vmid int, dir string) string {
		return fmt.Sprintf(`{"vmid":%d,"nic":"net0","dir":"%s","proto":6,"src":"10.0.0.1","dst":"10.0.0.2","sport":50000,"dport":443,"bytes":60,"pkts":1,"tcp_flags":{"syn":0,"synack":0,"rst":0,"zwin":3}}`, vmid, dir)
	}
	flow(z(1, "out") + "," + z(2, "in")) // 両側で見えても 1 回分
	h.line([]byte(`{"schema":"v1","type":"syns.seen","data":{"syns":[
		{"src":"198.51.100.7","dst":"10.0.0.2","seq":1,"dport":23,"id":54321,"opts":"020405b4"},
		{"src":"192.168.1.5","dst":"10.0.0.2","seq":1,"dport":80,"id":54321,"opts":"020405b40402080a0000000000000000"},
		{"src":"192.168.1.6","dst":"10.0.0.2","seq":1,"dport":81,"id":54321,"opts":"020405b4"}]}}`)) // 2 つ目は、LAN のふつうの OS。3 つ目は、LAN の中のスキャン
	for p := range 12 {
		flow(fmt.Sprintf(`{"vmid":2,"nic":"net0","dir":"in","proto":6,"src":"203.0.113.9","dst":"10.0.0.2","sport":4000,"dport":%d,"bytes":60,"pkts":1,"tcp_flags":{"syn":1,"synack":0,"rst":0}}`, 1000+p))
	}
	flow(`{"vmid":1,"nic":"net0","dir":"out","proto":6,"src":"10.0.0.1","dst":"10.0.0.3","sport":50001,"dport":22,"bytes":60,"pkts":1,"conn":"a","tcp_flags":{"syn":1,"synack":0,"rst":0}},
		{"vmid":1,"nic":"net0","dir":"in","proto":6,"src":"10.0.0.3","dst":"10.0.0.1","sport":22,"dport":50001,"bytes":60,"pkts":1,"tcp_flags":{"syn":0,"synack":0,"rst":1}}`)
	flow("")
	var got []string
	for _, e := range h.det().log.All() {
		got = append(got, fmt.Sprintf("%s %s>%s:%d x%d p%d", e.Kind, e.Src, e.Dst, e.Port, e.Count, e.Ports))
	}
	want := "zero_window 10.0.0.1>10.0.0.2:443 x3 p0, zmap 198.51.100.0/24>10.0.0.2:23 x1 p0, zmap 192.168.1.6>10.0.0.2:81 x1 p0, port_scan 203.0.113.0/24>:0 x3 p12, refused 10.0.0.1>10.0.0.3:22 x1 p0"
	if s := strings.Join(got, ", "); s != want {
		t.Fatalf("got  %s\nwant %s", s, want)
	}
	ch, _ := h.join(auth.Local("test"))
	for {
		var m struct {
			Type string
			Data schema.Events
		}
		if _ = json.Unmarshal(<-ch, &m); m.Type == "events.snapshot" {
			if len(m.Data.Events) != 5 {
				t.Fatal(m)
			}
			break
		}
	}
	for len(ch) > 0 {
		<-ch
	}
	flow(z(1, "out")) // 続きは、変わった 1 件だけを送る
	if b := string(<-ch); !strings.Contains(b, `"events.changed"`) || !strings.Contains(b, `"count":6`) || strings.Contains(b, "zmap") {
		t.Fatal(b)
	}
}
