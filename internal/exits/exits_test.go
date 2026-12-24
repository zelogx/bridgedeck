// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

package exits

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDefaults(t *testing.T) {
	in := `Iface	Destination	Gateway 	Flags	RefCnt	Use	Metric	Mask		MTU	Window	IRTT
vmbr1	00000000	0101A8C0	0003	0	0	100	00000000	0	0	0
vmbr0	00000000	FE01A8C0	0003	0	0	0	00000000	0	0	0
vmbr0	0001A8C0	00000000	0001	0	0	0	00FFFFFF	0	0	0
`
	got := defaults(strings.NewReader(in))
	if len(got) != 1 || got["vmbr0"] != "192.168.1.254" {
		t.Error(got)
	}
	if len(defaults(strings.NewReader("x\n"))) != 0 {
		t.Error("空")
	}
}

func TestParse(t *testing.T) {
	got, err := Parse("vmbr1=10.0.9.1/203.0.113.5, vmbr2=/203.0.113.6")
	if err != nil || len(got) != 2 || got[0].Gateway != "10.0.9.1" || got[0].Public != "203.0.113.5" || got[1].Gateway != "" || got[1].Source != "set" {
		t.Error(got, err)
	}
	for _, s := range []string{"vmbr1", "vmbr1=", "=1.2.3.4", "vmbr1=x", "vmbr1=<b>/1.2.3.4", "vmbr1=::1"} {
		if _, err := Parse(s); err == nil {
			t.Errorf("%q が通った", s)
		}
	}
}

func TestAsk(t *testing.T) {
	for body, want := range map[string]string{"fl=1\nip=203.0.113.5\nts=1\n": "203.0.113.5", "ip=192.168.0.1\n": "", "ip=<script>\n": "", "ip=2001:db8::1\n": "", "": ""} {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, body) }))
		if got, err := ask(context.Background(), s.URL); got != want || (err == nil) != (want != "") {
			t.Errorf("%q: %q %v", body, got, err)
		}
		s.Close()
	}
}

func TestFile(t *testing.T) {
	p, now := filepath.Join(t.TempDir(), "x"), time.Now()
	if File(p, now) != nil {
		t.Error("ないファイル")
	}
	for body, n := range map[string]int{"vmbr1=/203.0.113.5\n": 1, "": 0, "<b>": 0} {
		_ = os.WriteFile(p, []byte(body), 0o600)
		if l := File(p, now); len(l) != n || n == 1 && (l[0].Public != "203.0.113.5" || l[0].Source != "file") {
			t.Errorf("%q %+v", body, l)
		}
	}
	_ = os.WriteFile(p, []byte("vmbr1=/203.0.113.5"), 0o600)
	if l := File(p, now.Add(time.Hour)); l[0].Source != "old" {
		t.Error(l)
	}
}
