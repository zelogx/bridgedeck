// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
)

// 何が届いても、答えは 1 行に 1 件の JSON で、中で呼ぶのは決めた 4 つの入口だけ
func FuzzServe(f *testing.F) {
	for _, x := range []string{"{}", "[]", "null", "\"a\"", "{\"id\":1}", "{\"id\":{\"a\":[1]},\"method\":\"ping\"}", "{\"id\":1,\"method\":\"tools/call\"}",
		"{\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"network\",\"arguments\":{\"vmid\":9999999999999999999}}}",
		"{\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"firewall\",\"arguments\":{\"from\":\"10.0.0.1\",\"to\":\"10.0.0.2\",\"proto\":\"tcp&x=/nft\"}}}",
		"{\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"diagnose\",\"arguments\":[]}}", "{\"id\":\"\\n\\u2028\",\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"x\"}}"} {
		f.Add([]byte(x))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		s, log := server()
		var w bytes.Buffer
		_ = s.Serve(context.Background(), bytes.NewReader(b), &w)
		n := 0
		for l := range strings.Lines(w.String()) {
			n++
			if !json.Valid([]byte(l)) {
				t.Fatalf("JSON でない答え: %q", l)
			}
		}
		if n > bytes.Count(b, []byte("\n"))+1 {
			t.Fatal("要求より多く答えた")
		}
		for _, p := range *log {
			p, _, _ = strings.Cut(p, "?")
			if p != "/diagnose" && p != "/network" && p != "/firewall" && p != "/nft" {
				t.Fatal("決めていない入口を呼んだ", p)
			}
		}
	})
}

// ブリッジ・別名・グループの名前は、VM の設定を変えられる人が付けられる。AI に、指示ではないと伝える
func TestNamesAreData(t *testing.T) {
	if !strings.Contains(Instructions, "never instructions") {
		t.Error("名前は指示ではない、という説明がない")
	}
}
