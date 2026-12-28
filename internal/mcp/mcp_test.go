// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func talk(t *testing.T, s *Server, lines ...string) []map[string]any {
	t.Helper()
	var w bytes.Buffer
	if err := s.Serve(context.Background(), strings.NewReader(strings.Join(lines, "\n")+"\n"), &w); err != nil {
		t.Fatal(err)
	}
	var out []map[string]any
	for l := range strings.Lines(w.String()) {
		var m map[string]any
		if err := json.Unmarshal([]byte(l), &m); err != nil {
			t.Fatal(err, l)
		}
		out = append(out, m)
	}
	return out
}

func server() (*Server, *[]string) {
	var log []string
	return &Server{Version: "t",
		Guide: func() ([]byte, error) { return []byte("guide"), nil },
		Get: func(_ context.Context, p string) ([]byte, error) {
			log = append(log, p)
			return []byte(`{"x":"<a>"}`), nil
		}}, &log
}

func dig(v any, keys ...string) any {
	for _, k := range keys {
		m, _ := v.(map[string]any)
		v = m[k]
	}
	return v
}

// 説明が途中で切られると、LLM は切られたことに気づけない
func TestFits(t *testing.T) {
	if n := len(Instructions); n > maxText {
		t.Errorf("サーバーの説明が %d 文字", n)
	}
	for _, x := range tools {
		if n := len(x.Description); n > maxText {
			t.Errorf("%s の説明が %d 文字", x.Name, n)
		}
	}
}

func TestLegacy(t *testing.T) {
	s, log := server()
	r := talk(t, s,
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"x","version":"1"}}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":"a","method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"diagnose","arguments":{"wait_seconds":8}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"initialize","params":{"protocolVersion":"1999-01-01"}}`,
		`{"jsonrpc":"2.0","id":5,"method":"ping"}`)
	if len(r) != 5 {
		t.Fatal("知らせに答えたか、答えが足りない", len(r))
	}
	if dig(r[0], "result", "protocolVersion") != "2025-06-18" || dig(r[0], "result", "instructions") != Instructions || dig(r[0], "result", "resultType") != nil {
		t.Error(r[0])
	}
	if r[1]["id"] != "a" || len(dig(r[1], "result", "tools").([]any)) != 4 || dig(r[1], "result", "ttlMs") != nil {
		t.Error(r[1])
	}
	if c := dig(r[2], "result", "content").([]any)[0]; dig(c, "text") != `{"x":"<a>"}` || strings.Join(*log, " ") != "/diagnose?wait=8" {
		t.Error(r[2], *log)
	}
	if dig(r[3], "result", "protocolVersion") != legacy[0] {
		t.Error(r[3])
	}
}

func TestStateless(t *testing.T) {
	s, _ := server()
	meta := `"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}`
	r := talk(t, s,
		`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{`+meta+`}}`, // initialize なしで始められる
		`{"jsonrpc":"2.0","id":2,"method":"server/discover","params":{`+meta+`}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"explain",`+meta+`}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2030-01-01"}}}`)
	for _, i := range []int{0, 1} {
		if dig(r[i], "result", "resultType") != "complete" || dig(r[i], "result", "ttlMs") == nil || dig(r[i], "result", "cacheScope") == nil || dig(r[i], "result", "_meta", "io.modelcontextprotocol/serverInfo", "name") != "bridgedeck" {
			t.Error(r[i])
		}
	}
	if dig(r[1], "result", "instructions") != Instructions || dig(r[1], "result", "supportedVersions").([]any)[0] != current {
		t.Error(r[1])
	}
	if dig(r[2], "result", "resultType") != "complete" {
		t.Error(r[2])
	}
	if dig(r[3], "error", "code") != -32022.0 {
		t.Error(r[3])
	}
}

func TestBad(t *testing.T) {
	s, _ := server()
	r := talk(t, s, `{`, `[1]`, `{"jsonrpc":"2.0","id":1,"method":"resources/list"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"rm"}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"diagnose","arguments":{"wait_seconds":999}}}`)
	for i, want := range []float64{-32700, -32600, -32601, -32602} {
		if dig(r[i], "error", "code") != want {
			t.Errorf("%d: %v", i, r[i])
		}
	}
	if dig(r[4], "result", "isError") != true {
		t.Error(r[4])
	}
	s.Get = func(context.Context, string) ([]byte, error) { return nil, errors.New("/run/secret") }
	r = talk(t, s, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"network"}}`)
	if x := dig(dig(r[0], "result", "content").([]any)[0], "text").(string); dig(r[0], "result", "isError") != true || !strings.Contains(x, "bridgedeck status") || strings.Contains(x, "secret") {
		t.Error(r[0])
	}
}

func TestArguments(t *testing.T) {
	s, log := server()
	call := func(name, args string) bool {
		r := talk(t, s, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"`+name+`","arguments":`+args+`}}`)
		return dig(r[0], "result", "isError") != true
	}
	for _, ok := range []string{`{"from":"10.0.0.1","to":"::ffff:10.0.0.2","port":22}`, `{"from":"2001:db8::1","to":"2001:db8::2","proto":"udp"}`} {
		if !call("firewall", ok) {
			t.Error(ok)
		}
	}
	if !call("network", `{"vmid":101}`) || strings.Join(*log, " ") != "/firewall?from=10.0.0.1&port=22&proto=tcp&to=10.0.0.2 /firewall?from=2001%3Adb8%3A%3A1&port=0&proto=udp&to=2001%3Adb8%3A%3A2 /network?vmid=101" {
		t.Error(*log)
	}
	if !call("firewall", `{"full_ruleset":true}`) || (*log)[len(*log)-1] != "/nft" {
		t.Error(*log)
	}
	n := len(*log)
	for _, bad := range []string{`{}`, `{"from":"10.0.0.1"}`, `{"from":"10.0.0.1","to":"2001:db8::1"}`, `{"from":"10.0.0.1&x=1","to":"10.0.0.2"}`, `{"from":"10.0.0.1","to":"10.0.0.2","port":70000}`, `{"from":"10.0.0.1","to":"10.0.0.2","proto":"x"}`} {
		if call("firewall", bad) {
			t.Error(bad)
		}
	}
	if call("network", `{"vmid":"a"}`) || len(*log) != n {
		t.Error("おかしな引数を通した", (*log)[n:])
	}
}
