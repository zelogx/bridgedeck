// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

package connect

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestStore(t *testing.T) {
	dir := t.TempDir()
	s, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_000, 0)
	s.now = func() time.Time { return now }
	c, token, err := s.Create("a@pve")
	if err != nil || c.Hash != "" || !strings.HasPrefix(token, "bdk_"+c.ID+"_") {
		t.Fatal(c, err)
	}
	b, _ := os.ReadFile(filepath.Join(dir, file))
	if st, _ := os.Stat(filepath.Join(dir, file)); st.Mode().Perm() != 0o600 || bytes.Contains(b, []byte(token[20:])) {
		t.Error("合言葉がそのまま残っている、または、ほかの人が読める")
	}
	for _, x := range []string{"", "bdk_", token + "x", token[:len(token)-1], strings.Replace(token, c.ID, "000000000000", 1), "bdk_" + c.ID + "_", strings.Repeat("a", 5000)} {
		if _, ok := s.Find(x); ok {
			t.Errorf("通した: %.40q", x)
		}
	}
	if s, err = Load(dir); err != nil { // 起動し直しても使える
		t.Fatal(err)
	}
	s.now = func() time.Time { return now }
	if x, ok := s.Find(token); !ok || x.User != "a@pve" || x.Used != now.Unix() || x.Hash != "" {
		t.Error(x, ok)
	}
	now = now.Add(idle - time.Hour)
	if _, ok := s.Find(token); !ok {
		t.Error("期限の前に切れた")
	}
	now = now.Add(idle + time.Hour)
	if _, ok := s.Find(token); ok || len(s.List()) != 0 {
		t.Error("使われていないのに、切れない")
	}
	for range each {
		if _, _, err := s.Create("b@pve"); err != nil { // 切れたものは数えない
			t.Fatal(err)
		}
	}
	if _, _, err := s.Create("b@pve"); err != ErrFull {
		t.Error(err)
	}
	if _, _, err := s.Create("c@pve"); err != nil { // 1 人が使い切っても、ほかの人は作れる
		t.Error(err)
	}
	if gone, err := s.Remove(func(c Conn) bool { return c.User == "b@pve" }); len(gone) != each || gone[0].Hash != "" || err != nil || len(s.List()) != 1 {
		t.Error(len(gone), err)
	}
}

// 作ったファイルを広げ、中継を本物の Node で動かして、HTTPS のサーバーとやり取りする
func TestBundle(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node がない")
	}
	code := 200
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if r.Header.Get("Authorization") != "Bearer tok" || r.Method != "POST" || r.URL.Path != "/mcp" {
			t.Error(r.Method, r.URL, r.Header)
		}
		if code != 200 {
			w.WriteHeader(code)
			return
		}
		if bytes.Contains(b, []byte("notifications/")) {
			w.WriteHeader(202)
			return
		}
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"echo":"日本語"}}` + "\n"))
	}))
	srv.Config.ErrorLog = nil
	srv.StartTLS()
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	tg := Target{Node: "PVE 9.test", Host: u.Hostname(), Port: u.Port(), Name: "example.com", CA: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})), Token: "tok", Version: "0.3.0~git1",
		Offline: map[string]json.RawMessage{"initialize": json.RawMessage(`{"protocolVersion":"b"}`), "tools/list": json.RawMessage(`{"tools":[]}`)}, Versions: []string{"b", "a"}}
	open := func(tg Target) string {
		b, err := tg.Bundle(time.Now())
		if err != nil {
			t.Fatal(err)
		}
		z, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
		if err != nil {
			t.Fatal(err)
		}
		dir := t.TempDir()
		for _, f := range z.File {
			r, _ := f.Open()
			x, _ := io.ReadAll(r)
			_ = os.MkdirAll(filepath.Dir(filepath.Join(dir, f.Name)), 0o700)
			_ = os.WriteFile(filepath.Join(dir, f.Name), x, 0o600)
		}
		if os.Getenv("MCPB_KEEP") != "" { // 公式の道具で確かめるとき
			_ = os.WriteFile("test.mcpb", b, 0o600)
		}
		return dir
	}
	talk := func(dir, in string) string {
		c := exec.Command(node, filepath.Join(dir, "server/index.js"))
		c.Stdin = strings.NewReader(in)
		b, err := c.Output()
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	if tg.File() != "bridgedeck-pve-9-test.mcpb" {
		t.Error(tg.File())
	}
	dir := open(tg)
	const call = `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"diagnose"}}` + "\n"
	if s := talk(dir, call+`{"jsonrpc":"2.0","method":"notifications/initialized"}`+"\n"); s != `{"jsonrpc":"2.0","id":1,"result":{"echo":"日本語"}}`+"\n" {
		t.Error(s)
	}
	code = 401
	if s := talk(dir, call); !strings.Contains(s, "removed or has expired") || !strings.Contains(s, `"isError":true`) {
		t.Error(s)
	}
	code = 200
	bad := tg
	bad.Name = "other.example" // 証明書の名前が違う相手とは話さない
	if s := talk(open(bad), call); !strings.Contains(s, "not the expected one") {
		t.Error(s)
	}
	srv.Close()
	s := talk(dir, `{"jsonrpc":"2.0","id":7,"method":"initialize","params":{"protocolVersion":"a"}}`+"\n"+`{"jsonrpc":"2.0","id":8,"method":"tools/list"}`+"\n"+call)
	for _, w := range []string{`{"jsonrpc":"2.0","id":7,"result":{"protocolVersion":"a"}}`, `"id":8,"result":{"tools":[]}`, "does not answer at"} {
		if !strings.Contains(s, w) {
			t.Errorf("%s がない: %s", w, s)
		}
	}
}

// 取り消しをディスクに書けないときも、その場で使えなくし、後で書き直す
func TestRemoveWithoutDisk(t *testing.T) {
	dir := t.TempDir()
	s, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	_, tok, err := s.Create("a@pve")
	if err != nil {
		t.Fatal(err)
	}
	away := dir + "-away" // 書き込み先をなくす（root でも書けない）
	if err := os.Rename(dir, away); err != nil {
		t.Fatal(err)
	}
	if gone, err := s.Remove(func(Conn) bool { return true }); err == nil || len(gone) != 1 {
		t.Fatal("書けないことを伝えない", gone, err)
	}
	if _, ok := s.Find(tok); ok {
		t.Error("取り消した後も使える")
	}
	if s.Retry() == nil {
		t.Error("まだ書けないのに、書けたことになった")
	}
	if err := os.Rename(away, dir); err != nil {
		t.Fatal(err)
	}
	if err := s.Retry(); err != nil {
		t.Fatal(err)
	}
	again, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := again.Find(tok); ok {
		t.Error("再起動したら、取り消したものが戻った")
	}
}

// 壊れたファイルが残っていても起動し、前の接続はすべて使えない。壊れたものは、名前を変えて残す
func TestLoadBroken(t *testing.T) {
	for _, b := range []string{"", "[", `{"a":1}`, `[{"id":"aa","user":"root@pam","created":4000000000,"hash":"x"},{"id":1}]`, "\x00\xff"} {
		dir := t.TempDir()
		_ = os.WriteFile(filepath.Join(dir, file), []byte(b), 0o600)
		s, err := Load(dir)
		if s == nil || err == nil {
			t.Fatalf("%q: %v", b, err)
		}
		if n := len(s.List()); n != 0 {
			t.Errorf("%q: 壊れたファイルから、接続が %d 個できた", b, n)
		}
		if x, _ := os.ReadFile(filepath.Join(dir, file+".bad")); string(x) != b {
			t.Errorf("%q: 残っていない", b)
		}
		_, tok, err := s.Create("a@pve")
		if err != nil {
			t.Fatal(err)
		}
		if s, err = Load(dir); err != nil {
			t.Fatal(err)
		}
		if _, ok := s.Find(tok); !ok {
			t.Errorf("%q: 作り直したものが使えない", b)
		}
	}
}
