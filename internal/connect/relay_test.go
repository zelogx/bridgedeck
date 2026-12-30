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
	"sync/atomic"
	"testing"
	"time"
)

// 合言葉は、決めた相手だけに送る。証明書が違う相手や、転送の先には送らない。画面にも、エラーにも出さない
func TestRelayKeepsToken(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node がない")
	}
	var got atomic.Int32
	other := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { got.Add(1) }))
	other.Config.ErrorLog = nil
	other.StartTLS()
	defer other.Close()
	first := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/mcp", http.StatusTemporaryRedirect)
	}))
	defer first.Close()
	run := func(srv *httptest.Server, ca string) string {
		u, _ := url.Parse(srv.URL)
		b, err := Target{Node: "x", Host: u.Hostname(), Port: u.Port(), Name: "example.com", CA: ca, Token: "secret-token", Version: "1",
			Offline: map[string]json.RawMessage{}, Versions: []string{"a"}}.Bundle(time.Now())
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
		c := exec.Command(node, filepath.Join(dir, "server/index.js"))
		c.Stdin = strings.NewReader("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"diagnose\"}}\n")
		out, err := c.CombinedOutput()
		if err != nil {
			t.Fatal(err, string(out))
		}
		if strings.Contains(string(out), "secret") {
			t.Error("合言葉が出ている", string(out))
		}
		return string(out)
	}
	own := func(s *httptest.Server) string {
		return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw}))
	}
	if s := run(first, own(first)); !strings.Contains(s, "HTTP 307") {
		t.Error("転送:", s)
	}
	// 別の認証局だけを信用しているときに、知らない相手が出てきた
	wrong, err := os.ReadFile("testdata/other-ca.pem")
	if err != nil {
		t.Fatal(err)
	}
	if s := run(other, string(wrong)); !strings.Contains(s, "not the expected one") {
		t.Error("証明書が違う:", s)
	}
	if n := got.Load(); n != 0 {
		t.Error("ほかの相手に、要求が届いた", n)
	}
}
