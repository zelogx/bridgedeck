// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

package auth

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// PVE に聞けない理由を、ログイン画面とログに出す。画面には決まった文だけ、元のエラーはログだけ。
func TestWhy(t *testing.T) {
	reply := func(code int, body string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(code); fmt.Fprint(w, body) }
	}
	for name, c := range map[string]struct {
		h     http.HandlerFunc
		setup func(t *testing.T, s *httptest.Server, p *PVE, dir string) *PVE
		want  outage
		inLog string
	}{
		"独自の証明書": {h: reply(200, `{"data":[{"realm":"pam"}]}`), want: errCert, inLog: "unknown authority", setup: func(t *testing.T, s *httptest.Server, _ *PVE, dir string) *PVE {
			// 本物の PVE の CA の代わりに、関係のない自己署名の証明書を信用させる
			_ = os.WriteFile(filepath.Join(dir, "ca.pem"), selfSigned(t), 0o600)
			p, err := NewPVE(s.URL, dir)
			if err != nil {
				t.Fatal(err)
			}
			return p
		}},
		"止まっている": {h: reply(200, ""), want: errRefused, inLog: "connection refused", setup: func(_ *testing.T, s *httptest.Server, p *PVE, _ string) *PVE { s.Close(); return p }},
		"すぐ切る": {h: reply(200, ""), want: errClosed, setup: func(t *testing.T, _ *httptest.Server, _ *PVE, dir string) *PVE {
			l, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = l.Close() })
			go func() {
				for {
					c, err := l.Accept()
					if err != nil {
						return
					}
					_ = c.Close()
				}
			}()
			p, err := NewPVE("https://"+l.Addr().String(), dir)
			if err != nil {
				t.Fatal(err)
			}
			return p
		}},
		"返事が遅い": {h: func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() }, want: errSlow, setup: func(_ *testing.T, _ *httptest.Server, p *PVE, _ string) *PVE {
			p.c.Timeout = 100 * time.Millisecond
			return p
		}},
		"トークンが無効":  {h: reply(401, ""), want: errUnauthorized, inLog: "401"},
		"奥が止まっている": {h: reply(595, ""), want: errDaemon, inLog: "595"},
		"500":      {h: reply(500, ""), want: errStatus, inLog: "Internal Server Error"},
		"HTML":     {h: reply(200, "<html>"), want: errForm},
		"空の一覧":     {h: reply(200, `{"data":null}`), want: errForm},
	} {
		t.Run(name, func(t *testing.T) {
			s := httptest.NewUnstartedServer(c.h)
			s.Config.ErrorLog = log.New(io.Discard, "", 0)
			s.StartTLS()
			defer s.Close()
			dir := t.TempDir()
			_ = os.WriteFile(filepath.Join(dir, "ca.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw}), 0o600)
			_ = os.WriteFile(filepath.Join(dir, "token"), []byte("t@pve!x=secret"), 0o600)
			p, err := NewPVE(s.URL, dir)
			if err != nil {
				t.Fatal(err)
			}
			if c.setup != nil {
				p = c.setup(t, s, p, dir)
			}
			var out bytes.Buffer
			log.SetOutput(&out)
			defer log.SetOutput(os.Stderr)
			m := New(p)
			for range 3 { // 何度開いても、ログは 1 行
				w := httptest.NewRecorder()
				m.Realms(w, httptest.NewRequest("GET", "/api/realms", nil))
				var f failure
				if err := json.Unmarshal(w.Body.Bytes(), &f); err != nil || w.Code != http.StatusServiceUnavailable || f.Error != string(c.want) {
					t.Errorf("%d %q、期待は %q", w.Code, f.Error, c.want)
				}
			}
			got := out.String()
			if strings.Count(got, "\n") != 1 || !strings.Contains(got, string(c.want)) || !strings.Contains(got, c.inLog) || strings.Contains(got, "secret") || strings.Contains(got, "pve.invalid") {
				t.Errorf("ログ: %q", got)
			}
		})
	}
}

func selfSigned(t *testing.T) []byte {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "other CA"}, NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true}
	b, err := x509.CreateCertificate(rand.Reader, c, c, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: b})
}

// 画面が閉じられただけのときは、ログに書かない
func TestWhyCanceled(t *testing.T) {
	s := httptest.NewTLSServer(http.NotFoundHandler())
	defer s.Close()
	var out bytes.Buffer
	log.SetOutput(&out)
	defer log.SetOutput(os.Stderr)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := against(s).realms(ctx); err == nil || out.Len() > 0 {
		t.Error(err, out.String())
	}
}

// ログインの途中で PVE が止まったときも、同じ理由を出す
func TestWhyLogin(t *testing.T) {
	s := httptest.NewTLSServer(http.NotFoundHandler())
	p := against(s)
	s.Close()
	log.SetOutput(io.Discard)
	defer log.SetOutput(os.Stderr)
	if w := enter(New(p), "192.0.2.1"); w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), "pveproxy is running") {
		t.Error(w.Code, w.Body)
	}
}
