// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

package main

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func bodyServer(t *testing.T, h http.HandlerFunc) *httptest.Server {
	old := bodyWait
	bodyWait = 300 * time.Millisecond
	s := httptest.NewServer(bodies(h))
	t.Cleanup(func() { s.Close(); bodyWait = old })
	return s
}

// 本文を送りかけて黙る相手は、中身の処理に進まずに切る
func TestBodyStalled(t *testing.T) {
	s := bodyServer(t, func(http.ResponseWriter, *http.Request) { t.Error("本文がそろう前に進んだ") })
	for _, head := range []string{"Content-Length: 100", "Transfer-Encoding: chunked"} {
		c, err := net.Dial("tcp", s.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(c, "POST / HTTP/1.1\r\nHost: x\r\n%s\r\n\r\n5\r\n{\"", head)
		_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
		b, err := io.ReadAll(c)
		if err != nil || !strings.HasPrefix(string(b), "HTTP/1.1 408") {
			t.Errorf("%s: 切られなかった: %q %v", head, b, err)
		}
		_ = c.Close()
	}
}

func TestBodyTooLarge(t *testing.T) {
	s := bodyServer(t, func(http.ResponseWriter, *http.Request) { t.Error("大きすぎる本文で進んだ") })
	r, err := http.Post(s.URL, "text/plain", strings.NewReader(strings.Repeat("a", maxBody+1)))
	if err != nil {
		t.Fatal(err)
	}
	defer r.Body.Close()
	if r.StatusCode != http.StatusRequestEntityTooLarge {
		t.Error(r.Status)
	}
}

// 本文がそろった後は、答えるのに時間がかかっても、途中でやめない。同じ接続の次の要求も通る
func TestBodyThenSlowAnswer(t *testing.T) {
	s := bodyServer(t, func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		select {
		case <-r.Context().Done():
			t.Error("途中でやめた")
		case <-time.After(700 * time.Millisecond):
		}
		_, _ = w.Write(b)
	})
	for i := range 2 {
		r, err := http.Post(s.URL, "text/plain", strings.NewReader(strings.Repeat("a", maxBody)))
		if err != nil {
			t.Fatal(i, err)
		}
		b, err := io.ReadAll(r.Body)
		_ = r.Body.Close()
		if err != nil || len(b) != maxBody {
			t.Error(i, len(b), err)
		}
	}
}
