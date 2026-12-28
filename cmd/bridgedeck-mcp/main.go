// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

// bridgedeck-mcp は、AI のための MCP サーバー（標準入出力）。bridgedeck mcp から、特権を捨てて起動する。
// 見るだけの答えを Bridgedeck のソケットから読んで渡す。コマンドは実行しない。
package main

import (
	"context"
	"errors"
	"flag"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"time"

	"github.com/zelogx/bridgedeck/internal/mcp"
	"github.com/zelogx/bridgedeck/internal/version"
)

func main() {
	version.Handle()
	socket := flag.String("socket", "/run/bridgedeck-web/diagnose.sock", "Bridgedeck's local socket")
	guide := flag.String("guide", "/usr/share/doc/bridgedeck/COUNTING.md", "text returned by the explain tool")
	flag.Parse()
	log.SetFlags(0) // 標準出力は MCP だけに使う。log は標準エラーに出る
	if os.Geteuid() == 0 {
		log.Fatal("do not run this as root; use: bridgedeck mcp")
	}
	c := http.Client{Timeout: 45 * time.Second, Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", *socket)
	}}}
	s := mcp.Server{
		Version: version.V,
		Guide:   func() ([]byte, error) { return os.ReadFile(*guide) },
		Get: func(ctx context.Context, path string) ([]byte, error) {
			r, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://localhost"+path, nil)
			if err != nil {
				return nil, err
			}
			r.Header.Set("User-Agent", mcp.Agent) // 画面の「AI が見ているもの」に出るように
			w, err := c.Do(r)
			if err != nil {
				return nil, err
			}
			defer w.Body.Close()
			if w.StatusCode != http.StatusOK {
				return nil, errors.New(w.Status)
			}
			return io.ReadAll(io.LimitReader(w.Body, 4<<20))
		},
	}
	if err := s.Serve(context.Background(), os.Stdin, os.Stdout); err != nil {
		log.Fatal(err)
	}
}
