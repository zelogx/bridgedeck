// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

// Package feed は、collector から web へ、1 行 1 件の JSON を Unix ソケットで渡す。
// 逆向きは、決まった形の短い要求（schema.Request）だけを受け付ける。
package feed

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"net"
	"os"
	"sync"
	"time"

	"github.com/zelogx/bridgedeck/internal/schema"
)

// 1 行の上限。flows.delta は 500 件で 100KB 程度の見込み
const MaxLine = 4 << 20

const maxClients = 8
const maxRequest = 64 << 10 // bridges.set・macs.set は NIC 1 枚あたり 30 バイトほど

type Server struct {
	ln      net.Listener
	mu      sync.Mutex
	clients map[*client]bool
	sticky  map[string][]byte // 接続した直後に渡す行（種類ごとに最後の 1 行）
	order   []string          // sticky を渡す順。最初に送った順にそろえる
	request func(schema.Request)
}

type client struct {
	conn net.Conn
	ch   chan []byte
}

// Listen は、所有者とグループだけが使えるソケットを作る。要求が来たら request を呼ぶ。
func Listen(path string, request func(schema.Request)) (*Server, error) {
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o660); err != nil {
		ln.Close()
		return nil, err
	}
	s := &Server{ln: ln, clients: map[*client]bool{}, sticky: map[string][]byte{}, request: request}
	go s.accept()
	return s, nil
}

func (s *Server) accept() {
	for {
		conn, err := s.ln.Accept()
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil {
			time.Sleep(100 * time.Millisecond)
			continue
		}
		c := &client{conn, make(chan []byte, 16)}
		s.mu.Lock()
		if len(s.clients) >= maxClients {
			s.mu.Unlock()
			conn.Close()
			continue
		}
		s.clients[c] = true
		for _, k := range s.order {
			c.ch <- s.sticky[k]
		}
		s.mu.Unlock()
		go s.write(c)
		go s.read(c)
	}
}

// 形の合わない要求を送ってきた相手は切る
func (s *Server) read(c *client) {
	defer s.drop(c)
	sc := bufio.NewScanner(c.conn)
	sc.Buffer(make([]byte, 0, 1024), maxRequest)
	for sc.Scan() {
		var r schema.Request
		d := json.NewDecoder(bytes.NewReader(sc.Bytes()))
		d.DisallowUnknownFields()
		if d.Decode(&r) != nil || r.Schema != schema.Version || r.Type != "dns_names.set" && r.Type != "bridges.set" && r.Type != "macs.set" && r.Type != "nft.get" {
			return
		}
		s.request(r)
	}
}

func (s *Server) write(c *client) {
	defer s.drop(c)
	for b := range c.ch {
		_ = c.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
		if _, err := c.conn.Write(b); err != nil {
			return
		}
	}
}

func (s *Server) drop(c *client) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.clients[c] {
		delete(s.clients, c)
		close(c.ch)
	}
	c.conn.Close()
}

// Send は、つながっている相手すべてに渡す。読むのが遅い相手は待たずに切る。
// sticky に名前を付けた行は、後からつながった相手にも最初に渡す。
func (s *Server) Send(v any, sticky string) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	s.mu.Lock()
	defer s.mu.Unlock()
	if sticky != "" {
		if s.sticky[sticky] == nil {
			s.order = append(s.order, sticky)
		}
		s.sticky[sticky] = b
	}
	for c := range s.clients {
		select {
		case c.ch <- b:
		default:
			delete(s.clients, c)
			close(c.ch)
			c.conn.Close()
		}
	}
	return nil
}

func (s *Server) Close() { s.ln.Close() }

// Client は、collector につなぎ、切れたらつなぎ直す。
type Client struct {
	Up   func(bool)   // つながった、切れた
	Line func([]byte) // 1 行届いた

	mu   sync.Mutex
	conn net.Conn
}

var ErrDown = errors.New("not connected to the collector")

func (c *Client) set(conn net.Conn) {
	c.mu.Lock()
	c.conn = conn
	c.mu.Unlock()
}

// Request は、collector に要求を送る。
func (c *Client) Request(r schema.Request) error {
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn == nil {
		return ErrDown
	}
	_ = c.conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
	_, err = c.conn.Write(append(b, '\n'))
	return err
}

func (c *Client) Run(ctx context.Context, path string) {
	var d net.Dialer
	for ctx.Err() == nil {
		conn, err := d.DialContext(ctx, "unix", path)
		if err == nil {
			c.set(conn)
			c.Up(true)
			stop := context.AfterFunc(ctx, func() { conn.Close() })
			sc := bufio.NewScanner(conn)
			sc.Buffer(make([]byte, 64<<10), MaxLine)
			for sc.Scan() {
				c.Line(append([]byte(nil), sc.Bytes()...))
			}
			stop()
			c.set(nil)
			conn.Close()
			c.Up(false)
		}
		select {
		case <-ctx.Done():
		case <-time.After(time.Second):
		}
	}
}
