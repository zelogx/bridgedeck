// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

package block

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"strings"
	"time"
)

// Request は、足す（add）・外す（remove）・全部外す（clear）の依頼。
type Request struct {
	Rule Rule   `json:"rule"`
	By   string `json:"by"` // 頼んだ人（web の申告。記録のため）
}

func (e *Engine) Handler() http.Handler {
	mux := http.NewServeMux()
	read := func(w http.ResponseWriter, r *http.Request) (q Request, ok bool) {
		d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
		d.DisallowUnknownFields()
		if d.Decode(&q) != nil || len(q.By) > 200 {
			http.Error(w, "malformed request", http.StatusBadRequest)
			return q, false
		}
		return q, true
	}
	done := func(w http.ResponseWriter, err error) {
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
	mux.HandleFunc("GET /rules", func(w http.ResponseWriter, _ *http.Request) { _ = json.NewEncoder(w).Encode(e.List()) })
	mux.HandleFunc("POST /add", func(w http.ResponseWriter, r *http.Request) {
		q, ok := read(w, r)
		if !ok {
			return
		}
		q.Rule.By = q.By
		err := e.Add(q.Rule)
		log.Printf("audit user=%q op=\"block\" target=%q rst=%v until=%d err=%q", q.By, q.Rule.Net, q.Rule.RST, q.Rule.Until, text(err))
		done(w, err)
	})
	mux.HandleFunc("POST /remove", func(w http.ResponseWriter, r *http.Request) {
		q, ok := read(w, r)
		if !ok {
			return
		}
		out, err := e.Remove(func(x Rule) bool { return x.ID() == q.Rule.ID() })
		if err == nil && len(out) == 0 {
			err = errors.New("no such rule")
		}
		log.Printf("audit user=%q op=\"unblock\" target=%q err=%q", q.By, q.Rule.Net, text(err))
		done(w, err)
	})
	mux.HandleFunc("POST /clear", func(w http.ResponseWriter, r *http.Request) {
		q, ok := read(w, r)
		if !ok {
			return
		}
		out, err := e.Remove(func(Rule) bool { return true })
		log.Printf("audit user=%q op=\"unblock all\" target=\"%d rules\" err=%q", q.By, len(out), text(err))
		done(w, err)
	})
	return mux
}

// text は、エラーの文。依頼に書かれた文字列が入りうるので、記録するときは %q で書く（改行で、偽の行を作れないように）。
func text(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// Expire は、期限の過ぎた規則を一覧からも消す（止めるのは、eBPF が期限どおりにやめている）。
func (e *Engine) Expire() {
	now := e.now().Unix()
	out, err := e.Remove(func(r Rule) bool { return r.Until != 0 && r.Until <= now })
	if err != nil {
		log.Print("removing expired rules: ", err)
	}
	for _, r := range out {
		log.Printf("audit user=%q op=\"expired\" target=%q hits=%d", r.By, r.Net, r.Hits)
	}
}

// Client は、bridgedeck-block に頼む側。
type Client struct{ c http.Client }

func Dial(socket string) *Client {
	return &Client{http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{MaxIdleConns: 2, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "unix", socket)
	}}}}
}

var ErrDown = errors.New("the blocking service is not running")

func (c *Client) Rules() (l []Rule, err error) {
	r, err := c.c.Get("http://block/rules")
	if err != nil {
		return nil, ErrDown
	}
	defer r.Body.Close()
	return l, json.NewDecoder(io.LimitReader(r.Body, 4<<20)).Decode(&l)
}

func (c *Client) Do(op string, q Request) error {
	b, _ := json.Marshal(q)
	r, err := c.c.Post("http://block/"+op, "application/json", bytes.NewReader(b))
	if err != nil {
		return ErrDown
	}
	defer r.Body.Close()
	if r.StatusCode != http.StatusNoContent {
		b, _ := io.ReadAll(io.LimitReader(r.Body, 500))
		return errors.New(strings.TrimSpace(string(b)))
	}
	return nil
}
