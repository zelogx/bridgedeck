// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"time"

	"github.com/zelogx/bridgedeck/internal/auth"
	"github.com/zelogx/bridgedeck/internal/block"
)

// blocks は、止める側（bridgedeck-block）との間を受け持つ。
type blocks struct {
	c      *block.Client
	guests map[int]bool // 止める対象にできるゲスト。空ならすべて
	last   []byte       // 最後に配った規則（JSON）
	down   bool
	rules  []block.Rule
	gone   map[int]int64 // 規則を作った後に消されたゲスト → 消された時刻。watchRecreated が調べる
}

type blockStatus struct {
	Enabled bool          `json:"enabled"`
	Guests  []int         `json:"guests"`
	Rules   []block.Rule  `json:"rules"`
	Gone    map[int]int64 `json:"gone,omitempty"` // 番号 → 消された時刻。これより古い規則は、前のゲストへのもの
}

// h.mu を持って呼ぶ。始めた人の名前は、ブロックできる人にだけ渡す
func (h *hub) blockStatus(s *auth.Session) []byte {
	b := h.blocks
	if b == nil {
		return envelope("block.status", blockStatus{Guests: []int{}, Rules: []block.Rule{}})
	}
	out := blockStatus{Gone: b.gone, Enabled: !b.down, Guests: []int{}, Rules: make([]block.Rule, 0, len(b.rules))}
	for g := range b.guests {
		out.Guests = append(out.Guests, g)
	}
	for _, r := range b.rules {
		if !s.CanBlock() {
			r.By = ""
		}
		out.Rules = append(out.Rules, r)
	}
	return envelope("block.status", out)
}

// refreshBlocks は、いまの規則を読み、変わっていれば全員に配る。
func (h *hub) refreshBlocks() {
	l, err := h.blocks.c.Rules()
	b, _ := json.Marshal(l)
	h.mu.Lock()
	defer h.mu.Unlock()
	if down := err != nil; down == h.blocks.down && bytes.Equal(b, h.blocks.last) {
		return
	}
	h.blocks.down, h.blocks.last, h.blocks.rules = err != nil, b, l
	h.shareBlocks()
}

// shareBlocks は、いまの規則を全員に配る。h.mu を持って呼ぶ
func (h *hub) shareBlocks() {
	for _, can := range []bool{false, true} {
		var some *auth.Session
		for _, s := range h.browsers {
			if s.CanBlock() == can {
				some = s
			}
		}
		if some != nil {
			h.sendTo(h.blockStatus(some), func(s *auth.Session) bool { return s.CanBlock() == can })
		}
	}
}

func (h *hub) watchBlocks() {
	for range time.Tick(2 * time.Second) {
		h.refreshBlocks()
	}
}

// protected は、止めると自分が困る相手が範囲に入っていないかを確かめる。
func (h *hub) protected(p netip.Prefix) error {
	h.mu.Lock()
	mine := append([]string{}, h.mine...)
	h.mu.Unlock()
	for _, s := range mine {
		if a, err := netip.ParseAddr(s); err == nil && p.Contains(a) {
			return errors.New("cannot block: the range contains your own public IP")
		}
	}
	if h.auth != nil {
		for _, s := range h.auth.IPs() {
			if a, err := netip.ParseAddr(s); err == nil && p.Contains(a) {
				return errors.New("cannot block: the range contains the IP of someone who is logged in")
			}
		}
	}
	return nil
}

func (h *hub) blockRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/blocks/preview", h.block(func(w http.ResponseWriter, r *http.Request) {
		p, err := block.Clean(r.URL.Query().Get("net"))
		if err == nil {
			err = h.protected(p)
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		h.mu.Lock()
		v := h.tally.Preview(p)
		h.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v)
	}))
	act := func(op, name string, make func(http.ResponseWriter, *http.Request) (block.Rule, string, bool)) http.HandlerFunc {
		return h.block(func(w http.ResponseWriter, r *http.Request) {
			rule, text, ok := make(w, r)
			if !ok {
				return
			}
			err := h.blocks.c.Do(op, block.Request{Rule: rule, By: who(r).User})
			if err != nil {
				text += " (failed: " + err.Error() + ")"
			}
			h.audit(r, name, text)
			if errors.Is(err, block.ErrDown) {
				http.Error(w, err.Error(), http.StatusServiceUnavailable)
				return
			}
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			h.refreshBlocks()
			w.WriteHeader(http.StatusAccepted)
		})
	}
	mux.HandleFunc("POST /api/blocks", act("add", "blocked", func(w http.ResponseWriter, r *http.Request) (x block.Rule, text string, ok bool) {
		var q struct {
			Net     string
			VMID    int
			RST     bool
			Seconds int64
		}
		if !readJSON(w, r, &q) {
			return
		}
		p, err := block.Clean(q.Net)
		if err == nil {
			err = h.protected(p)
		}
		if err == nil && (q.Seconds < 0 || q.Seconds > block.MaxSeconds) {
			err = errors.New("invalid expiry")
		}
		if err == nil && q.VMID != 0 && len(h.blocks.guests) > 0 && !h.blocks.guests[q.VMID] {
			err = errors.New("that guest is not covered by blocking")
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		x = block.Rule{Net: p.String(), VMID: q.VMID, RST: q.RST}
		until := "no expiry"
		if q.Seconds > 0 {
			x.Until = time.Now().Unix() + q.Seconds
			until = fmt.Sprintf("%d s", q.Seconds)
		}
		return x, fmt.Sprintf("%s guest %d (0 = all) RST=%v %s", p, q.VMID, q.RST, until), true
	}))
	mux.HandleFunc("POST /api/blocks/delete", act("remove", "unblocked", func(w http.ResponseWriter, r *http.Request) (x block.Rule, text string, ok bool) {
		var q block.ID
		if !readJSON(w, r, &q) {
			return
		}
		return block.Rule{Net: q.Net, VMID: q.VMID}, fmt.Sprintf("%q guest %d", q.Net, q.VMID), true
	}))
	mux.HandleFunc("POST /api/blocks/clear", act("clear", "removed all blocks", func(http.ResponseWriter, *http.Request) (block.Rule, string, bool) {
		return block.Rule{}, "", true
	}))
}
