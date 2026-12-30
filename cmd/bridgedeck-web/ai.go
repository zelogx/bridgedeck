// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

package main

import (
	"encoding/json"
	"log"
	"slices"
	"time"

	"github.com/zelogx/bridgedeck/internal/auth"
	"github.com/zelogx/bridgedeck/internal/mcp"
	"github.com/zelogx/bridgedeck/internal/schema"
)

const (
	maxAICalls = 50
	maxAIItems = 20 // 1 回の答えから、画面に渡す数
)

// aiLog は、AI が道具を呼んだ記録。メモリだけに、直近の分を持つ。
type aiLog struct {
	calls []schema.AICall
	last  uint64
	fixed map[string]map[string]bool // 接続 → 前の答えで「直った」と伝えたもの
}

func (h *hub) sees(c schema.AICall) func(*auth.Session) bool {
	return func(s *auth.Session) bool { return s.CanCapture() || c.User != "" && c.User == s.User }
}

// h.mu を持って呼ぶ。自分の接続の分だけ。キャプチャできる人には、全員の分
func (h *hub) aiCalls(s *auth.Session) []byte {
	l := []schema.AICall{}
	for _, c := range h.ai.calls {
		if h.sees(c)(s) {
			l = append(l, c)
		}
	}
	return envelope("ai.calls", schema.AICalls{Calls: l})
}

// aiBegin は、AI に道具を呼ばれたことを記録し、画面に知らせる。返す関数に、答えを渡して終える。
func (h *hub) aiBegin(conn, user, tool string, wait int) func([]byte, error) {
	start := time.Now()
	h.mu.Lock()
	h.ai.last++
	c := schema.AICall{ID: h.ai.last, Conn: conn, User: user, Tool: tool, Wait: wait, Started: start.UnixMilli()}
	h.ai.calls = append(h.ai.calls, c)
	if n := len(h.ai.calls) - maxAICalls; n > 0 {
		h.ai.calls = slices.Delete(h.ai.calls, 0, n)
	}
	h.sendTo(envelope("ai.call", c), h.sees(c))
	h.mu.Unlock()
	return func(b []byte, err error) {
		h.mu.Lock()
		defer h.mu.Unlock()
		c.Done, c.Failed, c.Took = true, err != nil, time.Since(start).Milliseconds()
		if err == nil {
			h.summarize(&c, b)
		}
		if i := slices.IndexFunc(h.ai.calls, func(x schema.AICall) bool { return x.ID == c.ID }); i >= 0 {
			h.ai.calls[i] = c
		}
		h.sendTo(envelope("ai.call", c), h.sees(c))
		log.Printf("AI connection %q: %q wait=%d: count=%d recovered=%d, %d ms, error=%v", c.Conn, c.Tool, c.Wait, c.Count, len(c.Recovered), c.Took, c.Failed)
	}
}

// h.mu を持って呼ぶ。AI に渡した答えから、画面に出す分だけを抜き出す
func (h *hub) summarize(c *schema.AICall, b []byte) {
	switch c.Tool {
	case "network":
		var n schema.Network
		if json.Unmarshal(b, &n) == nil {
			c.Count = len(n.NICs)
		}
	case "firewall":
		var f schema.FirewallPath
		if json.Unmarshal(b, &f) == nil {
			for _, s := range f.Stages {
				c.Count += len(s.Rules) + s.More
			}
		}
	case "diagnose":
		var d schema.Diagnosis
		if json.Unmarshal(b, &d) != nil {
			return
		}
		c.Count, c.Tried = len(d.Problems), d.Tried
		for _, p := range d.Problems[:min(len(d.Problems), maxAIItems)] {
			x := schema.AIProblem{Client: p.Client, From: p.From, Dst: p.Dst, Port: p.Port, Kind: p.Kind, At: p.At, To: p.To, Path: []int{}}
			for _, s := range p.Path {
				if len(x.Path) == 0 || x.Path[len(x.Path)-1] != s.VMID {
					x.Path = append(x.Path, s.VMID)
				}
			}
			c.Problems = append(c.Problems, x)
		}
		// recovered には前に直ったものも残るので、この接続にとって新しいものだけを出す
		now, before := map[string]bool{}, h.ai.fixed[c.Conn]
		for _, r := range d.Recovered {
			k, _ := json.Marshal([]any{r.Client, r.Dst, r.Port})
			now[string(k)] = true
			if !before[string(k)] && len(c.Recovered) < maxAIItems {
				c.Recovered = append(c.Recovered, r)
			}
		}
		if h.ai.fixed == nil {
			h.ai.fixed = map[string]map[string]bool{}
		}
		h.ai.fixed[c.Conn] = now
	}
}

// overSSH は、bridgedeck mcp（SSH の先の AI）から来た要求か。人が打った bridgedeck diagnose と分ける。
func overSSH(agent string) bool { return agent == mcp.Agent }
