// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/zelogx/bridgedeck/internal/auth"
	"github.com/zelogx/bridgedeck/internal/nft"
	"github.com/zelogx/bridgedeck/internal/schema"
)

const maxFull = 200_000 // AI に全部を渡すときの上限（文字）

// ruleset は、いま効いている nftables のルールを、特権のある collector に聞く。
func (h *hub) ruleset(ctx context.Context) (schema.NFTRuleset, error) {
	c := make(chan schema.NFTRuleset, 1)
	h.mu.Lock()
	h.nftWait = append(h.nftWait, c)
	h.mu.Unlock()
	defer func() {
		h.mu.Lock()
		h.nftWait = slices.DeleteFunc(h.nftWait, func(x chan schema.NFTRuleset) bool { return x == c })
		h.mu.Unlock()
	}()
	if err := h.collector.Request(schema.Request{Schema: schema.Version, Type: "nft.get"}); err != nil {
		return schema.NFTRuleset{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	select {
	case x := <-c:
		if x.Error != "" {
			return x, errors.New(x.Error)
		}
		return x, nil
	case <-ctx.Done():
		return schema.NFTRuleset{}, errors.New("no answer from the collector")
	}
}

// h.mu を持って呼ぶ。待っている全員に渡す
func (h *hub) gotRuleset(b []byte) {
	var r struct{ Data schema.NFTRuleset }
	if json.Unmarshal(b, &r) != nil {
		return
	}
	for _, c := range h.nftWait {
		c <- r.Data
	}
	h.nftWait = nil
}

// nftables は、ルール全体を返す。長いので、AI が望んだときだけ。人が書いた注釈は除く。
func (h *hub) nftables(w http.ResponseWriter, r *http.Request) {
	x, err := h.ruleset(r.Context())
	if err != nil {
		http.Error(w, "cannot read the nftables rules", http.StatusBadGateway)
		return
	}
	s := nft.Clean(x.Text)
	if len(s) > maxFull {
		s, x.Cut = strings.ToValidUTF8(s[:maxFull], ""), true
	}
	if strings.TrimSpace(s) == "" { // 読めなかったのではなく、本当に 0 件
		s = "# Read successfully: no nftables rules are loaded on this host. Either the firewall is off, or it is the iptables version of the PVE firewall, whose rules are not shown here\n"
	}
	if x.Cut {
		s += "\n# The rest was cut here because it is too long\n"
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = io.WriteString(w, s)
}

// compare は、設定から出した答えに、実際に効いているルールを添える。食い違えば、実際のほうを答えにする。
func compare(p *schema.FirewallPath, r *nft.Ruleset, q auth.PathQuery) {
	find := func(ip netip.Addr) (nic, bridge string) {
		for _, n := range q.NICs {
			if slices.Contains(n.IPs, ip.String()) {
				return n.Host, n.Bridge
			}
		}
		return "", ""
	}
	in, inBr := find(q.From)
	out, outBr := find(q.To)
	one := inBr != "" && inBr == outBr
	base := nft.Query{From: q.From, To: q.To, Proto: q.Proto, Port: q.Port}
	add := func(hook, where, chain string, families []string, x nft.Query) {
		got := r.Walk(chain, families, x)
		act := strings.ToUpper(got.Action)
		if got.Action == "unsure" {
			act = "unsure"
		}
		i := slices.IndexFunc(p.Stages, func(s schema.FirewallStage) bool { return s.Hook == hook })
		if i < 0 {
			if act == "DROP" || act == "REJECT" { // PVE の設定にないもの。手で足したルールなど
				p.Stages = append(p.Stages, schema.FirewallStage{Hook: hook, Where: "loaded nftables rules, " + where, Result: act, Reason: "a rule that the PVE settings do not explain", Loaded: &schema.Loaded{Result: act, Lines: got.Lines}})
			}
			return
		}
		if hook == "vnet" && len(got.Lines) == 0 { // この段の chain を見つけられなかった
			return
		}
		s := &p.Stages[i]
		s.Loaded = &schema.Loaded{Result: act, Lines: got.Lines}
		if act == "unsure" || act == s.Result {
			return
		}
		if s.Result != "unsure" {
			s.Loaded.Differs = "The settings give " + s.Result + ", but the rules loaded in the kernel give " + act + ". The loaded rules are what happens. The settings may not be applied yet, or someone added rules by hand"
		}
		s.Result, s.Reason = act, "the loaded nftables rules"
	}
	if in != "" {
		x := base
		x.In = in
		add("out", "out of the guest", "prerouting", []string{"bridge"}, x)
	}
	if one {
		x := base
		x.In, x.Out, x.InBridge, x.OutBrg = in, out, inBr, outBr
		add("vnet", "inside the bridge", "forward", []string{"bridge"}, x)
	} else if q.Routed || !q.Known {
		x := base
		x.In, x.Out = inBr, outBr
		add("forward", "forward", "forward", []string{"inet", "ip", "ip6"}, x)
	}
	if out != "" {
		x := base
		x.Out = out
		add("in", "into the guest", "postrouting", []string{"bridge"}, x)
	}
	auth.Decide(p)
}
