// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

// Package block は、決めた相手から始まる TCP の接続を止める規則を扱う。
// 止めるのは bridgedeck-block だけ。web は、Unix ソケットの HTTP で頼む。
package block

import (
	"errors"
	"net/netip"
	"time"
)

const (
	MaxRules   = 1000
	minBits    = 16
	MaxSeconds = 366 * 24 * 3600
)

// Rule は、1 つの規則。Net と VMID の組で区別する。
type Rule struct {
	Net   string `json:"net"`   // 1.2.3.4/32、1.2.3.0/24 など
	VMID  int    `json:"vmid"`  // 0 ならすべてのゲスト
	RST   bool   `json:"rst"`   // false なら捨てる
	Since int64  `json:"since"` // UNIX 秒
	Until int64  `json:"until"` // UNIX 秒。0 なら期限なし
	By    string `json:"by"`
	Hits  uint64 `json:"hits"` // 止めた回数
}

type ID struct {
	Net  string `json:"net"`
	VMID int    `json:"vmid"`
}

func (r Rule) ID() ID { return ID{r.Net, r.VMID} }

var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// Clean は、範囲を確かめ、正規化した形を返す。頼む側と実行する側の両方で呼ぶ。
func Clean(s string) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return p, errors.New("malformed range")
	}
	p = p.Masked()
	a := p.Addr()
	switch {
	case !a.Is4():
		return p, errors.New("only IPv4 can be blocked for now")
	case p.Bits() < minBits:
		return p, errors.New("ranges wider than /16 cannot be blocked")
	case !a.IsGlobalUnicast() || a.IsPrivate() || cgnat.Contains(a) || a.As4()[0] == 0 || a.As4()[0] >= 224:
		return p, errors.New("only external addresses can be blocked, not the LAN")
	}
	return p, nil
}

func (r *Rule) Check(now time.Time) error {
	p, err := Clean(r.Net)
	if err != nil {
		return err
	}
	r.Net = p.String()
	if r.VMID < 0 || r.VMID > 999999999 {
		return errors.New("invalid guest")
	}
	if len(r.By) > 200 {
		return errors.New("the requesting user name is too long")
	}
	if r.Until != 0 && (r.Until <= now.Unix() || r.Until > now.Unix()+MaxSeconds) {
		return errors.New("invalid expiry")
	}
	return nil
}
