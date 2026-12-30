// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

// Package geo は、IP の国と運営元（AS）を、手元のデータベースで調べる。外には問い合わせない。
// データは DB-IP Lite（CC BY 4.0）。結果を出す画面には、DB-IP へのリンクが必要。
package geo

import (
	"fmt"
	"net"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/oschwald/maxminddb-golang"

	"github.com/zelogx/bridgedeck/internal/num"
	"github.com/zelogx/bridgedeck/internal/schema"
)

type DB struct{ country, asn *maxminddb.Reader }

// Open は、dir の中の一番新しい dbip-country-lite-*.mmdb と dbip-asn-lite-*.mmdb を開く。
func Open(dir string) (*DB, error) {
	open := func(kind string) (*maxminddb.Reader, error) {
		l, err := filepath.Glob(filepath.Join(dir, "dbip-"+kind+"-lite-*.mmdb"))
		if err != nil {
			return nil, err
		}
		if len(l) == 0 {
			return nil, fmt.Errorf("no dbip-%[2]s-lite-*.mmdb in %[1]s", dir, kind)
		}
		sort.Strings(l) // 名前に年月が入っている
		return maxminddb.Open(l[len(l)-1])
	}
	c, err := open("country")
	if err != nil {
		return nil, err
	}
	a, err := open("asn")
	if err != nil {
		_ = c.Close()
		return nil, err
	}
	return &DB{c, a}, nil
}

// Built は、国のデータが作られた年月を返す。
func (d *DB) Built() string {
	return time.Unix(num.I64(uint64(d.country.Metadata.BuildEpoch)), 0).UTC().Format("2006-01")
}

// Lookup は、ip の国と運営元を返す。載っていない IP なら ok は false。
func (d *DB) Lookup(ip string) (g schema.Geo, ok bool) {
	a := net.ParseIP(ip)
	if a == nil || !a.IsGlobalUnicast() || a.IsPrivate() {
		return g, false
	}
	var c struct {
		Country struct {
			ISO string `maxminddb:"iso_code"`
		} `maxminddb:"country"`
	}
	var n struct {
		Num uint32 `maxminddb:"autonomous_system_number"`
		Org string `maxminddb:"autonomous_system_organization"`
	}
	_ = d.country.Lookup(a, &c)
	_ = d.asn.Lookup(a, &n)
	g = schema.Geo{IP: ip, Country: country(c.Country.ISO), ASN: n.Num, Org: clean(n.Org)}
	return g, g.Country != "" || g.ASN != 0
}

// 2 文字の国コードだけを通す。ZZ は「不明」の意味
func country(s string) string {
	if len(s) != 2 || s == "ZZ" || s[0] < 'A' || s[0] > 'Z' || s[1] < 'A' || s[1] > 'Z' {
		return ""
	}
	return s
}

// 組織名は外から来た文字列なので、制御文字を除き、長さを抑える
func clean(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return -1
	}, s)
	if r := []rune(s); len(r) > 80 {
		s = string(r[:80])
	}
	return strings.TrimSpace(s)
}
