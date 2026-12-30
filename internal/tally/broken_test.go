// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

package tally

import (
	"compress/gzip"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/zelogx/bridgedeck/internal/schema"
)

// 記録のファイルが、形は正しいが中身がおかしいとき。止まらず、使えるものは使い、使えなければ名前を変えて残す
func TestLoadOdd(t *testing.T) {
	const fine = `"version":1,"since":1,"total":{"syn":3}`
	for name, c := range map[string]struct {
		text string
		ok   bool
	}{
		"知らない版":   {`{"version":2}`, false},
		"時間が逆":    {`{` + fine + `,"hours":[{"t":7200,"syn":1},{"t":3600,"syn":1}]}`, false},
		"空の時間":    {`{` + fine + `,"hours":[null]}`, false},
		"gzip だけ": {``, false},
		"相手がない":   {`{` + fine + `}`, true},
		"空の相手":    {`{` + fine + `,"hours":[{"t":3600,"syn":1}],"sources":{"8.8.8.8":null,"8.8.4.4":{"s":2,"l":5}},"nets":{"8.8.8.0/24":null,"8.8.4.0/24":{}}}`, true},
	} {
		dir := t.TempDir()
		f, _ := os.Create(filepath.Join(dir, fileName))
		z := gzip.NewWriter(f)
		_, _ = z.Write([]byte(c.text))
		_ = z.Close()
		_ = f.Close()
		x, err := Load(dir, t0)
		if x == nil || (err == nil) != c.ok {
			t.Error(name, err)
			continue
		}
		x.Add([]schema.Flow{in("8.8.8.8", 22, 5), in("8.8.4.4", 23, 1)}, false, t0, where) // 読んだ後も、数え続けられる
		if n, want := x.Snapshot(t0).Windows["all"].Syn, map[bool]uint64{true: 9, false: 6}[c.ok]; n != want {
			t.Error(name, n, want)
		}
		if _, err := os.Stat(filepath.Join(dir, fileName+".bad")); (err == nil) == c.ok {
			t.Error(name, "よけたファイル", err)
		}
	}
}

// ブロックする前に見せる「この範囲から来たもの」
func TestPreview(t *testing.T) {
	x := New(t0)
	x.Add([]schema.Flow{in("8.8.8.8", 22, 5), in("8.8.8.9", 22, 2), in("8.8.9.9", 22, 9)}, false, t0, where)
	if p := x.Preview(netip.MustParsePrefix("8.8.8.0/24")); p.Sources != 2 || p.Syn != 7 || p.Answered != 0 || p.Last == 0 {
		t.Errorf("%+v", p)
	}
	if p := x.Preview(netip.MustParsePrefix("1.0.0.0/16")); p != (Preview{}) {
		t.Errorf("%+v", p)
	}
}
