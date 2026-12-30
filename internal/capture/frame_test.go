// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

package capture

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"strings"
	"testing"
)

func TestFrames(t *testing.T) {
	var b bytes.Buffer
	if WriteFrame(&b, FrameData, make([]byte, maxFrame+1)) == nil || b.Len() != 0 {
		t.Error("大きすぎる枠を書いた")
	}
	if err := WriteFrame(&b, FrameEnd, []byte("abc")); err != nil {
		t.Fatal(err)
	}
	if k, x, err := ReadFrame(&b); k != FrameEnd || string(x) != "abc" || err != nil {
		t.Error(k, x, err)
	}
	for _, s := range []string{"", "D\x00", "D\xff\xff\xff\xff", "D\x00\x00\x00\x05ab"} {
		if _, _, err := ReadFrame(strings.NewReader(s)); err == nil {
			t.Errorf("%q を読めた", s)
		}
	}
}

// pcap の形がおかしいとき。大きさをうのみにしてメモリを取らない
func TestCopyOdd(t *testing.T) {
	h := make([]byte, pcapHeader)
	binary.LittleEndian.PutUint32(h, 0xa1b2c3d4)
	h[20] = 1
	p := func(n uint32, body string) string {
		x := make([]byte, packetHeader)
		binary.LittleEndian.PutUint32(x[8:], n)
		return string(x) + body
	}
	n := 0
	count := func([]byte) error { n++; return nil }
	for name, c := range map[string]struct {
		in   string
		ok   bool
		want int
	}{
		"空": {"", false, 0}, "別の形": {strings.Repeat("x", 24), false, 0}, "大きすぎる": {string(h) + p(1<<30, ""), false, 1},
		"途中で切れた": {string(h) + p(2, "ab") + p(9, "ab"), true, 2}, "見出しだけ": {string(h), true, 1},
	} {
		n = 0
		if err := Copy(strings.NewReader(c.in), false, count); (err == nil) != c.ok || n != c.want {
			t.Error(name, err, n)
		}
	}
	bad := errors.New("x")
	if err := Copy(io.MultiReader(bytes.NewReader(h), strings.NewReader(p(2, "ab"))), false, func([]byte) error { return bad }); err != bad {
		t.Error(err)
	}
	r := Request{VMID: 1, NIC: "net0", By: strings.Repeat("a", 5000)}
	if r.Check() == nil {
		t.Error("長すぎる名前を受け付けた")
	}
}

// IPv6 の断片の見出しを、読み違えない
func TestSplitFragment(t *testing.T) {
	b := make([]byte, 14+40+8+8)
	binary.BigEndian.PutUint16(b[12:], 0x86dd)
	b[14+6], b[54] = 44, 17
	if l := Split(b); l.Frag || l.Proto != 17 || l.L4 != 62 || l.End != 70 {
		t.Errorf("最初の断片 %+v", l)
	}
	binary.BigEndian.PutUint16(b[56:], 8)
	if l := Split(b); !l.Frag || l.L4 != 0 || l.End != 62 {
		t.Errorf("続きの断片 %+v", l)
	}
	for n := range len(b) { // どこで切れていても、はみ出さない
		if l := Split(b[:n]); l.End > n {
			t.Error(n, l)
		}
	}
}
