// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

// Package guests は、このホストの VM・CT の CPU の使用量と PSI を cgroup から読む。
// 誰でも読めるファイルだけを使うので、特権は要らない。
package guests

import (
	"math"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/zelogx/bridgedeck/internal/files"
	"github.com/zelogx/bridgedeck/internal/schema"
)

// Root は cgroup v2 の置き場所。
const Root = "/sys/fs/cgroup"

// PVE 9 での、VM・CT ごとの置き方
var places = [][2]string{{"lxc", ""}, {"qemu.slice", ".scope"}}

type sample struct {
	usec uint64
	at   time.Time
}

// CPU は、前に読んだ値との差から、使っているコアの数を出す。
type CPU struct {
	root string
	last map[int]sample
}

func NewCPU(root string) *CPU { return &CPU{root: root} }

// Reset は、前の値を捨てる。長く空いた間の平均を、今の値として出さないため。
func (c *CPU) Reset() { c.last = nil }

// Read は、前にも読めた VM・CT の分だけを、番号順に返す。
func (c *CPU) Read(now time.Time) []schema.GuestCPU {
	next := map[int]sample{}
	for id, u := range Usage(c.root) {
		next[id] = sample{u, now}
	}
	out := []schema.GuestCPU{}
	for id, n := range next {
		l, ok := c.last[id]
		us := n.at.Sub(l.at).Microseconds()
		if !ok || us <= 0 || n.usec < l.usec { // 再起動すると 0 に戻る
			continue
		}
		g := schema.GuestCPU{VMID: id, Used: math.Round(float64(n.usec-l.usec)/float64(us)*1000) / 1000}
		for _, p := range places { // VM と CT のどちらか、ある方が読める
			dir := filepath.Join(c.root, p[0], strconv.Itoa(id)+p[1])
			if w, ok := waiting(dir, "cpu.pressure"); ok {
				g.WaitCPU = w
				g.WaitIO, _ = waiting(dir, "io.pressure")
				g.WaitMem, _ = waiting(dir, "memory.pressure")
				break
			}
		}
		out = append(out, g)
	}
	c.last = next
	slices.SortFunc(out, func(a, b schema.GuestCPU) int { return a.VMID - b.VMID })
	return out
}

// Usage は、VM・CT ごとの、起動してから使った CPU 時間（マイクロ秒）。
func Usage(root string) map[int]uint64 {
	out := map[int]uint64{}
	for _, p := range places {
		dirs, _ := os.ReadDir(filepath.Join(root, p[0]))
		for _, d := range dirs {
			name, ok := strings.CutSuffix(d.Name(), p[1])
			id, err := strconv.Atoi(name)
			if !ok || err != nil || id <= 0 {
				continue
			}
			if u, ok := usage(filepath.Join(root, p[0], d.Name())); ok {
				out[id] = u
			}
		}
	}
	return out
}

func usage(dir string) (uint64, bool) {
	b, err := files.Read(dir, "cpu.stat")
	if err != nil {
		return 0, false
	}
	for l := range strings.Lines(string(b)) {
		if v, ok := strings.CutPrefix(l, "usage_usec "); ok {
			n, err := strconv.ParseUint(strings.TrimSpace(v), 10, 64)
			return n, err == nil
		}
	}
	return 0, false
}

// waiting は、PSI の「some avg10」（1 つ以上の処理が待たされていた時間の割合）を読む。
func waiting(dir, name string) (float64, bool) {
	b, err := files.Read(dir, name)
	if err != nil {
		return 0, false
	}
	line, _, _ := strings.Cut(string(b), "\n")
	for f := range strings.FieldsSeq(line) {
		if v, ok := strings.CutPrefix(f, "avg10="); ok {
			n, err := strconv.ParseFloat(v, 64)
			return n, err == nil
		}
	}
	return 0, false
}
