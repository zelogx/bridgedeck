// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

package guests

import (
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/zelogx/bridgedeck/internal/schema"
)

// Host は、ホスト全体の CPU・メモリ・PSI を /proc から読む。誰でも読めるファイルだけを使う。
type Host struct {
	proc        string
	total, idle uint64
}

func NewHost(proc string) *Host { return &Host{proc: proc} }

// Reset は、前の値を捨てる。
func (h *Host) Reset() { h.total, h.idle = 0, 0 }

// Read は、前に読んだときからの CPU の使用と、いまのメモリ・PSI を返す。1 回目は false。
func (h *Host) Read() (schema.HostLoad, bool) {
	b, err := os.ReadFile(filepath.Join(h.proc, "stat"))
	if err != nil {
		return schema.HostLoad{}, false
	}
	var total, idle uint64
	cpus := 0
	for l := range strings.Lines(string(b)) {
		f := strings.Fields(l)
		if len(f) < 9 || !strings.HasPrefix(f[0], "cpu") {
			continue
		}
		if f[0] != "cpu" {
			cpus++
			continue
		}
		for i, s := range f[1:9] { // 9 つ目より後（guest）は、user に入っている
			n, err := strconv.ParseUint(s, 10, 64)
			if err != nil {
				return schema.HostLoad{}, false
			}
			total += n
			if i == 3 || i == 4 { // idle と iowait
				idle += n
			}
		}
	}
	dt, di := total-h.total, idle-h.idle
	ok := h.total > 0 && total > h.total && idle >= h.idle && di <= dt
	h.total, h.idle = total, idle
	if !ok || cpus == 0 {
		return schema.HostLoad{}, false
	}
	out := schema.HostLoad{CPUs: cpus, Used: math.Round(float64(dt-di)/float64(dt)*float64(cpus)*1000) / 1000}
	if b, err := os.ReadFile(filepath.Join(h.proc, "meminfo")); err == nil {
		m := map[string]uint64{}
		for l := range strings.Lines(string(b)) {
			if f := strings.Fields(l); len(f) >= 2 {
				m[f[0]], _ = strconv.ParseUint(f[1], 10, 64)
			}
		}
		if t, a := m["MemTotal:"], m["MemAvailable:"]; t > 0 && a <= t {
			out.MemTotal, out.MemUsed = t<<10, (t-a)<<10
		}
	}
	out.WaitCPU, _ = waiting(filepath.Join(h.proc, "pressure/cpu"))
	out.WaitIO, _ = waiting(filepath.Join(h.proc, "pressure/io"))
	out.WaitMem, _ = waiting(filepath.Join(h.proc, "pressure/memory"))
	return out, true
}
