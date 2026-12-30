// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

package num

import (
	"math"
	"testing"
)

func TestEdges(t *testing.T) {
	for i, ok := range []bool{
		U16(-1) == 0, U16(70000) == 65535, U16(443) == 443,
		U32(-1) == 0, U32(math.MaxInt) == math.MaxUint32, U32(7) == 7,
		I32(math.MinInt) == math.MinInt32, I32(math.MaxInt) == math.MaxInt32, I32(-5) == -5,
		U64(-1) == 0, U64(9) == 9, I64(math.MaxUint64) == math.MaxInt64, I64(9) == 9,
		Int(math.MaxUint64) == math.MaxInt, Int(3) == 3, Low16(0x12345678) == 0x5678,
	} {
		if !ok {
			t.Errorf("case %d", i)
		}
	}
}

// After は、一周する 32 ビットの差が、半周より小さいこと
func FuzzAfter(f *testing.F) {
	for _, p := range [][2]uint32{{0, 0}, {1, 0}, {0, 1}, {1 << 31, 0}, {1<<31 - 1, 0}, {0, math.MaxUint32}} {
		f.Add(p[0], p[1])
	}
	f.Fuzz(func(t *testing.T, a, b uint32) {
		d := (int64(a) - int64(b) + 1<<32) % (1 << 32) // 一周する差を、広い型で計算する
		if After(a, b) != (d > 0 && d < 1<<31) {
			t.Fatal(a, b)
		}
	})
}
