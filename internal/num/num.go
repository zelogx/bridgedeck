// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

// Package num は、整数の型を変える。範囲の外なら、いちばん近い端の値にする。
// Go の変換は、はみ出した分を黙って捨てて別の数にするので、直接は書かず、ここを通す。
package num

import (
	"encoding/binary"
	"math"
)

func U16(v int) uint16 {
	if v < 0 {
		return 0
	}
	if v > math.MaxUint16 {
		return math.MaxUint16
	}
	return uint16(v)
}

func U32(v int) uint32 {
	if v < 0 {
		return 0
	}
	if v > math.MaxUint32 {
		return math.MaxUint32
	}
	return uint32(v)
}

func I32(v int) int32 {
	if v < math.MinInt32 {
		return math.MinInt32
	}
	if v > math.MaxInt32 {
		return math.MaxInt32
	}
	return int32(v)
}

func U64(v int64) uint64 {
	if v < 0 {
		return 0
	}
	return uint64(v)
}

func I64(v uint64) int64 {
	if v > math.MaxInt64 {
		return math.MaxInt64
	}
	return int64(v)
}

func Int(v uint64) int {
	if v > math.MaxInt {
		return math.MaxInt
	}
	return int(v)
}

// Low16 は、下の 16 ビットを取り出す（はみ出しではなく、わざと切る）。
func Low16(v uint32) uint16 {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], v)
	return binary.BigEndian.Uint16(b[2:])
}

// After は、一周する 32 ビットの番号（TCP の SEQ）で、a が b より先かを返す。
func After(a, b uint32) bool {
	d := a - b
	return d != 0 && d < 1<<31
}
