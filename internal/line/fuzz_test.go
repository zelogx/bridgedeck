// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

package line

import "testing"

// 壊れた STUN の返事で落ちないこと
func FuzzParseSTUN(f *testing.F) {
	msg, id := stunRequest()
	f.Add(msg)
	ok := append([]byte{1, 1, 0, 12}, msg[4:20]...)
	f.Add(append(ok, 0, 0x20, 0, 8, 0, 1, 0x12, 0x34, 1, 2, 3, 4))
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) >= 20 {
			b = append([]byte{}, b...)
			copy(b[8:20], id[:])
		}
		a, err := parseSTUN(b, id)
		if err == nil && !a.IsValid() {
			t.Fatal("no error, but the address is not valid")
		}
	})
}
