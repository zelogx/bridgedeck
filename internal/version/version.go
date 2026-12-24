// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

// Package version は、ビルドのときに埋め込む版の番号を持つ。
package version

import (
	"fmt"
	"os"
)

var V = "dev" // -ldflags "-X …/internal/version.V=…" で入れる

// Handle は、引数が --version だけなら番号を出して終わる。flag.Parse の前に呼ぶ。
func Handle() {
	if len(os.Args) == 2 && (os.Args[1] == "--version" || os.Args[1] == "-version") {
		fmt.Println(V)
		os.Exit(0)
	}
}
