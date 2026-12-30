// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

// Package files は、決めたフォルダーの中のファイルだけを開く。
// 名前に ../ が入っていても、外を指すリンクがあっても、フォルダーの外へは出ない（os.Root）。
package files

import (
	"net"
	"os"
	"syscall"
)

func Read(dir, name string) ([]byte, error) {
	r, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer r.Close()
	return r.ReadFile(name)
}

func Open(dir, name string) (*os.File, error) {
	r, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer r.Close()
	return r.Open(name)
}

// Listen は、持ち主とグループだけがつなげるソケットを作る。作った後で許可を狭めると、その間はだれでもつなげるので、
// 作る前から絞る。umask はプロセス全体に効くため、ほかのファイルを作り始める前（起動のとき）に呼ぶ。
func Listen(path string) (net.Listener, error) {
	defer syscall.Umask(syscall.Umask(0o117))
	return net.Listen("unix", path)
}
