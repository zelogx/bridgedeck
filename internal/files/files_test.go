// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

package files

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

func TestStaysInside(t *testing.T) {
	top := t.TempDir()
	dir := filepath.Join(top, "in")
	for _, err := range []error{
		os.Mkdir(dir, 0o700),
		os.WriteFile(filepath.Join(top, "secret"), []byte("x"), 0o600),
		os.WriteFile(filepath.Join(dir, "a"), []byte("ok"), 0o600),
		os.Symlink("../secret", filepath.Join(dir, "link")),
	} {
		if err != nil {
			t.Fatal(err)
		}
	}
	if b, err := Read(dir, "a"); err != nil || string(b) != "ok" {
		t.Fatal(b, err)
	}
	for _, n := range []string{"../secret", "link", filepath.Join(top, "secret")} {
		if _, err := Read(dir, n); err == nil {
			t.Errorf("read %s", n)
		}
		if f, err := Open(dir, n); err == nil {
			_ = f.Close()
			t.Errorf("open %s", n)
		}
	}
	// 「まだない」は、呼ぶ側が見分けている
	if _, err := Read(dir, "none"); !errors.Is(err, fs.ErrNotExist) {
		t.Error(err)
	}
	if _, err := Open(filepath.Join(top, "none"), "a"); !errors.Is(err, fs.ErrNotExist) {
		t.Error(err)
	}
}

func TestListen(t *testing.T) {
	p := filepath.Join(t.TempDir(), "s")
	l, err := Listen(p)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if st, err := os.Stat(p); err != nil || st.Mode().Perm() != 0o660 {
		t.Fatal(st.Mode(), err)
	}
}
