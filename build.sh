#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-only
# © 2026 Zelogx
# eBPF・画面・collector・web をビルドする。`./build.sh test` で検査とテストも行う。`./build.sh deb` なら dist/ に deb を作る。
set -e
cd "$(dirname "$0")"
# Go は go.mod の toolchain の版にそろえる。Debian の Go が公式のものを取ってきて、チェックサムを確かめる
GOTOOLCHAIN=$(awk '$1=="toolchain"{print $2}' go.mod); export GOTOOLCHAIN CGO_ENABLED=0
for f in flows dns; do
  clang -O2 -g -fdebug-compilation-dir=. -Wall -Werror -target bpf -I/usr/include/x86_64-linux-gnu -c bpf/$f.bpf.c -o internal/flow/$f.bpf.o
done
clang -O2 -g -fdebug-compilation-dir=. -Wall -Werror -target bpf -I/usr/include/x86_64-linux-gnu -c bpf/block.bpf.c -o internal/block/block.bpf.o
esbuild web/main.ts --bundle --minify --format=iife --target=es2020 --log-level=warning --outfile=cmd/bridgedeck-web/static/app.js
if [ "$1" = test ]; then
  tsc -p web
  T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
  esbuild web/model.test.ts web/i18n.test.ts --bundle --platform=node --format=cjs --log-level=warning --outdir="$T"
  node --test "$T/model.test.js" "$T/i18n.test.js" | grep -E '^(not ok|# (pass|fail))'
  [ "${PIPESTATUS[0]}" = 0 ]
  # && でつなぐと、vet の失敗では set -e が効かず、テストを飛ばして成功になる
  go vet ./...
  go test ./...
fi
if [ "$1" = deb ]; then exec packaging/build-deb.sh; fi
go build -trimpath -o bin/ ./cmd/...
