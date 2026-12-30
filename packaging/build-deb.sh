#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-only
# © 2026 Zelogx
# deb を作る（./build.sh deb から呼ばれる）。RELEASE=1 なら VERSION の番号だけ、そうでなければ試作の番号を付ける
set -euo pipefail
cd "$(dirname "$0")/.."
umask 022; export LC_ALL=C.UTF-8 TZ=UTC
GOTOOLCHAIN=$(awk '$1=="toolchain"{print $2}' go.mod); export GOTOOLCHAIN CGO_ENABLED=0 GOFLAGS=-buildvcs=false
SOURCE_DATE_EPOCH=$(git log -1 --format=%ct); export SOURCE_DATE_EPOCH
V=$(cat VERSION)
if [ "${RELEASE:-}" = 1 ]; then
  [ -z "$(git status --porcelain)" ] || { echo "コミットしていない変更があります"; exit 1; }
else
  V+="~git$(date -u -d "@$SOURCE_DATE_EPOCH" +%Y%m%d%H%M).$(git rev-parse --short=7 HEAD)"
  [ -z "$(git status --porcelain)" ] || V+=.dirty
fi
R=$(mktemp -d); trap 'rm -rf "${R:?}"' EXIT; chmod 755 "$R"
L=$R/usr/lib/bridgedeck; DOC=$R/usr/share/doc/bridgedeck
mkdir -p "$L" "$DOC" "$R/usr/bin" "$R/usr/lib/systemd/system" "$R/DEBIAN" dist
go build -trimpath -ldflags "-s -w -X github.com/zelogx/bridgedeck/internal/version.V=$V" -o "$L/" ./cmd/...
install -m 755 packaging/bridgedeck "$R/usr/bin/"
install -m 755 deploy/auth-setup.sh deploy/auth-cert.sh "$L/"
install -m 644 packaging/cleanup.sh packaging/lang.sh packaging/sink.sh "$L/"
install -m 644 packaging/units/* "$R/usr/lib/systemd/system/"
install -m 644 README.md README_jp.md COUNTING.md COUNTING_jp.md ARCHITECTURE.md ARCHITECTURE_jp.md LICENSE "$DOC/"
# 使っている部品の一覧（SBOM）と、そのライセンス。実行ファイルに本当に入っているものだけ
ver() { dpkg-query -W -f '${Version}' "$1"; }
O=dist/bridgedeck_${V}_amd64.deb; SBOM=${O%.deb}.cdx.json; MODS=$(mktemp)
trap 'rm -rf "${R:?}" "${MODS:?}"' EXIT
go run ./tools/sbom -version "$V" -libbpf "$(ver libbpf-dev)" "$L"/bridgedeck-{block,capture,collector,line,mcp,web} > "$SBOM"
install -m 644 "$SBOM" "$DOC/sbom.cdx.json"
go version -m "$L"/bridgedeck-{block,capture,collector,line,mcp,web} | awk '$1=="dep"{print $2, $3}' | LC_ALL=C sort -u > "$MODS"
{
  echo "Zelogx Bridgedeck $V"; echo "© 2026 Zelogx"; echo "Source: https://github.com/zelogx/bridgedeck"; echo; echo "License: AGPL-3.0-only (full text in LICENSE in this directory)."; echo "Exception: the eBPF programs (bpf/) are GPL-2.0-only OR BSD-2-Clause."; echo "No permission to use the Zelogx or Bridgedeck names and logos is included."; echo; echo "==== eBPF programs"; cat LICENSES/BSD-2-Clause.txt; echo; echo "Full text of GPL-2.0: /usr/share/common-licenses/GPL-2"; echo; echo "Licenses of the bundled components:"
  echo; echo "==== Go ($(go env GOVERSION))"
  cat "$(go env GOROOT)/LICENSE" 2>/dev/null || cat /usr/share/doc/golang-1*-go/copyright
  while read -r m v; do echo; echo "==== $m $v"; cat "$(go list -m -f '{{.Dir}}' "$m")"/LICENSE*; done < "$MODS"
  echo; echo "==== libbpf $(ver libbpf-dev) (headers used by the eBPF programs)"; cat /usr/share/doc/libbpf-dev/copyright
  echo; echo "==== Natural Earth (the world map): public domain, https://www.naturalearthdata.com/"
} > "$DOC/copyright"
{
  echo "Package: bridgedeck"; echo "Version: $V"; echo "Architecture: amd64"; echo "Maintainer: Zelogx"; echo "Section: net"; echo "Priority: optional"
  echo "Installed-Size: $(find "$R" -type f ! -path "*/DEBIAN/*" -printf "%s\n" | awk '{s+=$1} END{print int(s/1024)+1}')"
  echo "Depends: pve-manager (>= 9), systemd, perl, libjson-perl, openssl, curl, iproute2, tcpdump, socat, util-linux"
  echo "Description: live network view for Proxmox VE"
  echo " Shows the traffic of your VMs and containers, inbound connections and port scans"
  echo " in the browser. Run \"bridgedeck setup\" after installation."
} > "$R/DEBIAN/control"
cat > "$R/DEBIAN/postinst" <<'P'
#!/bin/sh
set -e
if [ "$1" = configure ]; then
  getent group bridgedeck >/dev/null || groupadd --system bridgedeck
  systemctl daemon-reload || true
  if [ -f /etc/bridgedeck/created ]; then
    # 0.3.1 までは、このグループがなかった。すでにあれば（クラスタの別のノードが作った分など）、作ったものには数えない
    if ! grep -q '^group:bridgedeck-view:' /etc/pve/user.cfg; then
      if pveum group add bridgedeck-view --comment "Can open Bridgedeck"; then
        echo group:bridgedeck-view >> /etc/bridgedeck/created
        echo "New in 0.3.2: only root@pam and members of the PVE groups bridgedeck-view, bridgedeck-capture or bridgedeck-block can open Bridgedeck."
        echo "To allow another user: pveum user modify <user> --append --groups bridgedeck-view"
      else
        echo "Could not create the PVE group bridgedeck-view. Until you create it (pveum group add bridgedeck-view), only root@pam and members of bridgedeck-capture or bridgedeck-block can open Bridgedeck." >&2
      fi
    fi
    if systemctl is-active -q bridgedeck.service; then systemctl restart bridgedeck.service || true; fi
  else
    echo "Next, run: bridgedeck setup"
  fi
fi
P
cat > "$R/DEBIAN/prerm" <<'P'
#!/bin/sh
set -e
if [ "$1" = remove ]; then
  systemctl disable -q --now bridgedeck-block.service bridgedeck.service || true
  systemctl stop bridgedeck-collector.service bridgedeck-web.service bridgedeck-capture.socket bridgedeck-capture.service bridgedeck-cert.timer bridgedeck-cert.service || true
fi
P
{
  echo '#!/bin/bash'; echo 'set -e'; cat packaging/lang.sh packaging/cleanup.sh
  cat <<'P'
case $1 in
  remove) systemctl daemon-reload || true; systemctl reset-failed 'bridgedeck*' 2>/dev/null || true;;
  purge) bd_cleanup; systemctl daemon-reload || true
    if grep -q '^bridgedeck:' /etc/group; then groupdel bridgedeck || true; fi;;
esac
P
} > "$R/DEBIAN/postrm"
chmod 755 "$R/DEBIAN/postinst" "$R/DEBIAN/prerm" "$R/DEBIAN/postrm"
(cd "$R" && find usr -type f -print0 | LC_ALL=C sort -z | xargs -0 md5sum > DEBIAN/md5sums)
find "$R" -exec touch -hd "@$SOURCE_DATE_EPOCH" {} +
dpkg-deb --root-owner-group -Zxz --build "$R" "$O" >/dev/null
(cd dist && sha256sum "$(basename "$O")" > "$(basename "$O").sha256")
echo "$O（$(du -k "$O" | cut -f1) KB）"; cat "$O.sha256"
