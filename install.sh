#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-only
# © 2026 Zelogx
# Installs or updates Bridgedeck on a Proxmox VE host.
#   install.sh            the latest version
#   install.sh 0.3.1      a specific version
set -euo pipefail

main() {
  local repo=https://github.com/zelogx/bridgedeck v=${1:-} f
  [ "$(id -u)" = 0 ] || { echo "Run this as root on the Proxmox VE host." >&2; exit 1; }
  command -v pveversion >/dev/null || { echo "This is not a Proxmox VE host." >&2; exit 1; }
  if [ -z "$v" ]; then # releases/latest redirects to .../releases/tag/v<version>
    v=$(curl -fsSLo /dev/null -w '%{url_effective}' "$repo/releases/latest")
    v=${v##*/}
  fi
  v=${v#v}
  [[ $v =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "Not a version number: $v" >&2; exit 1; }
  f=bridgedeck_${v}_amd64.deb
  echo "Bridgedeck $v"
  dir=$(mktemp -d)
  trap 'rm -rf "$dir"' EXIT
  chmod 755 "$dir" # so that apt can read the file as its own user
  cd "$dir"
  curl -fsSLO "$repo/releases/download/v$v/$f.sha256" || { echo "Version $v was not found: $repo/releases" >&2; exit 1; }
  curl -fL --progress-bar -O "$repo/releases/download/v$v/$f"
  sha256sum -c "$f.sha256"
  apt-get install "./$f"
}

main "$@" # everything is in a function, so a download cut off halfway runs nothing
