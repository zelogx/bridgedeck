#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-only
# © 2026 Zelogx
# 証明書を作る・作り直す（root で実行。期限は 397 日）。使い方: auth-cert.sh 開くホスト名...
# 専用の鍵を作り、PVE の CA で署名する。終わったら Bridgedeck を起動し直す。
# 注意: 親のドメインが HSTS（includeSubDomains）を出している名前は、PVE の CA を信頼していない PC では開けない
set -euo pipefail
umask 077
t() { if [ "${BD_LANG:-ja}" = ja ]; then echo "$1"; else echo "$2"; fi; }
[ $# -gt 0 ] || { t "開くホスト名を指定してください" "Specify the host name to open"; exit 1; }
SAN=DNS:localhost,IP:127.0.0.1
for n in "$@"; do
  [[ $n =~ ^[a-z0-9]([a-z0-9.-]*[a-z0-9])$ ]] || { t "ホスト名の形がおかしい: $n" "Invalid host name: $n"; exit 1; }
  [ "$n" != "$(hostname)" ] && [ "$n" != "$(hostname -f)" ] || { t "PVE と同じホスト名は使えません（PVE の Cookie が届くため）" "Cannot use the same host name as PVE (its cookie would be sent to Bridgedeck)"; exit 1; }
  SAN+=,DNS:$n
done
D=/etc/bridgedeck; T=$(mktemp -d); trap 'rm -rf "${T:?}"' EXIT
openssl ecparam -name prime256v1 -genkey -noout -out "$T/key.pem"
openssl req -new -key "$T/key.pem" -subj "/CN=$1" -out "$T/req.pem"
printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=%s\n' "$SAN" > "$T/ext"
# PVE の通し番号のファイルには触らない
openssl x509 -req -in "$T/req.pem" -CA /etc/pve/pve-root-ca.pem -CAkey /etc/pve/priv/pve-root-ca.key -set_serial "0x$(openssl rand -hex 16)" -days 397 -sha256 -extfile "$T/ext" -out "$T/cert.pem" 2>/dev/null
openssl verify -CAfile /etc/pve/pve-root-ca.pem "$T/cert.pem" >/dev/null
cp /etc/pve/pve-root-ca.pem $D/ca.pem; cp "$T/key.pem" "$T/cert.pem" $D/; printf '%s\n' "$@" > $D/name
t "証明書を作りました: $*" "Certificate created: $*"
