#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-only
# © 2026 Zelogx
# 認証に必要なものを PVE に作る（root で実行）。使い方: auth-setup.sh 開くホスト名...
# 作るもの: ユーザー bridgedeck@pve とトークン、/ への PVEAuditor、グループ bridgedeck-view・bridgedeck-capture・bridgedeck-block、/etc/bridgedeck
# 消すとき: auth-remove.sh
set -euo pipefail
umask 077
t() { if [ "${BD_LANG:-ja}" = ja ]; then echo "$1"; else echo "$2"; fi; }
[ $# -gt 0 ] || { t "開くホスト名を指定してください（例: bridgedeck.internal）" "Specify the host name to open (e.g. bridgedeck.internal)"; exit 1; }
D=/etc/bridgedeck; [ ! -e $D ] || { t "$D がすでにあります。先に auth-remove.sh を実行してください" "$D already exists. Run auth-remove.sh first"; exit 1; }
if grep -qE '^(user:bridgedeck@pve:|group:bridgedeck-(view|capture|block):)' /etc/pve/user.cfg; then t "同じ名前のユーザーかグループがすでにあります" "A user or group with the same name already exists"; exit 1; fi
mkdir $D
trap 't "PVE の設定に失敗しました" "Configuring PVE failed"' ERR
made() { echo "$1" >> $D/created; } # 消すときは、ここに書いたものだけを消す
made dir
pveum group add bridgedeck-view --comment "Can open Bridgedeck"; made group:bridgedeck-view
pveum group add bridgedeck-capture --comment "Can capture packets in Bridgedeck"; made group:bridgedeck-capture
pveum group add bridgedeck-block --comment "Can block peers in Bridgedeck"; made group:bridgedeck-block
pveum user add bridgedeck@pve --comment "Used by Bridgedeck to check permissions (not for login)"; made user:bridgedeck@pve
# トークンの値は画面に出さない
pveum user token add bridgedeck@pve web --privsep 1 --output-format json |
  perl -MJSON -0777 -ne '$d = decode_json($_); print $d->{"full-tokenid"} . "=" . $d->{value} . "\n"' > $D/token
pveum acl modify / --roles PVEAuditor --users bridgedeck@pve
pveum acl modify / --roles PVEAuditor --tokens 'bridgedeck@pve!web'
"$(dirname "$0")/auth-cert.sh" "$@"
[ -n "${QUIET:-}" ] || t "できました。画面を開ける人は bridgedeck-view、キャプチャできる人は bridgedeck-capture、相手を止められる人は bridgedeck-block のグループに入れてください" "Done. Add users who may open the page to bridgedeck-view, users who may capture to bridgedeck-capture and users who may block to bridgedeck-block"
