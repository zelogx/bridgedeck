#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-only
# © 2026 Zelogx
# auth-setup.sh が作ったものを消す（root で実行）
pveum acl delete / --roles PVEAuditor --tokens 'bridgedeck@pve!web' 2>/dev/null
pveum acl delete / --roles PVEAuditor --users bridgedeck@pve 2>/dev/null
pveum user token remove bridgedeck@pve web 2>/dev/null
pveum user delete bridgedeck@pve 2>/dev/null
pveum group delete bridgedeck-view 2>/dev/null
pveum group delete bridgedeck-capture 2>/dev/null
pveum group delete bridgedeck-block 2>/dev/null
rm -rf /etc/bridgedeck
if grep -q bridgedeck /etc/pve/user.cfg; then echo "残っているものがあります:"; grep -n bridgedeck /etc/pve/user.cfg; exit 1; fi
echo "消しました"
