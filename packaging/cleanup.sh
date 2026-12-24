# SPDX-License-Identifier: AGPL-3.0-only
# © 2026 Zelogx
# setup と、動いている間に作ったものを消す。uninstall・setup の失敗・dpkg --purge で同じものを使う。
# /etc/bridgedeck/created がなければ何もしない（ほかの方法で入れたものを消さないため）。
# 消す場所は、変数を使わずにすべて書く（書き間違いや空の変数で、ほかのものを消さないため）
bd_cleanup() {
  local x left=0 made=/etc/bridgedeck/created
  [ -f "$made" ] || return 0
  if grep -qx 'user:bridgedeck@pve' "$made"; then
    pveum acl delete / --roles PVEAuditor --tokens 'bridgedeck@pve!web' >/dev/null 2>&1 || true
    pveum acl delete / --roles PVEAuditor --users bridgedeck@pve >/dev/null 2>&1 || true
    # ユーザーを消すだけだと、トークンの値が /etc/pve/priv/token.cfg に残る（PVE 9.0.3 で確認）
    pveum user token remove bridgedeck@pve web >/dev/null 2>&1 || true
    pveum user delete bridgedeck@pve || left=1
  fi
  for x in bridgedeck-capture bridgedeck-block; do
    if grep -qx "group:$x" "$made"; then pveum group delete "$x" || left=1; fi
  done
  rm -rf /etc/systemd/system/bridgedeck.service.wants /etc/systemd/system/bridgedeck.service.d
  rm -rf /var/lib/private/bridgedeck-web /var/lib/private/bridgedeck-block
  rm -f /var/lib/bridgedeck-web /var/lib/bridgedeck-block
  rm -rf /var/lib/bridgedeck /run/bridgedeck /run/bridgedeck-block
  rm -f /run/bridgedeck-capture.sock
  if [ $left = 1 ]; then
    t "PVE のユーザーかグループを消せませんでした。クラスタの状態を確かめてから、次を実行してください:" "Could not remove the PVE user or groups. Check the cluster state, then run:" >&2
    echo "  pveum user delete bridgedeck@pve; pveum group delete bridgedeck-capture; pveum group delete bridgedeck-block" >&2
  fi
  rm -rf /etc/bridgedeck
  return 0
}
