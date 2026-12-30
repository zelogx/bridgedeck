# SPDX-License-Identifier: AGPL-3.0-only
# © 2026 Zelogx
# setup と、動いている間に作ったものを消す。uninstall・setup の失敗・dpkg --purge で同じものを使う。
# /etc/bridgedeck/created がなければ何もしない（ほかの方法で入れたものを消さないため）。
# 消す場所は、変数を使わずにすべて書く（書き間違いや空の変数で、ほかのものを消さないため）

# 受け皿の CT が、Bridgedeck の作ったものか。番号が同じでも、目印が違えば触らない
bd_sink_ours() { [[ $1 =~ ^[1-9][0-9]+$ ]] && [[ $2 =~ ^bridgedeck-sink-[0-9a-f]{16}$ ]] && pct config "$1" 2>/dev/null | grep -F -- "$2" >/dev/null; }
bd_sink_destroy() {
  local id mark f=/etc/bridgedeck/sink
  [ -f "$f" ] || return 0
  read -r id mark _ < "$f" || true
  if bd_sink_ours "$id" "$mark"; then
    pct stop "$id" >/dev/null 2>&1 || true
    if ! pct destroy "$id" >/dev/null; then t "CT $id を消せませんでした。後で消してください: pct destroy $id" "Could not remove CT $id. Remove it later: pct destroy $id" >&2; return 1; fi
  fi
  rm -f /etc/bridgedeck/sink
}
bd_cleanup() {
  local x left=0 made=/etc/bridgedeck/created
  [ -f "$made" ] || return 0
  bd_sink_destroy || true
  if grep -qx 'user:bridgedeck@pve' "$made"; then
    pveum acl delete / --roles PVEAuditor --tokens 'bridgedeck@pve!web' >/dev/null 2>&1 || true
    pveum acl delete / --roles PVEAuditor --users bridgedeck@pve >/dev/null 2>&1 || true
    # ユーザーを消すだけだと、トークンの値が /etc/pve/priv/token.cfg に残る（PVE 9.0.3 で確認）
    pveum user token remove bridgedeck@pve web >/dev/null 2>&1 || true
    pveum user delete bridgedeck@pve || left=1
  fi
  for x in bridgedeck-view bridgedeck-capture bridgedeck-block; do
    if grep -qx "group:$x" "$made"; then pveum group delete "$x" || left=1; fi
  done
  rm -rf /etc/systemd/system/bridgedeck.service.wants /etc/systemd/system/bridgedeck.service.d
  rm -rf /var/lib/private/bridgedeck-web /var/lib/private/bridgedeck-block
  rm -f /var/lib/bridgedeck-web /var/lib/bridgedeck-block
  rm -rf /var/lib/bridgedeck /run/bridgedeck /run/bridgedeck-block
  rm -f /run/bridgedeck-capture.sock
  if [ $left = 1 ]; then
    t "PVE のユーザーかグループを消せませんでした。クラスタの状態を確かめてから、次を実行してください:" "Could not remove the PVE user or groups. Check the cluster state, then run:" >&2
    echo "  pveum user delete bridgedeck@pve; pveum group delete bridgedeck-view; pveum group delete bridgedeck-capture; pveum group delete bridgedeck-block" >&2
  fi
  rm -rf /etc/bridgedeck
  return 0
}
