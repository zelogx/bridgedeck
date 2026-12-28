#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-only
# © 2026 Zelogx
# まっさらな PVE に入れて、消して、何も残らないことを確かめる（root で実行。試験用の PVE だけで使う）
# 使い方: test-clean.sh bridgedeck_….deb [setup に渡す指定…]。SINK_IP=空いている IP/長さ を付けると、受け皿の CT も試す
set -uo pipefail
DEB=$(realpath "$1"); shift; T=$(mktemp -d /tmp/bdclean.XXXX) || exit 1; NG=0
ok() { echo "OK  $1"; }; ng() { echo "NG  $1"; NG=1; }
t() { local n=$1; shift; if "$@" >"$T/out" 2>&1; then ok "$n"; else ng "$n"; tail -5 "$T/out"; fi; }
if [ -e /etc/bridgedeck ] || dpkg -s bridgedeck >/dev/null 2>&1; then echo "Bridgedeck がもう入っています"; exit 1; fi

# 入れたもの以外でも変わりうるもの（ログ、時計で書かれるもの、dpkg と PVE の内部の記録、CT を作ると LVM が自分で書く履歴、CT を消しても PVE が残す空の入れ物）は除く
SKIP='^(/var/(log|cache|tmp|backups)|/var/lib/(dpkg|apt|pve-cluster|rrdcached|lxcfs|pve-manager|chrony|smartmontools|logrotate|postfix|ceph|systemd/(timers|random-seed|timesync)|lxc/[0-9]+)|/etc/(group|gshadow|passwd|shadow|subuid|subgid)-|/etc/ld\.so\.cache|/etc/lvm/(archive|backup))'${SKIP_MORE:+"|$SKIP_MORE"} # SKIP_MORE: 試験の環境だけで変わるもの（正規表現）
snap() {
  echo "[ファイル]"
  find /etc /usr /var /opt /root /home /run/systemd/system -xdev \( -type f -printf '%p %m %u %g %s\n' -o -type l -printf '%p -> %l\n' -o -type d -printf '%p %m %u %g\n' \) 2>/dev/null | grep -vE "$SKIP" | sort
  echo "[PVE]"; grep . /etc/pve/user.cfg | sed 's/:*$//' | sort; cut -d: -f1 /etc/pve/priv/shadow.cfg 2>/dev/null; cut -d' ' -f1 /etc/pve/priv/token.cfg 2>/dev/null
  echo "[ゲスト]"; pct list | awk 'NR>1{print $1}'; qm list | awk 'NR>1{print $1}'
  echo "[ユーザー]"; cut -d: -f1 /etc/passwd /etc/group
  echo "[ユニット]"; systemctl list-unit-files --no-legend | awk '{print $1,$2}' | sort
  echo "[ネットワーク]"; nft list tables 2>/dev/null; ip -br link | awk '{print $1}' | sort
  echo "[手で入れたパッケージ]"; apt-mark showmanual | sort
  if command -v bpftool >/dev/null; then echo "[eBPF]"; bpftool link show | grep -c tcx; fi
}
stopped() { ! systemctl list-units --no-legend --plain 'bridgedeck*' | awk '{print $3}' | grep -x active >/dev/null; }
quiet() { ! pgrep -f '^/usr/lib/bridgedeck/' >/dev/null; }
nothing() { [ ! -e /etc/bridgedeck ] && ! grep -q bridgedeck /etc/pve/user.cfg; }
counting() { # ゲストの NIC に取り付いて、フローが画面側まで届いている（ログの最後の起動で attach があり、その後に失敗がない）
  systemctl is-active -q bridgedeck-collector && ! journalctl -q -o cat -u bridgedeck-collector _SYSTEMD_INVOCATION_ID="$(systemctl show -P InvocationID bridgedeck-collector)" | grep -E "NG|loading eBPF" && journalctl -q -o cat _SYSTEMD_INVOCATION_ID="$(systemctl show -P InvocationID bridgedeck-collector)" | grep "attach .*: OK"
}
refuse() { ! "$@"; }

snap > "$T/before"
t "deb を入れる" apt-get install -y "$DEB"
t "setup の前は、何も動いていない" stopped
t "このホストにない IP は断る" refuse bridgedeck setup --no-geo --listen 192.0.2.1
t "書き間違いのゲストは断る" refuse bridgedeck setup --no-geo --guests 100,x
t "断ったときは、何も作らない" nothing
bridgedeck setup --no-geo "$@" </dev/null | tee "$T/setup"
if [ "${PIPESTATUS[0]}" = 0 ]; then ok setup; else ng setup; fi
t status bridgedeck status
t "ゲストの NIC に取り付いている" counting
t diagnose bash -c "bridgedeck --lang en diagnose | grep 'bridgedeck explain'"
t "diagnose --json" bash -c "bridgedeck diagnose --json | grep '\"collector\":true'"
t "diagnose のソケットは、root のほかは使えない" refuse setpriv --reuid=65534 --regid=65534 --clear-groups curl -fsS --unix-socket /run/bridgedeck-web/diagnose.sock http://localhost/diagnose
mcp() { printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"diagnose"}}' | bridgedeck mcp; }
export -f mcp
t "mcp が答える" bash -c "mcp | grep 'collector'"
t "mcp は root で動かない" refuse /usr/lib/bridgedeck/bridgedeck-mcp
t explain bash -c "bridgedeck explain | grep router_stop"
t "2 回目の setup は断る" refuse bridgedeck setup --no-geo
t "block は、既定では動いていない" refuse systemctl is-active -q bridgedeck-block
t "block enable" bridgedeck block enable; sleep 1
t "block が動く" systemctl is-active -q bridgedeck-block
t "block list" bridgedeck block list
systemctl stop bridgedeck; sleep 1
t "systemctl stop bridgedeck で、全部止まる" stopped
t "プロセスが残らない" quiet
systemctl start bridgedeck; sleep 4
t "start で戻る" bridgedeck status
t "取り付けも戻る" counting
t "block も戻る" systemctl is-active -q bridgedeck-block
t "証明書を作り直す" bridgedeck cert; sleep 3
t "作り直した後も開ける" bridgedeck status
t "同じ版を入れ直す" apt-get install -y --reinstall "$DEB"; sleep 4
t "入れ直した後も動く" bridgedeck status
if [ -n "${SINK_IP:-}" ]; then
  t "受け皿: 使われている IP は断る" refuse bridgedeck sink create --yes --ip "$(ip -4 route show default | sed -n 's/.*via \([0-9.]*\).*/\1/p' | head -1)/24"
  t "受け皿: LAN の外の IP は断る" refuse bridgedeck sink create --yes --ip 8.8.8.8/24
  t "受け皿を作る" bridgedeck sink create --yes --ip "$SINK_IP"
  t "受け皿: status" bridgedeck sink status
  t "受け皿: 2 つ目は断る" refuse bridgedeck sink create --yes --ip "$SINK_IP"
  t "受け皿: NIC に取り付いている" counting
fi
t uninstall bridgedeck uninstall --yes; sleep 2
snap > "$T/after"
if diff "$T/before" "$T/after" > "$T/diff"; then ok "入れる前と同じ（$(wc -l < "$T/before") 項目）"; else ng "差が残っている"; head -40 "$T/diff"; fi
if [ $NG = 0 ]; then rm -rf "${T:?}"; else echo "記録: $T"; fi
exit $NG
