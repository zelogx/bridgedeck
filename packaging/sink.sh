# SPDX-License-Identifier: AGPL-3.0-only
# © 2026 Zelogx
# 受け皿の CT（bridgedeck sink）。家のルーターの DMZ をここに向けると、外から来る接続が見える。
# 中では何も待ち受けず、来た TCP には RST を返す。閉じていることを外側から確かめてから、DMZ の案内を出す。
# bridgedeck から読み込む。消すところ（bd_sink_destroy）は cleanup.sh にある
SINK=$D/sink # 1 行: VMID 目印 IP

sink_rules() {
  cat <<'N'
#!/usr/sbin/nft -f
# Zelogx Bridgedeck (bridgedeck sink)
flush ruleset
table inet sink {
  chain input {
    type filter hook input priority 0; policy drop;
    # IP options on TCP: a condition of CVE-2026-98432 (use-after-free in the kernel). The container shares the kernel of the host
    meta l4proto tcp ip hdrlength > 5 counter drop comment "ip-options"
    iif "lo" accept
    ct state established,related accept
    icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-advert } accept
    meta l4proto tcp limit rate 50/second burst 100 packets reject with tcp reset
  }
}
N
}
ip_num() { local a b c d; IFS=. read -r a b c d <<<"$1"; echo $(( (10#$a << 24) + (10#$b << 16) + (10#$c << 8) + 10#$d )); }
is_ip() { local x; [[ $1 =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] || return 1; for x in ${1//./ }; do [ "$((10#$x))" -le 255 ] || return 1; done; }
same_net() { local m=$(( 0xffffffff << (32 - $3) & 0xffffffff )); [ $(( $(ip_num "$1") & m )) = $(( $(ip_num "$2") & m )) ]; }
ip_used() { # LAN で応答があるか、ほかのゲストの設定に書かれている
  local i
  ! grep -rqsE "ip=${1//./\\.}(/|,|$)" /etc/pve/nodes/*/lxc /etc/pve/nodes/*/qemu-server || return 0
  ip neigh del "$1" dev "$2" 2>/dev/null || true # 前の持ち主の覚え（STALE）を、いまいると間違えないように
  for i in 1 2 3; do
    ping -c1 -W1 "$1" >/dev/null 2>&1 && return 0
    ip neigh show "$1" | grep lladdr >/dev/null && return 0
  done
  return 1
}
refused() { local o; o=$(timeout 3 bash -c "exec 3<>/dev/tcp/$1/$2" 2>&1) || true; [[ $o == *"Connection refused"* ]]; }
sink_ready() { local i; for i in $(seq 60); do pct exec "$1" -- systemctl is-system-running 2>/dev/null | grep -E 'running|degraded' >/dev/null && return 0; sleep 1; done; return 1; }
# 受け皿は IP オプション付きの TCP を捨てるが、ホストやほかの CT は守らない。カーネルが古ければ知らせる（$1 は試験用）
kernel_note() {
  local k=${1:-$(uname -r)}
  dpkg --compare-versions "${k%%-pve*}" lt 7.0.14-25 || return 0
  t "  参考: このホストのカーネル（$k）には、CVE-2026-98432 の修正が入っていないと思われます。受け皿では防いでいますが、ほかの CT やホストは守りません。都合のよいときに、proxmox-kernel 7.0.14-25 以降への更新と再起動をお勧めします" "  Note: the kernel of this host ($k) probably lacks the fix for CVE-2026-98432. The sink is covered, but other containers and the host are not. When convenient, we recommend updating to proxmox-kernel 7.0.14-25 or later and rebooting"
}
no_listen() { local o; o=$(pct exec "$1" -- ss -Hltnu 2>/dev/null) && [ -z "$o" ]; }
# 閉じていることを確かめる。1 つでも違えば失敗
sink_closed() {
  local p
  no_listen "$1" || { t "  NG  待ち受けているものがあります" "  NG  Something is listening"; return 1; }
  t "  OK  待ち受け: なし" "  OK  Nothing is listening"
  pct exec "$1" -- nft list table inet sink 2>/dev/null | grep 'policy drop' >/dev/null || { t "  NG  中のファイアウォールが効いていません" "  NG  The firewall inside is not active"; return 1; }
  for p in 22 80 8006; do refused "$2" $p || { t "  NG  $p 番が断られません" "  NG  Port $p is not refused"; return 1; }; done
  t "  OK  22・80・8006 番: 断られました" "  OK  Ports 22, 80 and 8006: refused"
}
# 中で本当に待ち受けさせても、外からは断られるか（ファイアウォールが効いている証拠）
sink_proof() {
  local j r=1 i
  pct exec "$1" -- timeout 15 perl -MIO::Socket::INET -e 'my $s = IO::Socket::INET->new(Listen => 1, LocalPort => 8006) or exit 1; sleep 14' >/dev/null 2>&1 & j=$!
  for i in 1 2 3 4 5; do pct exec "$1" -- ss -Hltn 'sport = :8006' 2>/dev/null | grep . >/dev/null && { if refused "$2" 8006; then r=0; fi; break; }; sleep 1; done
  pct exec "$1" -- pkill -x perl >/dev/null 2>&1 || true; wait $j 2>/dev/null || true
  [ $r = 0 ] || { t "  NG  中のファイアウォールを確かめられません" "  NG  Could not prove that the firewall inside works"; return 1; }
  t "  OK  中で待ち受けさせても、外からは断られます" "  OK  Refused even while a test program listens inside"
}

sink_undo() {
  trap - EXIT INT TERM
  t "失敗したので、作ったものを消します。ルーターの DMZ は向けないでください" "Failed. Removing what was created. Do not point the DMZ of your router here" >&2
  bd_sink_destroy || true
  [ -z "${SINK_TPL:-}" ] || pvesm free "$SINK_TPL" >/dev/null 2>&1 || true
  [ -z "${SINK_TMP:-}" ] || rm -rf "${SINK_TMP:?}"
  exit 1
}

sink_create() {
  local cidr="" gw="" br="" id="" st="" ts tpl vol yes=0 a ip len host mark log net
  while [ $# -gt 0 ]; do
    case $1 in
      --ip|--gateway|--bridge|--vmid|--storage)
        [ $# -ge 2 ] || die "$(t "$1 には値が必要です" "$1 needs a value")"
        case $1 in --ip) cidr=$2;; --gateway) gw=$2;; --bridge) br=$2;; --vmid) id=$2;; --storage) st=$2;; esac; shift;;
      --yes) yes=1;;
      *) die "$(t "分からない指定: $1" "Unknown option: $1")";;
    esac; shift
  done
  [ ! -e "$SINK" ] || die "$(t "もう作ってあります。bridgedeck sink status で確かめてください" "It already exists. See: bridgedeck sink status")"
  a=$(dpkg-query -W -f '${Version}' pve-container 2>/dev/null) || a=0
  dpkg --compare-versions "$a" ge 6.0.10 || die "$(t "pve-container 6.0.10 以降が必要です（いまは $a）。先に PVE を更新してください" "pve-container 6.0.10 or later is required (this is $a). Update PVE first")"
  [ -n "$br" ] || br=$(ip -4 route show default | sed -n 's/.* dev \([^ ]*\).*/\1/p' | head -1)
  [[ $br =~ ^[A-Za-z0-9_.-]+$ ]] && [ -d "/sys/class/net/$br/bridge" ] || die "$(t "家の LAN につながるブリッジが分かりません。--bridge で指定してください" "Cannot tell which bridge is on your LAN. Use --bridge")"
  host=$(ip -4 -o addr show dev "$br" | awk '{print $4; exit}')
  if [ -z "$cidr" ] && [ -t 0 ]; then
    t "ルーターが自動で配る範囲（DHCP）の外で、空いている IP を 1 つ使います" "It needs one free IP outside the range your router hands out (DHCP)"
    read -r -p "$(t "受け皿の IP（例: 192.168.1.250/24）: " "IP for the sink (example: 192.168.1.250/24): ")" cidr
  fi
  [ -n "$cidr" ] || die "$(t "--ip で、空いている IP を指定してください（例: --ip 192.168.1.250/24）" "Give a free IP with --ip (example: --ip 192.168.1.250/24)")"
  ip=${cidr%/*}; len=${host#*/}; [ "$cidr" = "$ip" ] || len=${cidr#*/}
  is_ip "$ip" && [[ $len =~ ^[0-9]+$ ]] && [ "$len" -ge 8 ] && [ "$len" -le 30 ] || die "$(t "IP の形がおかしい: $cidr" "Invalid IP: $cidr")"
  [[ $ip =~ ^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.) ]] || die "$(t "家の LAN の IP を指定してください: $ip" "Use an IP of your LAN: $ip")"
  if [ -n "$host" ]; then same_net "$ip" "${host%/*}" "$len" || die "$(t "$ip は、$br のネットワーク（$host）の中にありません" "$ip is not in the network of $br ($host)")"; fi
  [ -n "$gw" ] || gw=$(ip -4 route show default dev "$br" | sed -n 's/.*via \([0-9.]*\).*/\1/p' | head -1)
  is_ip "$gw" && same_net "$ip" "$gw" "$len" || die "$(t "ゲートウェイが分かりません。--gateway で指定してください" "Cannot tell the gateway. Use --gateway")"
  [ -n "$id" ] || id=$(pvesh get /cluster/nextid)
  [[ $id =~ ^[1-9][0-9]{2,8}$ ]] || die "$(t "VMID の指定がおかしい: $id" "Invalid VMID: $id")"
  [ -n "$st" ] || st=$(pvesm status --content rootdir --enabled 1 2>/dev/null | awk 'NR>1 && $3=="active" && $6>3000000 {print ($1 ~ /^local/ ? 0 : 1), -$6, $1}' | sort -n -k1,1 -k2,2 | awk 'NR==1{print $3}')
  [[ $st =~ ^[A-Za-z][A-Za-z0-9_.-]*$ ]] || die "$(t "CT を置けるストレージ（空き 3GB 以上）がありません。--storage で指定してください" "No storage for containers with 3 GB free. Use --storage")"
  if ip_used "$ip" "$br"; then die "$(t "$ip は、もう使われています" "$ip is already in use")"; fi
  t "  OK  $ip は空いています" "  OK  $ip is free"

  # テンプレート。すでにあればそれを使い、なければ取ってきて、作った後に消す
  tpl=""; for ts in $(pvesm status --content vztmpl --enabled 1 2>/dev/null | awk 'NR>1 && $3=="active"{print $1}'); do
    vol=$(pvesm list "$ts" --content vztmpl 2>/dev/null | awk '$1 ~ /\/debian-13-standard_.*_amd64\.tar\./{print $1}' | sort -V | tail -1); [ -z "$vol" ] || { tpl=$vol; break; }
  done
  t "CT $id を $st に作ります（メモリ 256MB、ディスク 2GB、IP $ip/$len、ブリッジ $br）" "This creates CT $id on $st (256 MB memory, 2 GB disk, IP $ip/$len, bridge $br)"
  [ -n "$tpl" ] || t "Debian 13 のテンプレート（約 130MB）を Proxmox から取ってきます。作った後に消します" "It downloads the Debian 13 template (about 130 MB) from Proxmox and deletes it afterwards"
  if [ $yes = 0 ]; then
    [ -t 0 ] || die "$(t "確認を省くには --yes を付けてください" "Add --yes to skip the question")"
    read -r -p "$(t "作りますか？ [y/N]" "Create it? [y/N]") " a; [[ $a =~ ^[Yy] ]] || { t "やめました" "Cancelled"; return 0; }
  fi

  SINK_TPL=""; SINK_TMP=$(mktemp -d); log=$SINK_TMP/log
  trap sink_undo EXIT INT TERM # どこで止まっても、必ず片付ける
  if [ -z "$tpl" ]; then
    ts=$(pvesm status --content vztmpl --enabled 1 2>/dev/null | awk 'NR>1 && $3=="active" && $6>500000{print $1; exit}')
    [ -n "$ts" ] || { t "テンプレートを置けるストレージがありません" "No storage for templates" >&2; exit 1; }
    pveam update >/dev/null 2>&1 || true
    vol=$(pveam available --section system | awk '$2 ~ /^debian-13-standard_.*_amd64\.tar\./{print $2}' | sort -V | tail -1)
    [ -n "$vol" ] || { t "Debian 13 のテンプレートが見つかりません" "The Debian 13 template was not found" >&2; exit 1; }
    SINK_TPL="$ts:vztmpl/$vol"; pveam download "$ts" "$vol" >"$log" 2>&1 || { tail -3 "$log" >&2; exit 1; }
    tpl=$SINK_TPL
  fi
  net="name=eth0,bridge=$br,ip=$ip/$len,gw=$gw" # 閉じ終わるまで、仮想のケーブルは抜いておく。DMZ がもう向いていても、開いた瞬間を作らない
  mark="bridgedeck-sink-$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n')"
  printf '%s %s %s\n' "$id" "$mark" "$ip" > "$SINK"; chmod 600 "$SINK"
  pct create "$id" "$tpl" --hostname bridgedeck-sink --unprivileged 1 --features nesting=1 --cores 1 --memory 256 --swap 0 --onboot 1 \
    --rootfs "$st:2" --net0 "$net,link_down=1" \
    --description "Zelogx Bridgedeck: target for the DMZ of your router. Do not install anything here. ($mark)" >"$log" 2>&1 || { tail -3 "$log" >&2; exit 1; }
  if [ -n "$SINK_TPL" ]; then pvesm free "$SINK_TPL" >/dev/null 2>&1 || true; SINK_TPL=""; fi
  t "  OK  CT $id を作りました" "  OK  Created CT $id"
  sink_rules > "$SINK_TMP/nft"
  pct start "$id" >"$log" 2>&1 || { tail -3 "$log" >&2; exit 1; }
  sink_ready "$id" || { t "CT が起動しきりません" "The container did not finish starting" >&2; exit 1; }
  # 止めるだけでなく mask し、中のパッケージの更新で戻らないようにする
  pct exec "$id" -- env LC_ALL=C sh -c 'systemctl disable --now ssh.socket ssh.service postfix.service; systemctl mask ssh.socket ssh.service postfix.service' >"$log" 2>&1 || true
  pct push "$id" "$SINK_TMP/nft" /etc/nftables.conf --perms 755
  pct exec "$id" -- env LC_ALL=C systemctl enable --now nftables.service >"$log" 2>&1 || { tail -3 "$log" >&2; exit 1; }
  no_listen "$id" || { t "待ち受けを止められません" "Could not stop what is listening" >&2; exit 1; }
  t "ネットワークにつないで再起動し、閉じていることを確かめます" "Connecting it to the network, restarting it, and checking that it is closed"
  pct shutdown "$id" --timeout 60 --forceStop 1 >"$log" 2>&1 || { tail -3 "$log" >&2; exit 1; }
  a=$(pct config "$id" | grep -oE 'hwaddr=[0-9A-Fa-f:]+')
  pct set "$id" --net0 "$net,$a" >"$log" 2>&1 || { tail -3 "$log" >&2; exit 1; }
  pct start "$id" >"$log" 2>&1 || { tail -3 "$log" >&2; exit 1; }
  sink_ready "$id" || { t "CT が起動しきりません" "The container did not finish starting" >&2; exit 1; }
  sink_closed "$id" "$ip"; sink_proof "$id" "$ip"
  trap - EXIT INT TERM; rm -rf "${SINK_TMP:?}"
  if [ "$BD_LANG" = ja ]; then cat <<M

できました。ルーターの設定で、DMZ（DMZ ホスト）を $ip に向けてください。

- 向けるのは、この IP だけにしてください。ほかの PC や NAS に向けると、中のものが外に公開されます
- この CT には何も入れないでください
- ポート開放をすでに使っている場合は、向けた後も動いているか確かめてください
- 見える量は回線で変わります。IPv4 を共有する回線（MAP-E など）では 1 日に十数回ほどのこともあり、DS-Lite では届きません。しばらく何も出なくても、故障とは限りません
- やめるときは、先にルーターの DMZ を外してから: bridgedeck sink remove
M
  else cat <<M

Done. In the settings of your router, point the DMZ (DMZ host) to $ip.

- Use only this IP. Pointing the DMZ at a PC or a NAS exposes it to the Internet
- Do not install anything in this container
- If you already forward ports, check that they still work afterwards
- How much you see depends on your line. With a shared IPv4 address (such as MAP-E) it can be as few as a dozen or so a day; with DS-Lite or CGNAT, nothing arrives. If nothing shows up for a while, it is not necessarily broken
- To stop: turn off the DMZ in your router first, then run: bridgedeck sink remove
M
  fi
  kernel_note
  a=$(sed -n 's/^GUESTS=//p' $D/bridgedeck.conf)
  [ "$a" = all ] || t "見るゲストを番号で指定しています。$D/bridgedeck.conf の GUESTS に $id を足して、systemctl restart bridgedeck を実行してください" "You chose guests by number. Add $id to GUESTS in $D/bridgedeck.conf and run: systemctl restart bridgedeck"
}

sink_status() {
  local id mark ip n r=0 f=/var/lib/private/bridgedeck-web/inbound.json.gz
  [ -f "$SINK" ] || { t "受け皿はありません。作るには: bridgedeck sink create" "There is no sink. To create one: bridgedeck sink create"; return 0; }
  read -r id mark ip < "$SINK"
  if ! bd_sink_ours "$id" "$mark"; then t "CT $id は、Bridgedeck が作ったものではなくなっています。ルーターの DMZ を外してください" "CT $id is no longer the one Bridgedeck created. Turn off the DMZ in your router"; return 1; fi
  echo "CT $id  $ip"
  if ! pct status "$id" | grep running >/dev/null; then t "  止まっています。始めるには: pct start $id" "  Stopped. To start: pct start $id"; return 1; fi
  sink_closed "$id" "$ip" || { r=1; t "ルーターの DMZ を外してください" "Turn off the DMZ in your router"; }
  n=$(pct exec "$id" -- nft list chain inet sink input 2>/dev/null | sed -n 's/.*counter packets \([0-9]*\) .*"ip-options".*/\1/p') || true
  [ -z "$n" ] || t "  IP オプション付きの TCP: $n 個を捨てました（CT を起動してから）" "  TCP packets with IP options dropped: $n (since the container started)"
  kernel_note
  if [ -f $f ]; then zcat $f 2>/dev/null | BD_LANG=$BD_LANG perl -CS -Mutf8 -MJSON -e '
    local $/; my $d = eval { decode_json(<STDIN>) } or exit; my ($n, $s) = (0, 0);
    for (values %{$d->{sources} || {}}) { next unless ($_->{v} // 0) == $ARGV[0]; $n++; $s += $_->{s} }
    print $ENV{BD_LANG} eq "ja" ? "  外から来た接続: $s 回、相手 $n（1 時間ごとの記録）\n" : "  Connections from the Internet: $s from $n addresses (recorded hourly)\n"' "$id" || true; fi
  return $r
}

sink_remove() {
  local a id mark
  [ -f "$SINK" ] || die "$(t "受け皿はありません" "There is no sink")"
  if [ "${1:-}" != --yes ]; then
    [ -t 0 ] || die "$(t "確認を省くには --yes を付けてください" "Add --yes to skip the question")"
    read -r -p "$(t "ルーターの DMZ は、もう外しましたか？ [y/N]" "Have you turned off the DMZ in your router? [y/N]") " a
    [[ $a =~ ^[Yy] ]] || { t "先に外してください。そのままだと、後で同じ IP を使った機器が外に公開されます" "Turn it off first. Otherwise a device that later uses the same IP would be exposed"; return 1; }
  fi
  read -r id mark _ < "$SINK"
  if ! bd_sink_ours "$id" "$mark"; then rm -f "$SINK"; t "CT $id は、Bridgedeck が作ったものではないので消していません。記録だけを消しました" "CT $id was not created by Bridgedeck, so it was not removed. Only the record was deleted"; return 0; fi
  bd_sink_destroy && t "CT $id を消しました" "Removed CT $id"
}

sink() {
  need_setup
  local c=${1:-}; [ $# = 0 ] || shift
  case $c in
    create|status|remove) "sink_$c" "$@";;
    *) die "$(t "使えるのは sink create|status|remove です" "Usage: sink create|status|remove")";;
  esac
}
