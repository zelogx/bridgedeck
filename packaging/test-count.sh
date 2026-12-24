#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-only
# © 2026 Zelogx
# 入れてある collector の数え方を、tcpdump と比べる（root で、試験用の PVE だけで使う）。使い方: test-count.sh CTのID
set -euo pipefail
ID=$1; T=$(mktemp -d /tmp/bdcount.XXXX); chmod 755 "$T"; V=veth${ID}i0
IP=$(pct exec "$ID" -- ip -4 -o addr show eth0 | awk '{print $4}' | cut -d/ -f1); HOST=$(ip -4 route get "$IP" | sed -n 's/.* src \([0-9.]*\).*/\1/p')
tcpdump -i "$V" -nn -U -w "$T/c.pcap" 2>/dev/null & TD=$!
systemd-run -q --collect --unit=bdcount -p DynamicUser=yes -p "AmbientCapabilities=CAP_BPF CAP_NET_ADMIN" -p "CapabilityBoundingSet=CAP_BPF CAP_NET_ADMIN" -p "StandardOutput=file:$T/c.json" /usr/lib/bridgedeck/bridgedeck-collector -guests "$ID" -interval 1s
trap 'systemctl stop bdcount 2>/dev/null || true; kill $TD 2>/dev/null || true; rm -rf "${T:?}"' EXIT
sleep 2
pct exec "$ID" -- bash -c 'for i in 1 2 3; do timeout 4 bash -c "exec 3<>/dev/tcp/deb.debian.org/80; printf \"GET /debian/dists/trixie/Release HTTP/1.0\r\nHost: deb.debian.org\r\n\r\n\" >&3; cat <&3 >/dev/null"; done; ping -c 3 -W 1 1.1.1.1 >/dev/null; echo x >/dev/udp/'"$HOST"'/9' || true
for p in 23 2222 8080; do timeout 1 bash -c "</dev/tcp/$IP/$p" 2>/dev/null || true; done
ping -c 2 "$IP" >/dev/null || true
sleep 3; systemctl stop bdcount; kill $TD; sleep 1
python3 - "$T" <<'P'
import collections, json, socket, struct, sys
T = sys.argv[1]; F, W, S, syn = collections.Counter(), collections.Counter(), {}, {}
other = {}  # ゲスト宛てでない一斉送信。collector は「その他」に数える
for l in open(T + "/c.json"):
    e = json.loads(l) if l.startswith("{") else {"type": ""}
    if e["type"] == "flows.delta":
        for f in e["data"]["flows"] or []: F[(f["proto"], f["src"], f["sport"], f["dst"], f["dport"])] += f["bytes"]
    if e["type"] == "syns.seen":
        for s in e["data"]["syns"]: S[(s["src"], s["sport"], s["dport"])] = (s["ttl"], s["win"], s["id"], s["opts"])
b, o = open(T + "/c.pcap", "rb").read(), 24
while o < len(b):
    _, _, c, n = struct.unpack("<IIII", b[o:o + 16]); x = b[o + 16:o + 16 + c]; o += 16 + c
    et = struct.unpack("!H", x[12:14])[0]; i = x[14:]
    if et == 0x800: h = (i[0] & 15) * 4; pr = i[9]; s, d, t = socket.inet_ntoa(i[12:16]), socket.inet_ntoa(i[16:20]), i[h:]
    elif et == 0x86dd:
        pr = i[6]; s, d, t = socket.inet_ntop(10, i[8:24]), socket.inet_ntop(10, i[24:40]), i[40:]
        if pr == 0: pr, t = t[0], t[(t[1] + 1) * 8:]  # ホップバイホップの拡張ヘッダー（MLD など）
    else: continue
    sp, dp = struct.unpack("!HH", t[:4]) if pr in (6, 17) else (0, 0); k = (pr, s, sp, d, dp); W[k] += n
    if x[0] & 1: other[k] = 1
    if pr == 6 and t[13] & 0x12 == 2 and et == 0x800: syn[(s, sp, dp)] = (i[8], struct.unpack("!H", t[14:16])[0], struct.unpack("!H", i[4:6])[0], t[20:(t[12] >> 4) * 4].hex())
both = set(F) & set(W); diff = [k for k in both if F[k] != W[k]]; only = set(F) - set(W); miss = [k for k in set(W) - set(F) if k not in other]
good = sum(syn.get(k) == v for k, v in S.items())
print(f"フロー {len(both)}、バイト数の違い {len(diff)}、collector だけ {len(only)}、tcpdump だけ {len(miss)}（ほかに、ゲスト宛てでない一斉送信 {len(set(W) - set(F)) - len(miss)}）、SYN の特徴 {good}/{len(S)}")
for k in diff + list(only) + miss: print("  違い", k, F.get(k), W.get(k))
sys.exit(bool(diff or only or miss or good != len(S) or not S or len(both) < 5))
P
echo "OK  数え方は tcpdump と一致"
