/* SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause */
/* © 2026 Zelogx */
/* ヘッダーの解析。取り付け先（tap・veth）には依存しない。 */
#pragma once
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

#define TCP_FIN 0x01
#define TCP_SYN 0x02
#define TCP_RST 0x04
#define TCP_ACK 0x10

/* Go 側の flow.rawKey と同じ並び */
struct flow_key {
	__u8 src[16];
	__u8 dst[16];
	__u32 ifindex;
	__be16 sport;
	__be16 dport;
	__u8 proto;
	__u8 dir;    /* 0 = NIC の ingress、1 = egress */
	__u8 family; /* 4 または 6 */
	__u8 pad;
};

struct l4_info {
	__u32 hdr_len; /* L2 から L4 ヘッダーの終わりまで */
	__u32 off;     /* L4 ヘッダーの始まり */
	__u32 seq;     /* SYN のときだけ */
	__u32 l3;      /* L3 ヘッダーの始まり */
	__u8 tcp_flags;
	__u8 win0; /* TCP のウィンドウが 0（受信バッファーに空きがない） */
	__u8 pad[2];
};

/* VLAN タグ（2 段まで）を飛ばし、L3 の種類を返す */
static __always_inline __be16 parse_l2(struct __sk_buff *skb, __u32 *off)
{
	__be16 proto = 0;
	*off = ETH_HLEN;
	if (bpf_skb_load_bytes(skb, 12, &proto, 2) < 0)
		return 0;
	for (int i = 0; i < 2; i++) {
		if (proto != bpf_htons(ETH_P_8021Q) && proto != bpf_htons(ETH_P_8021AD))
			break;
		if (bpf_skb_load_bytes(skb, *off + 2, &proto, 2) < 0)
			return 0;
		*off += 4;
	}
	return proto;
}

static __always_inline void parse_l4(struct __sk_buff *skb, __u32 off,
				     struct flow_key *k, struct l4_info *l4)
{
	l4->hdr_len = l4->off = off;
	if (k->proto != IPPROTO_TCP && k->proto != IPPROTO_UDP)
		return;
	if (bpf_skb_load_bytes(skb, off, &k->sport, 4) < 0)
		return;
	if (k->proto == IPPROTO_UDP) {
		l4->hdr_len = off + 8;
		return;
	}
	__u8 b[4];
	if (bpf_skb_load_bytes(skb, off + 12, b, 4) < 0)
		return;
	l4->hdr_len = off + (b[0] >> 4) * 4;
	l4->tcp_flags = b[1];
	l4->win0 = (b[2] | b[3]) == 0;
	if (b[1] & TCP_SYN)
		bpf_skb_load_bytes(skb, off + 4, &l4->seq, 4);
}

/* static でも inline でもない関数は、呼ぶ側と切り離して 1 回だけ検査される。
 * すべて inline にすると、CAP_PERFMON なしでは 6.14 の検査の上限（100 万命令）を超える。引数の NULL は自分で確かめる */
#define SEPARATE __attribute__((noinline))

/* 0 = 解析できた、-1 = 「その他」として数える */
SEPARATE int parse_packet(struct __sk_buff *skb, struct flow_key *k, struct l4_info *l4)
{
	if (!k || !l4)
		return -1;
	__u32 off;
	__be16 l3 = parse_l2(skb, &off);
	l4->l3 = off;

	if (l3 == bpf_htons(ETH_P_IP)) {
		struct iphdr ip;
		if (bpf_skb_load_bytes(skb, off, &ip, sizeof(ip)) < 0 || ip.version != 4)
			return -1;
		k->family = 4;
		k->proto = ip.protocol;
		__builtin_memcpy(k->src, &ip.saddr, 4);
		__builtin_memcpy(k->dst, &ip.daddr, 4);
		off += ip.ihl * 4;
		l4->hdr_len = off;
		if (ip.frag_off & bpf_htons(0x1fff)) /* 2 つ目以降の断片。ポートはない */
			return 0;
		parse_l4(skb, off, k, l4);
		return 0;
	}
	if (l3 == bpf_htons(ETH_P_IPV6)) {
		struct ipv6hdr ip6;
		if (bpf_skb_load_bytes(skb, off, &ip6, sizeof(ip6)) < 0 || ip6.version != 6)
			return -1;
		k->family = 6;
		__builtin_memcpy(k->src, &ip6.saddr, 16);
		__builtin_memcpy(k->dst, &ip6.daddr, 16);
		__u8 next = ip6.nexthdr;
		off += sizeof(ip6);
		for (int i = 0; i < 4; i++) { /* 拡張ヘッダー */
			__u8 h[4];
			if (next != IPPROTO_HOPOPTS && next != IPPROTO_ROUTING &&
			    next != IPPROTO_FRAGMENT && next != IPPROTO_DSTOPTS)
				break;
			if (bpf_skb_load_bytes(skb, off, h, 4) < 0)
				break;
			if (next == IPPROTO_FRAGMENT) {
				next = h[0];
				off += 8;
				if ((h[2] << 8 | h[3]) & 0xfff8) {
					k->proto = next;
					l4->hdr_len = off;
					return 0;
				}
				continue;
			}
			next = h[0];
			off += (h[1] + 1) * 8;
		}
		k->proto = next;
		parse_l4(skb, off, k, l4);
		return 0;
	}
	return -1; /* ARP など */
}
