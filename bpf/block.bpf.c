// SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause
// © 2026 Zelogx
// 決めた相手から始まる TCP の接続（SYN）だけを止める。捨てるか、RST を返す。
// 観測（bd_eg）の後ろに付くので、止めた SYN も数えられる。
#include "parse.h"

/* scope: 0 = すべてのゲスト、それ以外 = そのゲスト（VMID）だけ。bits は scope の 32 を含む */
struct bk_key { __u32 bits; __u32 scope; __u8 ip[4]; };
struct bk_rule { __u64 hits; __u64 until; /* 起動からの ns。0 = 期限なし */ __u32 rst; __u32 pad; };
struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, 4096);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, struct bk_key);
	__type(value, struct bk_rule);
} bk_deny SEC(".maps");
/* ゲストが使っている MAC。ブリッジが宛先を知らずにばらまいた、別のゲストあてのものに手を出さないため。
 * まだ 1 つも分からない NIC（bk_nic.macs = 0）では、すべてゲストあてとみなす */
struct bk_mac { __u32 ifindex; __u8 mac[6]; __u8 pad[2]; };
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 4096);
	__type(key, struct bk_mac);
	__type(value, __u8);
} bk_macs SEC(".maps");
struct bk_nic { __u32 vmid, macs; };
/* ifindex → ゲスト */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, __u32);
	__type(value, struct bk_nic);
} bk_nics SEC(".maps");

static __always_inline struct bk_rule *match(__u32 scope, __be32 addr)
{
	struct bk_key k = { .bits = 64, .scope = scope };
	__builtin_memcpy(k.ip, &addr, 4);
	struct bk_rule *r = bpf_map_lookup_elem(&bk_deny, &k);
	/* 期限は、プロセスが動いていなくても守る */
	return r && r->until && bpf_ktime_get_boot_ns() > r->until ? 0 : r;
}

static __always_inline __u16 fold(__u32 s)
{
	s = (s & 0xffff) + (s >> 16);
	s = (s & 0xffff) + (s >> 16);
	return ~s;
}

/* SYN を、受けた側からの RST-ACK に書き換えて、ゲストが出したものとしてブリッジに戻す */
static __always_inline int reset(struct __sk_buff *skb, __u32 off, struct iphdr *ip)
{
	struct { __be16 sport, dport; __be32 seq, ack; __u8 doff, flags; __be16 win, check, urg; } t;
	struct ethhdr e;
	__u32 l4 = off + sizeof(*ip);
	if (bpf_skb_load_bytes(skb, l4, &t, sizeof(t)) < 0 || bpf_skb_load_bytes(skb, 0, &e, sizeof(e)) < 0)
		return TCX_DROP;
	if (bpf_skb_change_tail(skb, l4 + sizeof(t), 0) < 0)
		return TCX_DROP;
	__u8 mac[6];
	__builtin_memcpy(mac, e.h_source, 6);
	__builtin_memcpy(e.h_source, e.h_dest, 6);
	__builtin_memcpy(e.h_dest, mac, 6);
	__be32 a = ip->saddr; ip->saddr = ip->daddr; ip->daddr = a;
	ip->tot_len = bpf_htons(40); ip->ttl = 64; ip->check = 0; ip->frag_off = bpf_htons(0x4000);
	ip->check = fold(bpf_csum_diff(0, 0, (__be32 *)ip, sizeof(*ip), 0));
	__be16 p = t.sport; t.sport = t.dport; t.dport = p;
	t.ack = bpf_htonl(bpf_ntohl(t.seq) + 1); t.seq = 0;
	t.doff = 5 << 4; t.flags = TCP_RST | TCP_ACK; t.win = 0; t.check = 0; t.urg = 0;
	struct { __be32 s, d; __u8 z, proto; __be16 len; } ph = { ip->saddr, ip->daddr, 0, IPPROTO_TCP, bpf_htons(20) };
	__u32 sum = bpf_csum_diff(0, 0, (__be32 *)&ph, sizeof(ph), 0);
	t.check = fold(bpf_csum_diff(0, 0, (__be32 *)&t, sizeof(t), sum));
	bpf_skb_store_bytes(skb, 0, &e, sizeof(e), 0);
	bpf_skb_store_bytes(skb, off, ip, sizeof(*ip), 0);
	bpf_skb_store_bytes(skb, l4, &t, sizeof(t), 0);
	return bpf_redirect(skb->ifindex, BPF_F_INGRESS);
}

SEC("tcx/egress") int bk_eg(struct __sk_buff *skb)
{
	__u32 off;
	struct iphdr ip;
	__u8 f;
	if (parse_l2(skb, &off) != bpf_htons(ETH_P_IP) || bpf_skb_load_bytes(skb, off, &ip, sizeof(ip)) < 0)
		return TCX_NEXT;
	if (ip.protocol != IPPROTO_TCP || (ip.frag_off & bpf_htons(0x1fff)) || bpf_skb_load_bytes(skb, off + ip.ihl * 4 + 13, &f, 1) < 0)
		return TCX_NEXT;
	if ((f & (TCP_SYN | TCP_ACK)) != TCP_SYN) /* つながっている通信と、ゲストから始めた通信の返事は通す */
		return TCX_NEXT;
	__u32 idx = skb->ifindex;
	struct bk_nic *n = bpf_map_lookup_elem(&bk_nics, &idx);
	if (!n)
		return TCX_NEXT;
	if (n->macs) {
		struct bk_mac m = { .ifindex = idx };
		if (bpf_skb_load_bytes(skb, 0, m.mac, 6) < 0 || !bpf_map_lookup_elem(&bk_macs, &m))
			return TCX_NEXT;
	}
	struct bk_rule *r = match(n->vmid, ip.saddr);
	if (!r && !(r = match(0, ip.saddr)))
		return TCX_NEXT;
	__sync_fetch_and_add(&r->hits, 1);
	if (!r->rst || ip.ihl != 5)
		return TCX_DROP;
	return reset(skb, off, &ip);
}
char LICENSE[] SEC("license") = "Dual BSD/GPL";
