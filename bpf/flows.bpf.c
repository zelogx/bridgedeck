// SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause
// © 2026 Zelogx
// NIC ごと・5 タプルごとの集計。パケットは書き換えず、必ず次の処理に渡す（TCX_NEXT）。
#include "parse.h"

struct flow_val {
	__u64 bytes; /* L2 ヘッダー込みの skb->len。NIC のカウンタと同じ数え方 */
	__u64 pkts;  /* GSO でまとめられたものは分けて数える */
	__u32 syn, synack, rst;
	__u32 isn; /* 最後に見た SYN（SYN-ACK）の SEQ。NAT の前後の突き合わせに使う */
	__u32 zwin; /* ZeroWindow。RST と SYN のウィンドウは意味が違うので除く。相手が FIN を送った後のものも除く */
	__u32 fin; /* この向きに FIN が流れた。同じポートの組で次の接続が始まる（SYN）と 0 に戻す */
};

struct nic_key { __u32 ifindex, dir; };
/* total = すべて。other = フローにしなかったもの（解析できない、ゲスト宛てでない） */
struct nic_val { __u64 bytes, pkts, skbs, other_bytes, other_pkts; };
/* ゲストが ARP・ND で名乗った IP。値は最後に見た時刻 */
struct addr_key { __u32 ifindex; __u8 ip[16]; __u8 family; __u8 pad[3]; };
struct mac_key { __u32 ifindex; __u8 mac[6]; __u8 pad[2]; };

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 65536);
	__type(key, struct flow_key);
	__type(value, struct flow_val);
} bd_flows SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 4096);
	__type(key, struct nic_key);
	__type(value, struct nic_val);
} bd_nics SEC(".maps");

/* ゲストが送信元に使った MAC。「ゲスト宛てか」の判定に使う */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 8192);
	__type(key, struct mac_key);
	__type(value, __u8);
} bd_macs SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 4096);
	__type(key, struct addr_key);
	__type(value, __u64);
} bd_addrs SEC(".maps");

SEPARATE int learn_addr(struct __sk_buff *skb, struct flow_key *k, struct l4_info *l4)
{
	if (!k || !l4)
		return 0;
	struct addr_key a = { .ifindex = skb->ifindex };
	if (k->family == 6 && k->proto == IPPROTO_ICMPV6) {
		__u8 type = 0;
		bpf_skb_load_bytes(skb, l4->off, &type, 1);
		if (type == 135) /* 近隣要請: 送信元 */
			__builtin_memcpy(a.ip, k->src, 16);
		else if (type != 136 || bpf_skb_load_bytes(skb, l4->off + 8, a.ip, 16) < 0) /* 近隣広告: 対象 */
			return 0;
		a.family = 6;
	} else if (!k->family) {
		struct { __be16 hrd, pro; __u8 hln, pln; __be16 op; __u8 sha[6]; __u8 spa[4]; } arp;
		__u32 off;
		if (parse_l2(skb, &off) != bpf_htons(ETH_P_ARP) || bpf_skb_load_bytes(skb, off, &arp, sizeof(arp)) < 0)
			return 0;
		if (arp.pro != bpf_htons(ETH_P_IP) || arp.hln != 6 || arp.pln != 4)
			return 0;
		__builtin_memcpy(a.ip, arp.spa, 4);
		a.family = 4;
	} else {
		return 0;
	}
	__u32 *w = (__u32 *)a.ip;
	if (!(w[0] | w[1] | w[2] | w[3])) /* 0.0.0.0 と :: */
		return 0;
	__u64 now = bpf_ktime_get_ns();
	bpf_map_update_elem(&bd_addrs, &a, &now, BPF_ANY);
	return 0;
}

/* 外からゲストに届いた SYN の特徴。送信元の IP ごとに、読み出されるまでの間の最初の 1 つだけ。
 * collector が読むたびに消す。SYN でなければ通らない */
struct syn_key { __u8 src[16]; };
struct syn_val {
	__u8 dst[16];
	__u32 ifindex, seq; /* seq はネットワークの並び */
	__be16 sport, dport, win, id, len, frag;
	__u8 family, ttl, tos, optlen;
	__u8 opts[40];
};
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 4096);
	__type(key, struct syn_key);
	__type(value, struct syn_val);
} bd_syns SEC(".maps");

SEPARATE int learn_syn(struct __sk_buff *skb, struct flow_key *k, struct l4_info *l4)
{
	if (!k || !l4)
		return 0;
	struct syn_key s;
	__builtin_memcpy(s.src, k->src, 16);
	if (bpf_map_lookup_elem(&bd_syns, &s))
		return 0;
	struct syn_val v = { .ifindex = skb->ifindex, .seq = l4->seq, .sport = k->sport, .dport = k->dport, .family = k->family };
	__builtin_memcpy(v.dst, k->dst, 16);
	bpf_skb_load_bytes(skb, l4->off + 14, &v.win, 2);
	if (k->family == 4) {
		struct iphdr ip;
		if (bpf_skb_load_bytes(skb, l4->l3, &ip, sizeof(ip)) < 0)
			return 0;
		v.ttl = ip.ttl; v.tos = ip.tos; v.id = ip.id; v.len = ip.tot_len; v.frag = ip.frag_off;
	} else {
		bpf_skb_load_bytes(skb, l4->l3 + 4, &v.len, 2);
		bpf_skb_load_bytes(skb, l4->l3 + 7, &v.ttl, 1);
	}
	__u64 n = l4->hdr_len - l4->off - 20; /* 64 ビットにしないと、確かめた範囲が写しに伝わらない */
	/* 上限と下限を 1 つの比較にまとめられると、検査で範囲が分からなくなる。間に asm を挟んで分ける */
	n &= 63;
	asm volatile("" : "+r"(n));
	if (n <= 40) {
		asm volatile("" : "+r"(n));
		if (n >= 4 && bpf_skb_load_bytes(skb, l4->off + 20, v.opts, n) == 0)
			v.optlen = n;
	}
	bpf_map_update_elem(&bd_syns, &s, &v, BPF_NOEXIST);
	return 0;
}

/* ブリッジの出口のゲートウェイを知るための 2 つの表。
 * bd_hops: 外部の IPv4 との通信を受け渡した、隣の MAC。新しいフローができたときだけ書く
 * bd_arps: ゲストに届いた ARP の送信元（MAC → IP） */
struct arp_val { __be32 ip; __u32 pad; __u64 at; };
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 1024);
	__type(key, struct mac_key);
	__type(value, __u64);
} bd_hops SEC(".maps");
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 1024);
	__type(key, struct mac_key);
	__type(value, struct arp_val);
} bd_arps SEC(".maps");

static __always_inline int outside4(const __u8 *a)
{
	return !(a[0] == 0 || a[0] == 10 || a[0] == 127 || a[0] >= 224 || (a[0] == 172 && (a[1] & 0xf0) == 16) ||
		 (a[0] == 192 && a[1] == 168) || (a[0] == 169 && a[1] == 254) || (a[0] == 100 && (a[1] & 0xc0) == 64));
}

static __always_inline void learn_hop(struct __sk_buff *skb, struct flow_key *k, __u32 dir) /* dir は定数で渡す（検査のため） */
{
	struct mac_key m = { .ifindex = skb->ifindex };
	if (k->family != 4 || !outside4(dir ? k->src : k->dst) || bpf_skb_load_bytes(skb, dir ? 6 : 0, m.mac, 6) < 0)
		return;
	__u64 now = bpf_ktime_get_ns();
	bpf_map_update_elem(&bd_hops, &m, &now, BPF_ANY);
}

SEPARATE int learn_arp(struct __sk_buff *skb)
{
	struct { __be16 hrd, pro; __u8 hln, pln; __be16 op; __u8 sha[6]; __u8 spa[4]; } arp;
	__u32 off;
	if (parse_l2(skb, &off) != bpf_htons(ETH_P_ARP) || bpf_skb_load_bytes(skb, off, &arp, sizeof(arp)) < 0)
		return 0;
	if (arp.pro != bpf_htons(ETH_P_IP) || arp.hln != 6 || arp.pln != 4)
		return 0;
	struct mac_key m = { .ifindex = skb->ifindex };
	struct arp_val v = { .at = bpf_ktime_get_ns() };
	__builtin_memcpy(m.mac, arp.sha, 6);
	__builtin_memcpy(&v.ip, arp.spa, 4);
	if (v.ip)
		bpf_map_update_elem(&bd_arps, &m, &v, BPF_ANY);
	return 0;
}

/* ゲストが ARP で聞いた相手と、その返事。返事がなければ、ゲストは IP のパケットを送れないので、フローには何も出ない。
 * first: 前の返事の後、最初に聞いた時刻。answered: 相手からの ARP が届いた時刻。n: first から聞いた回数 */
struct ask_key { __u32 ifindex; __be32 ip; };
struct ask_val { __u64 first, last, answered; __u32 n, pad; };
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 2048);
	__type(key, struct ask_key);
	__type(value, struct ask_val);
} bd_asks SEC(".maps");

SEPARATE int learn_ask(struct __sk_buff *skb, __u32 dir)
{
	struct { __be16 hrd, pro; __u8 hln, pln; __be16 op; __u8 sha[6]; __u8 spa[4]; __u8 tha[6]; __u8 tpa[4]; } arp;
	__u32 off, from;
	if (parse_l2(skb, &off) != bpf_htons(ETH_P_ARP) || bpf_skb_load_bytes(skb, off, &arp, sizeof(arp)) < 0)
		return 0;
	if (arp.pro != bpf_htons(ETH_P_IP) || arp.hln != 6 || arp.pln != 4)
		return 0;
	struct ask_key k = { .ifindex = skb->ifindex };
	__u64 now = bpf_ktime_get_ns();
	__builtin_memcpy(&from, arp.spa, 4);
	__builtin_memcpy(&k.ip, dir ? arp.spa : arp.tpa, 4);
	if (!from || !k.ip)
		return 0;
	struct ask_val *v = bpf_map_lookup_elem(&bd_asks, &k);
	if (dir) { /* 相手から何か届けば、いることが分かる。聞いていない相手は覚えない */
		if (v)
			v->answered = now;
		return 0;
	}
	if (arp.op != bpf_htons(1) || from == k.ip) /* 自分の IP を知らせるものは除く */
		return 0;
	if (!v) {
		struct ask_val one = { .first = now, .last = now, .n = 1 };
		bpf_map_update_elem(&bd_asks, &k, &one, BPF_ANY);
		return 0;
	}
	if (v->answered >= v->first) {
		v->first = now;
		v->n = 1;
	} else {
		v->n++;
	}
	v->last = now;
	return 0;
}

/* 届けられなかった通信についての ICMP。中に入っている元のパケットの宛先を読む。collector が読むたびに消す */
struct icmp_key {
	__u8 from[16];
	__u8 dst[16];
	__u32 ifindex;
	__be16 dport;
	__u8 proto, type, code, dir, family, pad;
};
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 1024);
	__type(key, struct icmp_key);
	__type(value, __u32);
} bd_icmps SEC(".maps");

SEPARATE int learn_icmp(struct __sk_buff *skb, struct flow_key *k, struct l4_info *l4, __u32 dir)
{
	if (!k || !l4)
		return 0;
	struct icmp_key e = { .ifindex = skb->ifindex, .dir = dir, .family = k->family };
	__u32 off = l4->off + 8, one = 1;
	if (!l4->off || bpf_skb_load_bytes(skb, l4->off, &e.type, 2) < 0) /* type と code */
		return 0;
	if (k->family == 4) {
		struct iphdr ip;
		if ((e.type != 3 && e.type != 11) || bpf_skb_load_bytes(skb, off, &ip, sizeof(ip)) < 0)
			return 0;
		e.proto = ip.protocol;
		__builtin_memcpy(e.dst, &ip.daddr, 4);
		off += ip.ihl * 4;
	} else {
		if (e.type < 1 || e.type > 3 || bpf_skb_load_bytes(skb, off + 6, &e.proto, 1) < 0 ||
		    bpf_skb_load_bytes(skb, off + 24, e.dst, 16) < 0)
			return 0;
		off += 40;
	}
	if (e.proto == IPPROTO_TCP || e.proto == IPPROTO_UDP)
		bpf_skb_load_bytes(skb, off + 2, &e.dport, 2);
	__builtin_memcpy(e.from, k->src, 16);
	__u32 *n = bpf_map_lookup_elem(&bd_icmps, &e);
	if (n)
		__sync_fetch_and_add(n, 1);
	else
		bpf_map_update_elem(&bd_icmps, &e, &one, BPF_ANY);
	return 0;
}

/* 逆向きに FIN が流れたか。相手はもう送り終えているので、その後の ZeroWindow は「止めて」の意味にならない。
 * Windows は、閉じ終わった接続の最後の ACK を、ウィンドウ 0 で返すことがある */
SEPARATE int peer_done(struct flow_key *k)
{
	if (!k)
		return 0;
	struct flow_key r = *k;
	__builtin_memcpy(r.src, k->dst, 16);
	__builtin_memcpy(r.dst, k->src, 16);
	r.sport = k->dport;
	r.dport = k->sport;
	r.dir = !k->dir;
	struct flow_val *v = bpf_map_lookup_elem(&bd_flows, &r);
	return v && v->fin;
}

static __always_inline __u64 packets(struct __sk_buff *skb, __u32 hdr_len)
{
	if (skb->gso_segs)
		return skb->gso_segs;
	if (!skb->gso_size || skb->len <= hdr_len)
		return 1;
	return (skb->len - hdr_len + skb->gso_size - 1) / skb->gso_size;
}

static __always_inline void add_flow(struct flow_val *v, __u64 bytes, __u64 pkts, __u8 f, __u8 win0)
{
	__sync_fetch_and_add(&v->bytes, bytes);
	__sync_fetch_and_add(&v->pkts, pkts);
	if (!(f & (TCP_SYN | TCP_RST))) {
		if (win0)
			__sync_fetch_and_add(&v->zwin, 1);
		return;
	}
	/* 足す先を条件で変えると、CAP_PERFMON なしでは検査に通らない。
	 * 足す先は固定し、足す値（0 か 1）を変える */
	__u32 syn = (f & TCP_SYN) != 0, ack = (f & TCP_ACK) != 0;
	__sync_fetch_and_add(&v->syn, syn & (ack ^ 1));
	__sync_fetch_and_add(&v->synack, syn & ack);
	__sync_fetch_and_add(&v->rst, (f & TCP_RST) != 0);
}

/* 送信元 MAC を覚える（ingress）／宛先がこのゲストの MAC かを調べる（egress） */
static __always_inline int for_guest(struct __sk_buff *skb, __u32 dir)
{
	struct mac_key m = { .ifindex = skb->ifindex };
	if (bpf_skb_load_bytes(skb, dir ? 0 : 6, m.mac, 6) < 0)
		return 0;
	__u8 *known = bpf_map_lookup_elem(&bd_macs, &m);
	if (dir)
		return known != 0;
	if (!known) {
		__u8 one = 1;
		bpf_map_update_elem(&bd_macs, &m, &one, BPF_ANY);
	}
	return 1;
}

static __always_inline void count(struct __sk_buff *skb, __u32 dir)
{
	struct flow_key k = { .ifindex = skb->ifindex, .dir = dir };
	struct l4_info l4 = {};
	int ok = parse_packet(skb, &k, &l4) == 0;
	ok = for_guest(skb, dir) && ok;
	if (!dir)
		learn_addr(skb, &k, &l4);
	else if (!k.family)
		learn_arp(skb);
	if (!k.family)
		learn_ask(skb, dir);
	__u64 bytes = skb->len, pkts = packets(skb, l4.hdr_len);

	struct nic_key nk = { .ifindex = skb->ifindex, .dir = dir };
	struct nic_val *n = bpf_map_lookup_elem(&bd_nics, &nk);
	if (!n) {
		struct nic_val zero = {};
		bpf_map_update_elem(&bd_nics, &nk, &zero, BPF_NOEXIST);
		n = bpf_map_lookup_elem(&bd_nics, &nk);
	}
	if (n) {
		__sync_fetch_and_add(&n->bytes, bytes);
		__sync_fetch_and_add(&n->pkts, pkts);
		__sync_fetch_and_add(&n->skbs, 1);
		if (!ok) {
			__sync_fetch_and_add(&n->other_bytes, bytes);
			__sync_fetch_and_add(&n->other_pkts, pkts);
		}
	}
	if (!ok)
		return;

	struct flow_val *v = bpf_map_lookup_elem(&bd_flows, &k);
	if (!v) {
		/* 同時に作られても数を失わないように、0 で作ってから足す */
		struct flow_val zero = {};
		bpf_map_update_elem(&bd_flows, &k, &zero, BPF_NOEXIST);
		v = bpf_map_lookup_elem(&bd_flows, &k);
		if (!v)
			return;
		learn_hop(skb, &k, dir);
	}
	__u8 win0 = l4.win0;
	if (win0 && peer_done(&k))
		win0 = 0;
	add_flow(v, bytes, pkts, l4.tcp_flags, win0);
	if (k.proto == (k.family == 4 ? IPPROTO_ICMP : IPPROTO_ICMPV6))
		learn_icmp(skb, &k, &l4, dir);
	if (l4.tcp_flags & TCP_SYN)
		v->isn = l4.seq;
	if (l4.tcp_flags & (TCP_SYN | TCP_FIN))
		v->fin = !(l4.tcp_flags & TCP_SYN);
	if (dir && (l4.tcp_flags & (TCP_SYN | TCP_ACK)) == TCP_SYN)
		learn_syn(skb, &k, &l4);
}

SEC("tcx/ingress") int bd_in(struct __sk_buff *skb) { count(skb, 0); return TCX_NEXT; }
SEC("tcx/egress") int bd_eg(struct __sk_buff *skb) { count(skb, 1); return TCX_NEXT; }

char LICENSE[] SEC("license") = "Dual BSD/GPL";
