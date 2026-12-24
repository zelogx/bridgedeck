// SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause
// © 2026 Zelogx
// UDP 53 番の中身を collector に渡す。利用者が「DNS の応答から名前を表示」をオンにした
// 間だけ読み込み、取り付ける。いっぱいなら捨てる（集計には影響しない）。
#include "parse.h"

#define DNS_MAX 2048 /* 2 のべき乗にする（下のマスクで使う） */

struct dns_event {
	struct flow_key key;
	__u32 len;
	__u8 data[DNS_MAX];
};

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 20);
} bd_dns SEC(".maps");

static __always_inline void dns(struct __sk_buff *skb, __u32 dir)
{
	struct flow_key k = { .ifindex = skb->ifindex, .dir = dir };
	struct l4_info l4 = {};
	if (parse_packet(skb, &k, &l4) < 0 || k.proto != IPPROTO_UDP)
		return;
	if ((dir ? k.sport : k.dport) != bpf_htons(53) || skb->len <= l4.hdr_len)
		return;
	__u32 len = skb->len - l4.hdr_len;
	if (len > DNS_MAX)
		len = DNS_MAX;
	/* 必ず 1〜DNS_MAX になると、カーネルの検査に分かる形にする。
	 * asm は、この計算をコンパイラに省かせないため */
	asm volatile("" : "+r"(len));
	len = ((len - 1) & (DNS_MAX - 1)) + 1;
	struct dns_event *e = bpf_ringbuf_reserve(&bd_dns, sizeof(*e), 0);
	if (!e)
		return;
	e->key = k;
	e->len = len;
	if (bpf_skb_load_bytes(skb, l4.hdr_len, e->data, len) < 0) {
		bpf_ringbuf_discard(e, BPF_RB_NO_WAKEUP);
		return;
	}
	bpf_ringbuf_submit(e, BPF_RB_NO_WAKEUP); /* collector が 2 秒ごとに読む */
}

SEC("tcx/ingress") int bd_dns_in(struct __sk_buff *skb) { dns(skb, 0); return TCX_NEXT; }
SEC("tcx/egress") int bd_dns_eg(struct __sk_buff *skb) { dns(skb, 1); return TCX_NEXT; }

char LICENSE[] SEC("license") = "Dual BSD/GPL";
