// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

package main

import "testing"

// tcpdump が途中で終わったときは、数の行ではなく、理由の行を伝える
func TestReason(t *testing.T) {
	const tail = "\n0 packets captured\n0 packets received by filter\n0 packets dropped by kernel\n"
	for in, want := range map[string]string{
		"tcpdump: listening on veth1i0, link-type EN10MB (Ethernet)\ntcpdump: pcap_loop: The interface disappeared" + tail: "tcpdump: pcap_loop: The interface disappeared",
		"tcpdump: listening on veth1i0, link-type EN10MB (Ethernet)" + tail:                                                "x",
		"tcpdump: veth1i0: No such device exists":                                                                          "tcpdump: veth1i0: No such device exists",
		"": "x",
	} {
		if s := first1(in, "x"); s != want {
			t.Errorf("%q: %q", in, s)
		}
	}
}
