# How Bridgedeck counts, and how to read its answers

[日本語](COUNTING_jp.md) · Shown on the host by `bridgedeck explain`

This page is for anyone who has to trust the numbers while debugging, people and AI assistants alike. You should not need to read the source code.

## In short

- On the PVE host, run `bridgedeck diagnose` (as root) first. It says how far each failed TCP connection got, and which NICs are losing packets. `--json` gives the same data for programs
- It reports **where** a connection stopped. It cannot see inside a guest, so it does not claim to know why
- It only reads. It changes no setting and sends no packet

## Where it counts

eBPF programs `bd_in` and `bd_eg` are attached with TCX to the host side of each guest's NIC: `tap<VMID>i<N>` for a VM, `veth<VMID>i<N>` for a container (`net<N>` in PVE). They run before other TCX programs, always pass the packet on (`TCX_NEXT`), and never change it. `journalctl -u bridgedeck-collector` shows each one as `attach tap...: OK`.

| In Bridgedeck | On the host NIC | Meaning |
| --- | --- | --- |
| `out` (`bd_in`) | ingress | the guest sent it |
| `in` (`bd_eg`) | egress | it is about to be handed to the guest |

The order matters:

```
guest sends    → [counted as out] → PVE rate limit → PVE firewall → bridge
bridge         → PVE firewall → [counted as in] → qdisc → tap/veth queue → guest
```

- `out` includes what the rate limit or the PVE firewall drops right after
- `in` does **not** prove that the guest received it. If the guest is too slow, the packet is dropped after this point. Those are the *drops* below

## What it counts

- A flow is: NIC, direction, protocol, source and destination address, source and destination port. Read every 2 seconds
- **Bytes** include the Ethernet header, the same as the NIC counters. **Packets** are counted after splitting large offloaded (GSO) packets, so they can be higher than what tcpdump shows
- VLAN tags (up to two) are skipped. For tunnels (VXLAN, WireGuard, GTP-U), only the outer packet is seen. PPPoE and ARP are not flows
- Later fragments of a packet have no ports and appear as port 0
- `in` counts only frames sent to a MAC address of that guest. Broadcast, multicast and flooded frames go to "others"
- `syn`, `synack`, `rst`: packets with these flags (`syn` is SYN without ACK). `zwin`: the sender announced a zero window, "stop, my buffer is full". A zero window sent after the other side has sent its FIN is not counted: nothing more is coming, and Windows can end a normal connection that way
- `conn` marks one TCP connection. It is a hash of the first sequence number, which NAT normally keeps, so the same connection can be followed across a router with NAT. A proxy opens a new connection, so the mark changes there. It is empty if the SYN was not seen
- An IP address belongs to the guest that announced it by ARP or ND. A guest can lie about this

## Drops

Counted after `in`, per NIC and not per connection:

- `queue`: `tx_dropped` of the tap or veth. The guest did not take packets fast enough
- `qdisc`: dropped while waiting, just before that

**tcpdump does not show these drops.** It looks at the packet just before the tap drops it. In a test with a router VM that could not receive, tcpdump showed all 3,000 packets on the tap, while `tx_dropped` rose by about 2,000. The qdisc can also report everything as sent. Check both counters:

```
cat /sys/class/net/tap<VMID>i<N>/statistics/tx_dropped
tc -s qdisc show dev tap<VMID>i<N>
```

## What `diagnose` says

Each answer explains itself, so that you do not have to work it out again:

- `seen`: where it stopped. `path`: every place where the SYN was seen, in order, with the addresses there. `answered` marks the places where the answer came back
- `proves`: what is already ruled out. It follows from where Bridgedeck counts, so there is no need to test it again
- `possible`: the causes that remain, most likely first
- `same_explanation_as_problem`: the three above are the same as those of problem number N in the list (counted from 1), so they are not repeated

- `last_seconds_ago`: how old the last failure is. If it is older than your change, nobody has tried again since, so it says nothing about the change
- `recovered`: connections that failed before and work now. **This is the proof that a fix worked.** A failure that is merely gone from `problems` after 10 minutes proves nothing

After a change, wait for the result of a new attempt with `wait_seconds` (up to 30). The answer comes as soon as one fails or works. `new_attempt_while_waiting: false` means that nobody tried in that time.

A connection is judged when its SYN has had no answer for 5 seconds, or at once if it was refused.

| `kind` | What was seen | What to check next |
| --- | --- | --- |
| `refused` | A RST came back. `at` sent it (none: something outside this host, or the PVE firewall with REJECT) | Is the service running on that port? |
| `no_reply` | The SYN reached the destination guest `at`. No answer | The firewall inside that guest, or a broken checksum (see below) |
| `router_stop` | The SYN went into `at`, which should forward it, and did not come out | The route inside `at` first, then its firewall rules |
| `stopped_in` | Like `router_stop` or `no_reply`, but `at` has not announced an IP address since Bridgedeck started, so its role is unknown | The firewall inside `at`. To learn its role, ping it once and look again |
| `left_no_reply` | The SYN left `at` for something outside this host. No answer. The PVE firewall comes after this point | The PVE firewall if it is active on that NIC, the far end, or its route back |
| `not_delivered` | The SYN left `at`, but did not reach the guest `to` on this host | If the two are on different networks, the router between them. `host_path` tells if this host could pass it on. If `separate_tenants` is there, the two look like tenants of MSL Setup (`vnetpj01`, …), which are isolated on purpose. Otherwise PVE firewall, rate limit, bridge or VLAN |
| `reply_stop` | The answer came back to `at`, which did not pass it on | Asymmetric routing, or the state table of the firewall in `at` |
| `reply_lost` | The answer left `at`, but did not reach `to` | PVE firewall, bridge or VLAN on the way back |

- If `dropped` is not 0, packets for `at` were lost just before it, during the attempts. **Suspect that `at` is overloaded before looking at its firewall or routes**
- `partial`: there were too many flows at once, so a hop may have been missed
- `icmp`: an ICMP error about the same destination, with who sent it

## MTU, and the type of network

`mtu_mismatches` lists guests whose MTU is bigger than their network carries. **These connections open normally, and only some transfers hang, so they are not in `problems`.** This is common on VXLAN and EVPN zones, which carry 1450 on an ordinary 1500 network, while a guest often stays at 1500.

- The MTU of the guest is worked out from the MSS in the SYN packets it sent to another guest on this host. It is unknown (left out) until such a SYN is seen, so an empty list does not prove that the MTU is right
- Whether a transfer hangs depends on its size, on offload settings (TSO/GSO) and on the MTU of the other end. In our tests the same 3 MB download hung once and worked another time. One success does not rule this out
- Only the guest that opens connections is found. A server that only answers is not checked
- The MTU of the network is the one of the bridge or VNet on this host
- `network` shows the type of each bridge (Linux bridge or Open vSwitch, SDN zone type, VLAN-aware, physical ports) with `notes` on what is different when debugging it

## The routes of the host

`answered_tcp_ports` in `network` lists the TCP ports on which a guest really answered a connection in the last 30 days: it sent a SYN-ACK from its own address. This is a record of what worked, not a list of listening ports. A port nobody has reached yet is missing, even if a service listens there. Bridgedeck never looks inside guests; to see what listens now, run `ss -ltn` in the guest. `syn_acks` also counts repeated SYN-ACKs. Without `vmid`, only the 10 newest ports of each guest are shown (`older_not_shown` has the rest), with `vmid` 50.

`host_routing` in `network` has the routes of the Proxmox VE host, read every 5 seconds. They matter when the host itself is the gateway of guests (SDN simple and EVPN zones, or routing by the host).

- All tables are included. `table` 254 is the main one. VRFs, as in EVPN zones, use their own tables
- `kind` is empty for normal routes. `blackhole`, `unreachable` and `prohibit` stop the traffic on purpose
- `ipv4_forwarding` or `ipv6_forwarding` is `false`: the host does not route for guests. This is normal if a router VM does it. Exception: if `ipv4_forwarding_interfaces` is there, forwarding is on for these interfaces only. SDN VNets with a gateway work this way: `net.ipv4.ip_forward` stays 0, and the host still routes for them
- `extra_policy_rules` is not 0: rules choose the table, so the main table alone does not tell the way
- **Routes inside guests are not visible**, including those of a router VM. Look them up inside the guest
- Left out: addresses of the host itself, multicast, link-local, and all but the first 200 routes (`omitted`)

## The PVE firewall section

Shows the settings at the moment you ask, with the PVE defaults filled in for anything not set. It needs only read access.

- A guest is filtered only if **all three** are on: the datacenter, the guest, and the firewall checkbox of that NIC. `active` lists the NICs where this is the case
- If the datacenter is off (the default), the firewall stops nothing at all
- `policy_in` and `policy_out` exist for the datacenter (traffic of the host itself) and for each guest. The host level has no policies, only on/off
- Defaults: in `DROP`, out `ACCEPT`, forward `ACCEPT`. The forward policy works only with the nftables version
- If the datacenter is off, the guests are left out of the JSON, because their settings have no effect
- Forward rules (datacenter, host, VNet) work even if the firewall checkbox of a NIC is off, but only with the nftables version. So `active` alone does not tell that nothing blocks a routed connection
- Only the number of enabled rules is shown here. To see which rules apply to one connection, ask the `firewall` tool with the two IP addresses and the port. It resolves IPSets, aliases and security groups, and returns only the matching rules, in the order they take effect. Comments are left out
- `firewall` also shows `loaded_nftables`: the lines that really are in the kernel for that connection, from `nft list ruleset`. If they differ from the settings (not applied yet, or rules added by hand), the verdict follows the loaded rules and `differs_from_settings` says so. With `full_ruleset` it returns all of them
- In the output for programs, only the guests on the path of a failed connection are listed
- These are settings, not proof. Whether a packet was really dropped is told by where it stopped

## What it cannot tell

- Anything but failed TCP connections: UDP, ping and slow connections are not judged
- A wrong route inside the client. **If nothing is seen, suspect the routes next.** A gateway that does not answer ARP is shown in `arp_unanswered` (IPv4, after 3 requests without an answer, while the guest keeps asking). `gateway` is true if the address is the gateway in the PVE settings of the guest, or the known gateway of the bridge. IPv6 (ND) is not covered
- Traffic that does not pass a tap or veth: the host itself, PCI passthrough, SR-IOV, DPDK (vhost-user)
- Two or more routers in a row without NAT: the order cannot be decided, so it stays silent. **No problem listed does not prove that all is well**
- Connections from the Internet. Failed ones are nearly always scans, so they are left out
- The past: attempts are kept for 10 minutes and forgotten when Bridgedeck restarts

## When you do need tcpdump

- To see the content of packets, or a broken checksum
- For what is listed under "What it cannot tell": UDP, unanswered DHCP or IPv6 ND, and traffic of the host itself
- To see what happens inside a guest, run it inside that guest

It is not needed to find out how far a TCP connection got, and it cannot show packets lost in the tap queue.

## Checksums: a common trap

tcpdump on a tap or veth often says `cksum ... (incorrect)` for healthy packets. With offloading, the checksum is simply not filled in yet. Do not take it as a fault. A checksum is broken only if it is wrong **and** the kernel did not mark it as "not ready" (`TP_STATUS_CSUMNOTREADY`).

## Tested facts

Tried on Proxmox VE 9.3 with an OPNsense 26.7 VM as the router:

- A guest that cannot keep up: packets were lost in the tap queue (`tx_dropped`). The qdisc counted none, and tcpdump showed all of them as delivered
- The usual advice to turn off checksum offloading (ping works, TCP does not) was not needed with this version. All four on/off combinations worked. Reports of the problem are about older versions
- A SYN with a broken checksum is forwarded by the router and silently ignored by the destination. It looks like `no_reply`

## Checking the numbers yourself

Capture at the same place, and compare the bytes: `tcpdump -ni tap<VMID>i<N> -w /tmp/x.pcap`. Seen from tcpdump, `out` is what comes in on that NIC (`-Q in`), and `in` is what goes out (`-Q out`).
