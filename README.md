# Zelogx Bridgedeck

[日本語](README_jp.md)

A live view of the network traffic on Proxmox VE, in your browser. Nothing is installed inside your VMs or containers.

![Bridgedeck showing live traffic between guests, bridges and the Internet](assets/bridges.webp)

| Topology | World map |
| --- | --- |
| ![Topology](assets/topology-en.png) | ![World map](assets/map-en.png) |

The screenshots on this page use made-up data and show a very busy example. A typical home will rarely look this lively. The map in particular stays almost empty by default, because your router drops connections from the Internet first (to see them, go to [See what arrives from the Internet](#see-what-arrives-from-the-internet-sink)).

- Animated diagrams and a world map of the traffic between guests, the LAN and the Internet
- CPU usage of each guest (the size of its circle), and how much it has to wait for CPU, disk or memory (PSI, the color). The same for the whole host, with a hint whether to suspect the guest's limits or the host
- TCP ZeroWindow, sent when a receiver cannot keep up, shown on the line between the two
- Listening TCP ports of each guest, learned from real SYN-ACKs without scanning
- Guests sail into the diagram when they start
- Inbound connections from the Internet, with port scan detection
- Packet capture of the traffic you pick, with the results explained in plain language
- Temporary blocking of peers you pick (off by default)

> This is an early version (0.2).

Bridgedeck is most interesting on a host where several VMs and containers are already running. On a fresh Proxmox VE with little traffic, there is not much to see.

## Requirements

- Proxmox VE 9 (tested with 9.0.3 and 9.3.1), a single node
- In a cluster, it can be installed on one node only

## What it does to your host

- **It only watches.** Small eBPF programs on the host side of each guest's NIC count packets and pass them on. Network, firewall and guest settings of PVE are not changed. There are two exceptions: blocking, which is off until you turn it on, and the sink container, which is created only when you run `bridgedeck sink create`
- **It is light.** The services used less than 0.1% of one CPU core, even while a VM and a container exchanged about 65 Gbps, and about 30 to 50 MB of memory in total. The eBPF programs add a little work for each packet: in that test, the top speed from the VM to the container was about 10% lower (64 instead of 70 Gbps), and in the other direction there was no clear difference. Very many small packets per second have not been measured yet
- **It spares your disk.** Live data stays in memory. Only small summaries (once an hour) and the captures you take are written to disk. See [Records it keeps](#records-it-keeps) for what they contain
- **If it stops, your traffic does not.** Guests keep communicating, and everything that was blocked passes again

## Install

Download the deb from [Releases](https://github.com/zelogx/bridgedeck/releases) to the PVE host, then run as root:

```bash
apt install ./bridgedeck_<version>_amd64.deb
bridgedeck setup
```

`setup` checks the environment first. If a requirement is not met, it stops without changing anything.

### Check the download

The files on the Releases page are built by GitHub Actions and carry a signed proof of where they came from. To check it, run this with the [GitHub CLI](https://cli.github.com/) on any PC:

```bash
gh attestation verify bridgedeck_<version>_amd64.deb --repo zelogx/bridgedeck --signer-workflow zelogx/bridgedeck/.github/workflows/build.yml
```

It shows that the file was built from this repository and was not changed afterwards. The list of bundled components (SBOM, CycloneDX) is next to the deb, and in `/usr/share/doc/bridgedeck/sbom.cdx.json` after installation.

### Update

Install the newer deb in the same way (`apt install ./bridgedeck_<version>_amd64.deb`). Settings and records are kept.

## Open

Add the line shown at the end of `setup` to the **hosts file of the PC with your browser** (or add the name to your own DNS).

```
192.0.2.10 bridgedeck-<node>.internal
```

- Windows: `C:\Windows\System32\drivers\etc\hosts` (open it as administrator)
- macOS and Linux: `/etc/hosts`

Open `https://bridgedeck-<node>.internal:8787/` and log in with your PVE account. You can choose another name with `bridgedeck setup --name`.

The certificate is signed by the CA of your PVE. On a PC that does not trust this CA, you will see the same kind of warning as for the PVE web interface.

### Why can't I open it by IP address?

**To keep the login cookie of Proxmox VE itself away from Bridgedeck.**

Browser cookies do not distinguish ports. If you use the PVE web interface at `https://192.0.2.10:8006`, your browser would also send the PVE login cookie to `https://192.0.2.10:8787`. If a weakness were ever found in Bridgedeck and someone took it over, they could take over your PVE administrator session as well.

With a name different from the one you use for PVE, the browser does not send the PVE cookie. For the same reason, the host name of the PVE node itself cannot be used, and you log in to Bridgedeck separately.

If you cannot edit the hosts file, SSH forwarding also works:

```bash
ssh -L 8787:localhost:8787 root@<IP of your PVE>
```

Then open `https://localhost:8787/`.

## Who can use it

| Action | Condition |
| --- | --- |
| View | Permission to see everything in PVE (such as PVEAuditor) |
| Capture packets | Member of the group `bridgedeck-capture` |
| Block peers | Member of the group `bridgedeck-block`, after `bridgedeck block enable` |

```bash
pveum user modify <user> --append --groups bridgedeck-capture
```

## Language

The page follows your browser's language (English or Japanese). You can change it on the login page and in the settings (the gear at the top right). Commands follow your locale or the language of your PVE datacenter; `bridgedeck --lang en status` sets it explicitly. Logs are in English.

## External queries

By default, Bridgedeck asks external servers for the following. Use `bridgedeck setup --local-only`, or empty `WEB_OPTS` in `/etc/bridgedeck/bridgedeck.conf`, to turn this off.

- Your own public IP (Cloudflare)
- Your Internet connection type (STUN servers of Cloudflare and Google)
- Names of peers, by reverse DNS lookup (the DNS server this host uses)

Countries and operators are looked up in local data (DB-IP Lite), so no peer IP is sent out for that. `setup` asks before downloading the data.

## Records it keeps

They stay in `/var/lib/bridgedeck-web` on this host. Nothing is sent out.

| Record | Kept for |
| --- | --- |
| Number of inbound connections from the Internet, with peer IPs and ports | Hourly numbers: 8 weeks. Peers: up to 20,000 |
| Listening ports of each guest | 30 days after they were last used |
| Traffic and CPU time of each guest (hourly totals, without peers) | 4 weeks |

The traffic and CPU totals are not shown yet. They are recorded in advance, so that the next version can show whether a guest is busier than usual. To stop keeping the last two, add `-history=false` to `WEB_OPTS` in `/etc/bridgedeck/bridgedeck.conf` and run `systemctl restart bridgedeck`. What was recorded until then is in `/var/lib/bridgedeck-web/guests.json.gz`, which you can delete.

## See what arrives from the Internet (sink)

In most homes, the router drops scans from the Internet before Bridgedeck can see them. To see them, create a small empty container (a sink) and point the DMZ of your router at it.

```bash
bridgedeck sink create --ip 192.0.2.250/24   # a free IP on your LAN
bridgedeck sink status                       # is it closed? how much has arrived?
bridgedeck sink remove                       # after turning off the DMZ in your router
```

- The sink listens on nothing and refuses every TCP connection. The command checks from the outside that it is closed before it tells you to set the DMZ
- **Do not point the DMZ at anything else.** A PC or a NAS there would be exposed to the Internet
- How much you see depends on your line. If nothing shows up for a while, it is not necessarily broken

  | Line | What arrives | For reference: TCP connections per day |
  | --- | --- | --- |
  | Your own public IPv4 address (such as PPPoE) | All ports | about 13,000 |
  | Shared IPv4 address (such as MAP-E) | Only the ports assigned to you (240 in this example) | about 15 |
  | DS-Lite, CGNAT | Nothing | 0 |

  Measured for about two days in December 2026 on the PPPoE line of one home in Japan. The MAP-E number is calculated from the part of those records that hit the assigned ports. It varies with your line and over time
- We recommend kernel 7.0.14-25 or later on your PVE (check with `uname -r`; a reboot is needed after the update). Bridgedeck also works with older kernels, but they have a flaw that can be attacked with SYN packets carrying IP options (CVE-2026-98432). The sink drops TCP packets with IP options, but this protects only the sink. Other containers, such as your public servers, use the kernel of the host and are affected. For VMs, what matters is the kernel inside the VM
- This adds one container to your PVE. `bridgedeck uninstall` removes it as well

## Everyday commands

```bash
bridgedeck status               # is everything running?
systemctl stop bridgedeck       # stop everything
systemctl restart bridgedeck    # after changing /etc/bridgedeck/bridgedeck.conf
bridgedeck uninstall            # remove everything
```

`uninstall` removes the services, records and settings, and the user, token and groups created in PVE. What remains are the journal entries, and packages that were installed along with it (such as tcpdump, if you did not have it).

## Limits of this version

- Runs on a single node. Connections that existed before Bridgedeck started may be missing their path through a router
- **What the PVE firewall drops before it reaches the guest is not shown.** Bridgedeck counts at the guest's NIC, behind the firewall
- Only IPv4 TCP connections can be blocked. When the PVE firewall is active for the guest, "Send RST" looks like no reply to the peer, because the PVE firewall drops the RST. The same happens to the guest's own RST
- Tested with Linux bridges (with and without the PVE firewall, VLAN tags, VLAN-aware bridges, 32 NICs) and with Open vSwitch (containers, with and without the PVE firewall, VLAN tags). SDN VNets have not been tested yet
- NICs whose packets do not pass a tap or veth on the host (PCI passthrough, SR-IOV, DPDK vhost-user) are not visible

## License

© 2026 Zelogx

- Bridgedeck is licensed under **AGPL-3.0** ([LICENSE](LICENSE)). It is free to use, including in companies. If you distribute it, or let others use a modified version over a network, you must provide the source, including your changes, under the same license
- The eBPF programs (`bpf/`) are available under GPL-2.0 or BSD-2-Clause, at your choice
- If the AGPL does not work for you (for example, to build it into a product without publishing the source), a **commercial license** will be available. Please contact us at [zelogx.com](https://www.zelogx.com/)
- The license does not include permission to use the names or logos "Zelogx" and "Bridgedeck"
- Country and operator data is the Lite version of [DB-IP](https://db-ip.com) (CC BY 4.0). Other components and their licenses are listed in `/usr/share/doc/bridgedeck/copyright` in the package

Bug reports and feature requests are welcome as issues. Code contributions are not accepted for now ([CONTRIBUTING.md](CONTRIBUTING.md)).

Proxmox is a registered trademark of Proxmox Server Solutions GmbH. Bridgedeck is not affiliated with or endorsed by Proxmox.
