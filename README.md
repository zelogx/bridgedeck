# Zelogx Bridgedeck

[日本語](README_jp.md)

See your Proxmox VE network as a live, animated map in your browser: bridges, VNets, VMs and containers, with the traffic flowing between them. Nothing is installed inside your guests.

![Bridgedeck showing live traffic between guests, bridges and the Internet](assets/bridges.webp)

**Watch the video (99 seconds)**: an AI finds out why a connection fails, and fixes it after you say yes.

[![Where did it stop? Bridgedeck for Proxmox VE, on YouTube](assets/video.webp)](https://youtu.be/7QA3JJRnLBY)

| Why a connection fails | World map |
| --- | --- |
| ![Diagnosis of a failed connection](assets/diagnose-en.png) | ![World map](assets/map-en.png) |

The screenshots on this page use made-up data. How lively yours looks depends on your guests and how much they talk. The map stays almost empty by default, because your router drops connections from the Internet first (to see them, go to [See what arrives from the Internet](#see-what-arrives-from-the-internet-sink)).

- An animated drawing of your bridges and VNets, with the kernel router of the host in the middle. It shows the traffic between guests, the LAN and the Internet, and marks where a connection stops. There is a world map, too
- Diagnosis of failed connections: where each one stopped, what is ruled out, and what may be wrong
- A read-only **MCP server**, so an AI assistant can look into network problems without root access to your host ([how to connect](#when-something-does-not-connect), [AI and security](#ai-and-security))
- A live log with a line for each new connection, newest at the top. Filter it by protocol or peer, like `tail -f` piped to `grep` (up to 3,000 lines since you opened the page; kept only in the browser and gone after a reload)
- Pause: hold the traffic of that moment, so that peers no longer come and go while you look (the animation goes on). Data is still received in the background, and the log catches up when you resume (about the last 10 minutes)
- A log of detections: zero windows, failed connections and their recovery, gateways that do not answer, port scans, and SYN packets from masscan, ZMap and Mirai-like malware, each with time and peer. It keeps running while no browser is open, and you filter it the same way
- For VMs and containers with two or more NICs, choose which NIC's bridge they are drawn on
- CPU usage of each guest (the size of its circle), and how much it has to wait for CPU, disk or memory (PSI, the color). The same for the whole host, with a hint whether to suspect the guest's limits or the host
- TCP ZeroWindow, sent when a receiver cannot keep up, shown on the line between the two
- Listening TCP ports of each guest, learned from real SYN-ACKs without scanning
- Guests sail into the diagram when they start
- Inbound connections from the Internet, with port scan detection
- Packet capture of the traffic you pick, with the results explained in plain language
- Temporary blocking of peers you pick (off by default)

> This is an early version (0.3).

Bridgedeck is most interesting on a host where several VMs and containers are already running. On a fresh Proxmox VE with little traffic, there is not much to see.

## Requirements

- Proxmox VE 9 (tested with 9.0.3 and 9.3.1), a single node
- In a cluster, it can be installed on one node only

## What it does to your host

Which processes run, with which permissions, and what happens if one is broken into: see [ARCHITECTURE.md](ARCHITECTURE.md). No long-running process is root, and the one you reach from the browser has no privileges.

- **It only watches.** Small eBPF programs on the host side of each guest's NIC count packets and pass them on. Network, firewall and guest settings of PVE are not changed. There are two exceptions: blocking, which is off until you turn it on, and the sink container, which is created only when you run `bridgedeck sink create`
- **It is light by design.** Small eBPF programs in the kernel, on the host side of each guest's NIC, read only the packet headers and count. Every 2 seconds, Bridgedeck picks up the totals. Packets are not copied, changed or held back. (Payload is read only on request: a capture you start, or names from DNS replies, which is off by default.) The services used less than 0.1% of one CPU core and about 30 to 50 MB of memory in total, even under heavy traffic
- **Each packet costs a little CPU time.** While your CPU has headroom, throughput stays the same. Close to the limit, the top speed drops, and how much depends on your CPU (mostly the speed of a single core) and on the traffic. On a laptop CPU (Core i7-1360P, 28 W; Proxmox VE itself ran in a VM), TCP from a VM to a container ran at the same speed with and without Bridgedeck at 1, 10 and 30 Gbps. With no limit set, it dropped by about 10% (from 53 to 48 Gbps), and a flood of the smallest UDP packets dropped by a little over 20% (from 1.17 to 0.89 million packets per second), about 0.3 microseconds more per packet
- **It spares your disk.** Live data stays in memory. Only small summaries (once an hour) and the captures you take are written to disk. See [Records it keeps](#records-it-keeps) for what they contain
- **If it stops, your traffic does not.** Guests keep communicating, and everything that was blocked passes again

## Install

Run as root on the PVE host. This installs the latest version:

```bash
bash -c "$(curl -fsSL https://raw.githubusercontent.com/zelogx/bridgedeck/main/install.sh)"
bridgedeck setup
```

To install a specific version, add its number after `_`:

```bash
bash -c "$(curl -fsSL https://raw.githubusercontent.com/zelogx/bridgedeck/main/install.sh)" _ 0.3.1
```

[`install.sh`](install.sh) downloads the deb from [Releases](https://github.com/zelogx/bridgedeck/releases), **compares its checksum, and only then** installs it with `apt`. If the checksum does not match, it stops and installs nothing. You can also download the deb yourself and run `apt install ./bridgedeck_<version>_amd64.deb`.

`setup` checks the environment first. If a requirement is not met, it stops without changing anything.

### Before installing: check where the file was built (optional)

`install.sh` compares the checksum for you. The files on the Releases page are also built by GitHub Actions and carry a signed proof of where they came from. To check that too, download the deb on a PC with the [GitHub CLI](https://cli.github.com/) (it needs a GitHub login: `gh auth login`), check it, and then install that same file:

```bash
gh release download --repo zelogx/bridgedeck --pattern "*.deb" --output bridgedeck.deb
gh attestation verify bridgedeck.deb --repo zelogx/bridgedeck --signer-workflow zelogx/bridgedeck/.github/workflows/build.yml
```

Copy `bridgedeck.deb` to the PVE host and run `apt install ./bridgedeck.deb`. For a specific version, add it after `download` (example: `gh release download v0.3.1 …`).

The check shows that the file was built from this repository and was not changed afterwards. The list of bundled components (SBOM, CycloneDX) is next to the deb, and in `/usr/share/doc/bridgedeck/sbom.cdx.json` after installation.

### Update

Run the same install command again (`bridgedeck setup` is not needed). Settings and records are kept.

### Uninstall

You can remove it at any time:

```bash
bridgedeck uninstall
```

After you confirm, this removes the package, the services, the settings, the records and captures, and the user, token and groups created in PVE. Your guests and the network settings of PVE were never changed, so there is nothing to put back. The eBPF programs leave the kernel as soon as the services stop. No reboot is needed. If you created the [sink container](#see-what-arrives-from-the-internet-sink), it is removed too, so turn off the DMZ in your router first.

What remains: entries in the journal of the host, and packages that were installed along with it (such as tcpdump, if you did not have it). If you added them yourself, also delete the [firewall rule](#open), the line in the hosts file of your PC and the line in [`authorized_keys`](#let-other-ai-assistants-such-as-claude-code-use-it-without-giving-them-root).

## Open

Add the line shown at the end of `setup` to the **hosts file of the PC with your browser** (or add the name to your own DNS).

```
192.0.2.10 bridgedeck-<node>.internal
```

- Windows: `C:\Windows\System32\drivers\etc\hosts` (open it as administrator)
- macOS and Linux: `/etc/hosts`

If the PVE firewall is enabled and no rule opens this port yet, `setup` also shows the command to allow it. Bridgedeck never adds the rule itself. Set `--source` to the network of the PC with your browser.

```bash
pvesh create /nodes/<node>/firewall/rules --type in --action ACCEPT --proto tcp \
  --dport 8787 --source 192.0.2.0/24 --enable 1 --comment Bridgedeck
```

`bridgedeck uninstall` does not remove this rule, so delete it yourself.

Open `https://bridgedeck-<node>.internal:8787/` and log in with your PVE account. You can choose another name with `bridgedeck setup --name`.

The certificate is signed by the CA of your PVE. On a PC that does not trust this CA, you will see the same kind of warning as for the PVE web interface.

Once it is open, [tell us what your network looks like](https://github.com/zelogx/bridgedeck/discussions/2). Even one line is welcome.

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
| View | `root@pam`. Other users need permission to see everything in PVE (such as PVEAuditor on `/`) and the group `bridgedeck-view` |
| Capture packets | Member of the group `bridgedeck-capture` (can view too) |
| Block peers | Member of the group `bridgedeck-block` (can view too), after `bridgedeck block enable` |

```bash
pveum user modify <user> --append --groups bridgedeck-view      # view
pveum user modify <user> --append --groups bridgedeck-capture   # capture too
```

A user who is in charge of only some VMs or pools, such as the administrator of a tenant, cannot sign in even as a member of the group, because the map shows every guest and the network of the host. Capturing covers every guest too, and unencrypted traffic can be read in full, so add only people you trust as much as root on the host.

Even root cannot capture until it is in this group. Uninstalling removes the group, so add the users again after a reinstall.

### Keeping the page on a screen

A login ends after 1 hour without use, or after 12 hours. For a screen on the wall, open the settings (the gear at the top right) and press "Keep this page open". That page is no longer logged out by time, and it becomes view only. To go back, log in again.

After Bridgedeck or the browser restarts, log in and press it again.

## Language

The page follows your browser's language (English or Japanese). You can change it on the login page and in the settings (the gear at the top right). Commands follow your locale or the language of your PVE datacenter; `bridgedeck --lang en status` sets it explicitly. Logs are in English.

## External queries

By default, Bridgedeck asks external servers for the following. Use `bridgedeck setup --local-only`, or empty `WEB_OPTS` in `/etc/bridgedeck/bridgedeck.conf`, to turn this off.

- Your own public IP (Cloudflare)
- Your Internet connection type, once a day (STUN servers of Cloudflare and Google). To see the first routers on the way out, it also sends 4 small UDP packets toward 1.1.1.1 that expire after 1 to 4 hops, like traceroute
- Names of peers, by reverse DNS lookup (the DNS server this host uses). That server sees the IP addresses of the peers, including those on your LAN

Countries and operators are looked up in local data (DB-IP Lite), so no peer IP is sent out for that. `setup` asks before downloading the data.

## Records it keeps

They stay in `/var/lib/bridgedeck-web` on this host. Bridgedeck does not send them anywhere. What it asks external servers is in [External queries](#external-queries), and what an AI you connect can read is in [AI and security](#ai-and-security).

| Record | Kept for |
| --- | --- |
| Number of inbound connections from the Internet, with peer IPs and ports | Hourly numbers: 8 weeks. Peers: up to 20,000 |
| Listening ports of each guest | 30 days after they were last used |
| Traffic and CPU time of each guest (hourly totals, without peers) | 4 weeks |
| Detections, with the IPs and ports involved | 30 days, up to 500 for each group of kinds |

The traffic and CPU totals are not shown yet. They are recorded in advance, so that the next version can show whether a guest is busier than usual. To stop keeping the last three, add `-history=false` to `WEB_OPTS` in `/etc/bridgedeck/bridgedeck.conf` and run `systemctl restart bridgedeck`. What was recorded until then is in `guests.json.gz` and `events.json.gz` in `/var/lib/bridgedeck-web`, which you can delete.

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
- Update the kernel of your PVE to 7.0.14-25 or later first (check with `uname -r`; a reboot is needed after the update). Older kernels have a flaw that can be attacked with SYN packets carrying IP options (CVE-2026-98432). **This is a flaw in the Linux kernel, not in Bridgedeck.** A host with an older kernel has it whether Bridgedeck is installed or not. We mention it here because the sink receives connections from the Internet. The sink itself drops TCP packets with IP options
- This adds one container to your PVE. `bridgedeck uninstall` removes it as well

## When something does not connect

Open "Failed connections" on the page and press "Diagnose". It shows where each connection stopped and what may be wrong.

- **Ask an AI, with no setup**: press "Copy text for the AI" and paste it into the AI you already use, such as ChatGPT or Claude
- **Connect the Claude app, once**: press "Make a connection file", double-click the downloaded file and press "Install". From then on, just ask in a chat, and Claude reads the diagnosis by itself

Anyone who can log in can make files for themselves (up to 5; people who may capture can remove those of others). The file contains a secret: anyone who has it can view the diagnosis (but cannot change settings or capture). Do not share it, and delete it after installing. You can remove a connection on the same page at any time. It also stops working after 90 days without use, or when the person who made it may no longer view all VMs in PVE.

### See what the AI is looking at

When a connected AI is working, "What the AI is looking at" opens below the drawing. It lists what the AI read and when, how many connections failed, and what was fixed. The drawing also shows where connections stop and lights up the ones that were fixed. It folds after one minute without a request.

It shows only what the AI read from Bridgedeck. Your chat, and what the AI does on other pages, do not reach Bridgedeck. Nothing appears if you only paste the copied text. You see your own connections; people who may capture see all of them. The last 50 requests are kept in memory only. The journal of the host records which tool was called and the counts.

### Let the AI operate the admin page of your router, too

If the cause is a setting of OPNsense or similar, choose "Also let the AI operate the admin page". You need an AI that can use a browser, such as Claude in Chrome.

1. Choose the device. If your PC cannot open it directly, run the line shown on the page in a terminal on your PC and keep it open (you need SSH access to the PVE host as root)
2. In the browser that the AI uses, open the URL shown on the page and **log in yourself**
3. Press "Copy text for the AI" and paste it into the AI

The line runs `bridgedeck tunnel <VM or CT number> [port]`. It reaches the admin page from the PVE host if the host is on the same network as the device, or else through a running container on that network. It changes no PVE setting, listens only inside the host (127.0.0.1), and ends with Ctrl+C. While it is open, anyone who is logged in to the host can use it.

The text tells the AI to use only that URL, to ask before each change, and not to touch interface assignments, IP addresses, users, factory reset and so on. This is a **request**, not a technical limit. Take a snapshot of the VM or a backup of its configuration first.

### On the command line

Run this on the PVE host as root:

```bash
bridgedeck diagnose
```

It lists the TCP connections that failed, how far each of them got (for example, "it went into guest 110 and did not come out"), and which guests are losing packets because they cannot keep up. It only reads, and it does not claim to know what it cannot see. How it counts, and how to read each answer, is in [COUNTING.md](COUNTING.md) (on the host: `bridgedeck explain`).

### Let other AI assistants (such as Claude Code) use it, without giving them root

An assistant with a root shell can also delete your VMs. Instead, give it a key that can only start the read-only MCP server of Bridgedeck. It has four tools (`diagnose`, `network`, `firewall`, `explain`) and none that changes anything.

1. On the PC with the assistant, create a key just for this: `ssh-keygen -t ed25519 -f ~/.ssh/bridgedeck_ai`
2. On the PVE host, add one line to `/root/.ssh/authorized_keys`, with the public key at the end:

   ```
   restrict,command="/usr/bin/bridgedeck mcp" ssh-ed25519 AAAA... bridgedeck-ai
   ```

3. Register the server in the assistant. For Claude Code: `claude mcp add bridgedeck -- ssh -F none -T -o IdentityFile=~/.ssh/bridgedeck_ai -o IdentitiesOnly=yes root@<your PVE> bridgedeck mcp`

   Do not use `-i`. If the key file is not found, ssh logs in with your usual key and hands a root connection to the assistant. Written as above, it just fails

Whatever is sent with this key, SSH runs only that one command, and the command gives up its root rights before it reads anything from the assistant. In a cluster, PVE shares `authorized_keys` between all nodes, so the line exists on every node, with the same limits. `bridgedeck uninstall` does not remove the line; delete it yourself.

The answers are sent to the provider of the assistant you use. What they contain is in [AI and security](#ai-and-security).

If the assistant already has a shell on the host, put this in its instructions (for example `AGENTS.md`), because one that does not know Bridgedeck will probably start with tcpdump:

```
For network problems of VMs and containers on this Proxmox VE host, run `bridgedeck diagnose --json` (as root) before tcpdump. `bridgedeck explain` says how to read it.
```

## AI and security

The MCP server exists so that you do not have to give an AI root on your host. It is optional: everything else in Bridgedeck works without an AI, and no AI is included.

| Question | Answer |
| --- | --- |
| Can the AI change or delete anything? | Not through Bridgedeck. It is built so that nothing can be changed or deleted through it: the four tools only read. There is also no tool that runs a command, captures packets or blocks a peer |
| Does the MCP server run as root? | No. Over SSH, it gives up all privileges before it reads any input, and it refuses to start as root. With a connection file, the web service answers, which does not run as root either |
| What is sent to the provider of the AI? | What the tools answer: IP addresses, ports, VMIDs, names of bridges and SDN zones, routes of the host, and firewall rules. Only when a tool is called. Names of guests, DNS names and packet contents are not included |
| Can someone hide instructions for the AI in that data (prompt injection)? | Text that outsiders or guests can choose freely, such as DNS names and guest names, is left out. So are the comments of firewall rules. This lowers the risk. It does not remove it, so check what an AI proposes |
| What if a connection file leaks? | Its holder can read what the tools answer, and nothing more. Remove the connection on the page, and it stops working |
| Can I see what the AI did? | Each time it reads your network, the call is recorded in the journal of the host and shown on the page |

**Bridgedeck limits only what goes through Bridgedeck.** If you also let the AI use a browser, a shell or other tools, it can do whatever those allow. In the [video](https://youtu.be/7QA3JJRnLBY), the AI changed a route in OPNsense through a browser where a person had logged in, not through Bridgedeck.

If you find a way to change something through the MCP server, please report it as described in [SECURITY.md](SECURITY.md).

## Everyday commands

```bash
bridgedeck status               # is everything running?
systemctl stop bridgedeck       # stop everything
systemctl restart bridgedeck    # after changing /etc/bridgedeck/bridgedeck.conf
bridgedeck uninstall            # remove everything
```

What `uninstall` removes and what remains: see [Uninstall](#uninstall).

## If Bridgedeck itself does not work

Run these as root on the PVE host, as soon as you can after the problem. If more than an hour has passed, make `-1h` longer, such as `-6h`:

```bash
bridgedeck status
journalctl -u 'bridgedeck*' -u pveproxy -u pvedaemon --since -1h
```

The second command shows the logs of Bridgedeck and of the PVE API in order of time. Where to look first:

| Problem | Look for lines from |
| --- | --- |
| The page does not open, or you cannot log in | `bridgedeck-web`, `pveproxy`, `pvedaemon` |
| No guests or no traffic in the drawing | `bridgedeck-collector` |
| A capture does not start, or stops halfway | `bridgedeck-capture`, `bridgedeck-web` |
| A block does not work | `bridgedeck-block` |

If you cannot find the cause, please open an [issue](https://github.com/zelogx/bridgedeck/issues) with the output of both commands. Issues are public, and the logs contain IP addresses, host names and user names. Mask what you do not want to share.

## Limits of this version

- Runs on a single node. Connections that existed before Bridgedeck started may be missing their path through a router
- **What the PVE firewall drops before it reaches the guest is not shown.** Bridgedeck counts at the guest's NIC, behind the firewall
- Only IPv4 TCP connections can be blocked. When the PVE firewall is active for the guest, "Send RST" looks like no reply to the peer, because the PVE firewall drops the RST. The same happens to the guest's own RST
- Tested with Linux bridges (with and without the PVE firewall, VLAN tags, VLAN-aware bridges, 32 NICs) and with Open vSwitch (containers, with and without the PVE firewall, VLAN tags), and SDN VNets (VXLAN) on one node. Traffic between nodes and EVPN have not been tested yet
- NICs whose packets do not pass a tap or veth on the host (PCI passthrough, SR-IOV, DPDK vhost-user) are not visible

## License

© 2026 Zelogx

- Bridgedeck is licensed under **AGPL-3.0** ([LICENSE](LICENSE)). It is free to use, including in companies. If you distribute it, or let others use a modified version over a network, you must provide the source, including your changes, under the same license
- The eBPF programs (`bpf/`) are available under GPL-2.0 or BSD-2-Clause, at your choice
- If the AGPL does not work for you (for example, to build it into a product without publishing the source), a **commercial license** will be available. Please contact us at [zelogx.com](https://www.zelogx.com/)
- The license does not include permission to use the names or logos "Zelogx" and "Bridgedeck"
- Country and operator data is the Lite version of [DB-IP](https://db-ip.com) (CC BY 4.0). Other components and their licenses are listed in `/usr/share/doc/bridgedeck/copyright` in the package

Feedback and questions are welcome in [Discussions](https://github.com/zelogx/bridgedeck/discussions), bug reports and feature requests as issues. Code contributions are not accepted for now ([CONTRIBUTING.md](CONTRIBUTING.md)).

Proxmox is a registered trademark of Proxmox Server Solutions GmbH. Bridgedeck is not affiliated with or endorsed by Proxmox.
