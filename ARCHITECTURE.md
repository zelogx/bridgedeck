# Architecture

[日本語](ARCHITECTURE_jp.md)

This page is for people who want to know what runs on their Proxmox VE host before installing Bridgedeck: which processes there are, what each one is allowed to do, and what happens if one of them is broken into. How packets are counted is described in [COUNTING.md](COUNTING.md).

(The comments in the source code are in Japanese. This page is the English way in.)

## The idea

- **Watch, do not touch.** Bridgedeck reads. It does not change the network, firewall or guest settings of PVE
- **No long-running process is root.** The work that needs privileges is split into small programs, and each gets only what it needs
- **The part you reach from a browser has no privileges**
- **If it stops, your traffic does not**

## Processes

```mermaid
flowchart TB
  browser["Browser<br>drawing and layout"]
  subgraph host["Proxmox VE host"]
    web["<b>web</b><br>no privileges"]
    collector["<b>collector</b><br>CAP_BPF, CAP_NET_ADMIN"]
    capture["<b>capture</b><br>CAP_NET_RAW, runs only on request"]
    block["<b>block</b><br>CAP_BPF, CAP_NET_ADMIN, off by default"]
    pve["PVE API"]
    ebpf["eBPF on each guest's NIC<br>(kernel)"]
  end
  browser -->|"HTTPS / WebSocket"| web
  web -->|"read-only token"| pve
  collector -->|"Unix socket"| web
  web -.->|"Unix socket"| capture
  web -.->|"Unix socket"| block
  collector --- ebpf
  block -.- ebpf
```

| Process | What it does | Linux capabilities | When it runs |
| --- | --- | --- | --- |
| `bridgedeck-web` | Serves the page, checks logins, reads the PVE settings through the API | **none** | always |
| `bridgedeck-collector` | Loads the eBPF programs, reads the totals every 2 seconds, reads the loaded firewall rules | `CAP_BPF`, `CAP_NET_ADMIN` | always |
| `bridgedeck-capture` | Runs one capture with tcpdump, then exits | `CAP_NET_RAW` | only while a capture is running |
| `bridgedeck-block` | Stops new TCP connections from the peers you choose | `CAP_BPF`, `CAP_NET_ADMIN` | only after `bridgedeck block enable` |
| `bridgedeck-mcp` | Passes read-only answers to an AI assistant | none (drops everything before it reads any input) | only while an assistant is connected |

Each service runs as its own user, created by systemd while it runs (`DynamicUser`). They cannot gain new privileges, see the system as read-only and cannot read home directories. You can check all of this in [`packaging/units`](packaging/units).

Two things do run as root:

- The `bridgedeck` command (`setup`, `uninstall` and so on), when you run it
- A daily check that renews the certificate shortly before it expires (`bridgedeck-cert.service`)

## How the processes talk to each other

**Not over TCP or IP.** They use Unix domain sockets, which exist only inside the host and look like files. They have no port and no address, so another machine cannot connect to them. The only port Bridgedeck opens is the web page (8787, HTTPS).

There is no password between the processes. The kernel checks file permissions instead: each socket can be opened only by the processes that need it (the group `bridgedeck`, or `bridgedeck-web` alone) and by root. An ordinary user on the host cannot open them.

| Between | What is sent |
| --- | --- |
| `collector` and `web` | One JSON message per line. The other way, only four fixed requests |
| `web` and `capture` | One request, then the captured packets (pcap) in small frames |
| `web` and `block` | HTTP |
| `mcp` and `web` | HTTP, read-only answers |

## In the kernel

- [`flows.bpf.c`](bpf/flows.bpf.c) is attached to the host side of each guest's NIC. It reads the headers, adds to a counter, and always passes the packet on
- [`dns.bpf.c`](bpf/dns.bpf.c) is loaded only while "show names from DNS replies" is on. It is off by default
- [`block.bpf.c`](bpf/block.bpf.c) is loaded only by `bridgedeck-block`. It is the only program that can stop a packet

Nothing is pinned. When the process that loaded them ends, even by a crash, the kernel removes the programs.

## Where the data goes

1. The kernel counts per NIC and per connection
2. `collector` picks up the totals and sends them to `web` through a Unix socket
3. `web` adds what it knows from PVE (names, bridges, SDN zones, firewall) and sends it to the browser
4. The browser does the layout and the drawing

In the other direction, `collector` accepts only four fixed requests: turn DNS names on or off, tell it bridge names, tell it guest MAC addresses, and return the loaded nftables rules. It takes no commands.

- **Packet contents** are read only when you ask: a capture you start (headers only, unless you choose otherwise), or names from DNS replies. Captures are deleted after 24 hours
- **Records** stay on the host. See [Records it keeps](README.md#records-it-keeps)
- **What it asks external servers** is listed in [External queries](README.md#external-queries), and can be turned off

## Logging in

- You log in with the same account as the PVE web interface: Linux PAM (`root@pam`), the PVE authentication server (`user@pve`), or another realm that uses a password. One-time codes (TOTP) and recovery keys work too. Realms that log in through another site (OpenID Connect) and security keys (WebAuthn) are not supported
- Bridgedeck has no user list of its own. `web` passes the password to the PVE API, which decides. It does not store the password, and it throws away the ticket PVE returns
- The session cookie cannot be read by scripts and is not sent from other sites. A session ends after 1 hour without use, or after 12 hours
- Your permissions are checked against PVE again every 30 seconds. Seeing the page needs permission to view everything in PVE. Capturing and blocking each need membership in a PVE group, and nobody is in them at first
- To read the settings, `web` uses its own API token with the `PVEAuditor` role (read-only)

## If something is broken into

No program is free of bugs, so here is what each part could be used for.

| Part | What an attacker could do | What stands in the way |
| --- | --- | --- |
| `web` | See what the page shows, read PVE settings with the read-only token, start captures, block peers if blocking is on, and see the passwords of people who log in meanwhile | No capabilities, cannot write outside its own directory, cannot change PVE settings with its token |
| `collector` | **Change the network of the host.** `CAP_NET_ADMIN` allows that, and there is no smaller capability for attaching these eBPF programs | Not reachable from the network, accepts four fixed requests, treats everything taken from packets as untrusted |
| `capture` | Read packets of any NIC | Runs only during a capture |
| `block` | The same as `collector` | Off by default |

Please keep the page reachable only from your management network or a VPN. If you find a problem, see [SECURITY.md](SECURITY.md).

## Where to look in the source

| Path | Contents |
| --- | --- |
| [`bpf`](bpf) | eBPF programs (C) |
| [`cmd`](cmd) | One directory per process (Go) |
| [`internal/flow`](internal/flow), [`internal/nic`](internal/nic) | Attaching to NICs and reading the counters |
| [`internal/auth`](internal/auth) | Login, permissions and the PVE API |
| [`internal/diagnose`](internal/diagnose) | Where a connection stopped |
| [`internal/schema`](internal/schema) | The data format between processes and the browser |
| [`web`](web) | The page (TypeScript) |
| [`packaging`](packaging) | The deb, the systemd units and the `bridgedeck` command |

`bridgedeck-line` in `cmd` is a tool for checking your Internet connection type by hand. Nothing starts it for you. Only if you run it with `-probe`, a Zelogx server connects back to three ports on your public IP to see whether inbound connections arrive.

## How it is developed

The code is written by Claude Code, an AI coding tool, under the direction of one person. That person decides what to build, tests it on real hosts and looks into how it works, but does not review the code line by line. Automated tests run on every push, together with a check for known vulnerabilities in the libraries it uses. Please take this into account when you decide where to install it.
