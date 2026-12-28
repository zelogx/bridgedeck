// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx
// 画面の見本に使う、作り物のデータ。アドレスは文書用のもの（RFC 5737）と、家庭でよくある LAN のものだけ。
import { readFileSync } from "node:fs";
const VERSION = readFileSync(new URL("../../VERSION", import.meta.url), "utf8").trim();
const ROUTER = 103, now = () => Math.floor(Date.now() / 1000);
let seed = 7;
const rnd = () => { seed = (seed * 1103515245 + 12345) % 2147483648; return seed / 2147483648; };
const near = v => Math.round(v * (0.75 + rnd() * 0.5));

const NICS = [[101, "tap", "net0", "vmbr0"], [102, "veth", "net0", "vmbr0"], [ROUTER, "tap", "net0", "vmbr0"], [ROUTER, "tap", "net1", "vmbr1"], [201, "veth", "net0", "vmbr1"], [202, "tap", "net0", "vmbr1"], [203, "veth", "net0", "vmbr0"],
  [301, "veth", "net0", "vnet1"], [302, "tap", "net0", "vnet1"], [401, "veth", "net0", "vnet2"]];
const IPS = { 101: "192.168.1.101", 102: "192.168.1.102", 103: "192.168.1.103", 201: "10.0.1.21", 202: "10.0.1.22", 203: "192.168.1.250", 301: "10.1.0.11", 302: "10.1.0.12", 401: "10.2.0.11" };
const GUESTS = { 101: ["files", 4, 0.9], 102: ["home-assistant", 2, 0.12], 103: ["router", 2, 0.5], 201: ["web", 2, 0.75], 202: ["database", 4, 2.4], 203: ["sink", 1, 0.02], 301: ["app", 2, 0.6], 302: ["build", 4, 1.7], 401: ["staging", 2, 0.15] };
export const cpu = () => ({ cpu: Object.entries(GUESTS).map(([v, [, , used]]) => ({ vmid: Number(v), used: used * (0.75 + rnd() * 0.5), wait_cpu: v === "202" ? 24 : 0 })) });
export const host = () => ({ cpus: 16, used: 5.2 + rnd(), mem_total: 64 * 2 ** 30, mem_used: 41 * 2 ** 30, wait_cpu: 24, wait_io: 1, wait_mem: 0 });
const LISTEN = { 101: [22, 443, 445], 102: [22, 8123], 103: [22, 443], 201: [22, 80, 443], 202: [22, 5432], 203: [22, 8080], 301: [22, 443], 302: [22], 401: [22, 443] };
const PEERS = [["192.0.2.10", "mirror.example.org", "DE"], ["192.0.2.80", "cdn.example.net", "US"], ["198.51.100.20", "api.example.com", "US"], ["198.51.100.77", "git.example.org", "NL"], ["203.0.113.40", "video.example.net", "SG"]];
const COUNTRIES = [["US", 1840, 610], ["NL", 1120, 240], ["DE", 640, 160], ["BR", 520, 190], ["IN", 480, 210], ["GB", 430, 120], ["VN", 310, 140], ["ZA", 150, 60], ["AU", 120, 40], ["JP", 260, 70]];
const PORTS = [[23, 820], [22, 610], [443, 480], [80, 450], [3389, 330], [8080, 300], [445, 260], [5060, 210], [8006, 60]];

const flow = o => ({ nic: "net0", dir: "out", proto: 6, sport: 40000, dport: 443, pkts: 9, tcp_flags: { syn: 0, synack: 0, rst: 0 }, ...o });
// 行きと帰り
const talk = (vmid, src, dst, dport, up, down, o = {}) => [flow({ vmid, src, dst, dport, bytes: near(up), ...o }), flow({ vmid, src: dst, dst: src, sport: dport, dport: o.sport ?? 40000, dir: "in", bytes: near(down), ...o, ...(o.sport ? { sport: dport, dport: o.sport } : {}) })];
// ルーターを通って、NAT で外に出る通信
function routed(vmid, dst, dport, up, down, sport, conn) {
  const a = IPS[vmid], w = IPS[ROUTER], u = near(up), d = near(down), f = o => flow({ dport, sport, conn, ...o });
  return [f({ vmid, src: a, dst, bytes: u }), f({ vmid: ROUTER, nic: "net1", dir: "in", src: a, dst, bytes: u }), f({ vmid: ROUTER, src: w, dst, bytes: u }),
    ...[[ROUTER, "net0", "in", w], [ROUTER, "net1", "out", a], [vmid, "net0", "in", a]].map(([v, nic, dir, to]) => flow({ vmid: v, nic, dir, src: dst, dst: to, sport: dport, dport: sport, bytes: d, conn }))];
}
const scanners = [["198.51.100.140", 23], ["203.0.113.90", 22], ["198.51.100.200", 8080]];
export function flows(n) {
  const [ip, port] = scanners[n % scanners.length];
  return { interval_ms: 2000, others: { bytes: near(4000), pkts: 40 }, truncated: false, flows: [
    ...talk(101, IPS[101], "192.0.2.80", 443, 90e3, 2.4e6), ...talk(101, IPS[101], "198.51.100.20", 443, 60e3, 180e3, { sport: 40010 }), ...talk(102, IPS[102], "192.168.1.1", 53, 3e3, 5e3, { proto: 17 }), ...talk(102, IPS[102], "192.168.1.20", 445, 9e5, 7e4),
    flow({ vmid: 101, src: IPS[101], dst: IPS[102], dport: 53, proto: 17, bytes: near(9e3) }), flow({ vmid: 102, dir: "in", src: IPS[101], dst: IPS[102], dport: 53, proto: 17, bytes: 0 }),
    ...routed(201, "192.0.2.10", 443, 40e3, 5.2e6, 41000, "a1"), ...routed(202, "198.51.100.77", 22, 260e3, 90e3, 42000, "b2"), ...routed(202, "203.0.113.40", 443, 50e3, 1.1e6, 42010, "c3"),
    flow({ vmid: 201, src: IPS[201], dst: IPS[202], dport: 5432, bytes: near(3.6e6) }), flow({ vmid: 202, dir: "in", src: IPS[201], dst: IPS[202], dport: 5432, bytes: 0 }), flow({ vmid: 202, src: IPS[202], dst: IPS[201], sport: 5432, dport: 40000, bytes: near(8e5) }),
    // VNet の中、ホストの経路を通って外へ、別の VNet へ（FW で止まる）
    flow({ vmid: 302, src: IPS[302], dst: IPS[301], dport: 443, bytes: near(1.4e6) }), flow({ vmid: 301, dir: "in", src: IPS[302], dst: IPS[301], dport: 443, bytes: 0 }), flow({ vmid: 301, src: IPS[301], dst: IPS[302], sport: 443, dport: 40000, bytes: near(3e5) }),
    ...talk(302, IPS[302], "192.0.2.10", 443, 50e3, 1.9e6, { sport: 44000 }), ...talk(401, IPS[401], "198.51.100.20", 443, 30e3, 120e3, { sport: 44010 }),
    ...(n % 3 === 0 ? [flow({ vmid: 301, src: IPS[301], dst: IPS[401], sport: 45000 + n, dport: 443, bytes: 60, pkts: 1, tcp_flags: { syn: 1, synack: 0, rst: 0 } })] : []),
    // 記録に残る、短い通信
    ...(n % 6 === 1 ? talk(201, IPS[201], "192.168.1.1", 53, 300, 700, { proto: 17 }) : []), ...(n % 9 === 4 ? routed(202, "192.0.2.80", 443, 9e3, 380e3, 43000, "d4") : []),
    ...(n % 11 === 7 ? talk(102, IPS[102], "198.51.100.20", 8883, 2e3, 1e3) : []), ...(n === 9 ? talk(101, IPS[101], "192.168.1.20", 22, 40e3, 90e3) : []),
    ...(n === 6 || n === 7 ? [flow({ vmid: 102, src: IPS[102], dst: "192.168.1.66", dport: 8080, bytes: 180 })] : []),
    flow({ vmid: 203, dir: "in", src: ip, dst: IPS[203], sport: 51000, dport: port, bytes: 60, pkts: 1, tcp_flags: { syn: 1, synack: 0, rst: 0 } }),
  ] };
}
export function inbound() {
  const t = now(), syn = COUNTRIES.reduce((s, c) => s + c[1], 0), w = {
    syn, sources: COUNTRIES.reduce((s, c) => s + c[2], 0), more: false, truncated: false, hours: Array.from({ length: 24 }, (_, i) => 180 + Math.round(90 * Math.sin(i / 3) + 60 * Math.abs(Math.sin(i * 2.3)))),
    countries: COUNTRIES.map(([code, syn, sources]) => ({ code, syn, sources, last: t })), ports: PORTS.map(([key, syn]) => ({ key: String(key), syn })), port_kinds: 2310, pve: 60,
    orgs: [["Example Cloud", 940], ["Example Hosting B.V.", 610], ["Example Telecom", 420], ["Example Research", 300], ["Example Networks", 180]].map(([key, syn]) => ({ key, syn })), scan_nets: 31,
    scans: [["198.51.100.0/24", 412, 58, "NL", "Example Research", 0, 1, 1], ["203.0.113.0/24", 187, 1, "US", "Example Cloud", 1, 0, 0], ["192.0.2.0/24", 64, 22, "DE", "Example Hosting B.V.", 0, 1, 1]].map(([net, kinds, sources, country, org, f, s, p]) => ({ net, kinds, sources, country, org, first: t - 40000, last: t - 70, ports: [8443, 9000, 2222], vmid: 203, fast: !!f, slow: !!s, split: !!p, known: 40, same: 36, tool: s ? "zmap" : "masscan" })),
  };
  return { since: t - 86400 * 3, windows: { day: w, week: w, all: w } };
}
export const sources = () => ({ total: COUNTRIES.reduce((s, c) => s + c[2], 0), sources: Array.from({ length: 12 }, (_, i) => ({ ip: i % 2 ? `198.51.100.${140 + i}` : `203.0.113.${90 + i}`, country: ["US", "NL", "BR", "DE", "IN", "GB"][i % 6], org: ["Example Cloud", "Example Research", "Example Telecom"][i % 3], syn: 212 - i * 15, answered: i === 1 ? 3 : 0, reset: i % 3 ? 0 : 5, first: now() - 9000, last: now() - i * 47, ports: [[23, 2323], [22, 2222, 443, 8443], [8080], [3389], [5060], [445]][i % 6], vmid: 203, scan: i % 3 === 1, packet: { at: now(), sport: 51234, dport: 23, ttl: 241, tos: 0, len: 44, id: 54321, df: false, win: 1024, opts: "020405b4", tool: ["mirai", "zmap", "", "masscan"][i % 4] } })) });
// 「診断を見る」の答え。文は、本物のサーバーが返すもの
export const diagnosis = lang => ({ collector: true, recovered: [{ client: IPS[102], dst: "192.168.1.20", port: 445, seconds_ago: 260 }], mtu_mismatches: [], arp_unanswered: [], problems: [{
  kind: "not_delivered", client: IPS[301], from: 301, dst: IPS[401], port: 443, at: 301, nic: "net0", to: 401, tries: 4, last_seconds_ago: 5, path: [{ vmid: 301, nic: "net0", dir: "out", src: `${IPS[301]}:45012`, dst: `${IPS[401]}:443` }],
  ...(lang === "ja" ? JA : EN) }] });
const EN = { seen: "It left CT 301 app (net0), but did not reach CT 401 staging", proves: ["It stopped on this host, between the two guests. Neither guest is the cause of the loss itself"],
  possible: ["A forward rule of the PVE firewall (datacenter, host or VNet level). It works even if the firewall checkbox of the NIC is off", "Wrong bridge or VLAN", "The rate limit of the NIC", "Wrong destination MAC address (stale ARP entry, duplicate IP)"] };
const JA = { seen: "CT 301 app（net0）から出ましたが、CT 401 staging に届いていません", proves: ["止まったのは、このホストの中の、2 つのゲストの間です。どちらのゲストの中でもありません"],
  possible: ["PVE の FW の forward のルール（データセンターかホストの段、または VNet の段）。NIC の「ファイアウォール」のチェックが外れていても効きます", "ブリッジか VLAN のつなぎ違い", "NIC の帯域制限（rate）", "宛先の MAC アドレスが違う（ARP の古い記憶、IP の重複）"] };
// 見つけたことの記録（検出）
const found = () => { const t = now(); return [["masscan", 40, { src: "203.0.113.0/24", vmid: 203, port: 8443, ports: 187, count: 212, country: "US", org: "Example Cloud" }], ["failed", 65, { src: IPS[301], dst: IPS[401], port: 443, vmid: 301, nic: "net0", count: 4, why: "not_delivered", at: 301 }],
  ["zero_window", 190, { src: IPS[202], dst: IPS[201], port: 40000, vmid: 202, nic: "net0", count: 3 }], ["zmap", 420, { src: "198.51.100.0/24", vmid: 203, port: 9000, ports: 412, count: 530, country: "NL", org: "Example Research" }], ["recovered", 900, { src: IPS[102], dst: "192.168.1.20", port: 445, vmid: 102, nic: "net0", count: 1 }]]
  .map(([kind, ago, o], i) => ({ id: 9 - i, kind, first: t - ago - 60, last: t - ago, ...o })); };
export const hello = () => [
  ["session.status", { user: "admin@pve", capture: true, block: true, login: true }], ["hub.status", { collector: true, version: VERSION }],
  ["nics.snapshot", { nics: NICS.map(([vmid, kind, nic, bridge]) => ({ vmid, kind, nic, bridge, name: `${kind}${vmid}i${nic.slice(3)}` })) }],
  ["guests.snapshot", { guests: Object.entries(GUESTS).map(([v, [name, cpus]]) => ({ vmid: Number(v), name, cpus })) }],
  ["bridges.snapshot", { bridges: [{ name: "vmbr0", type: "linux-bridge", uplinks: ["nic0"] }, { name: "vmbr1", type: "linux-bridge", uplinks: [] },
    ...[1, 2].map(i => ({ name: `vnet${i}`, type: "linux-bridge", vxlan: true, zone: "tenants", zone_type: "vxlan", uplinks: [], ips: [`10.${i}.0.254`], routed: true }))].map(b => b.name === "vmbr0" ? { ...b, ips: ["192.168.1.10"], routed: true } : b),
    routes: [{ to: "0.0.0.0/0", dev: "vmbr0" }, { to: "192.168.1.0/24", dev: "vmbr0" }, { to: "10.1.0.0/24", dev: "vnet1" }, { to: "10.2.0.0/24", dev: "vnet2" }] }],
  ["exits.snapshot", { exits: [{ bridge: "vmbr0", ip: "192.168.1.10", gateway: "192.168.1.1" }, { bridge: "vmbr1", gateway: "10.0.1.1" }, { bridge: "vnet1", ip: "10.1.0.254", gateway: "10.1.0.254" }, { bridge: "vnet2", ip: "10.2.0.254", gateway: "10.2.0.254" }] }],
  ["public_ips.status", { exits: [{ bridge: "", public: "203.0.113.5", source: "host", line_name: "Dedicated IP (PPPoE, static IP, etc.)", line_text: "No port restriction found. Inbound connections arrive.", line: { kind: "full", ports: 65535, inbound: "ok", at: 0 } }] }],
  ["neighbors.learned", { neighbors: Object.entries(IPS).map(([v, ip]) => ({ vmid: Number(v), nic: "net0", ip })).concat({ vmid: ROUTER, nic: "net1", ip: "10.0.1.1" }) }],
  ["geo.status", { enabled: true, built: "2026-12", home: "JP" }], ["geo.learned", { items: PEERS.map(([ip, , country]) => ({ ip, country, asn: 64500, org: "" })) }],
  ["names.learned", { names: PEERS.map(([ip, name]) => ({ ip, name, verified: true, source: "dns" })) }], ["dns_names.status", { enabled: true }],
  ["events.snapshot", { events: found() }],
  ["capture.status", { enabled: true, captures: [] }], ["block.status", { enabled: true, guests: [], rules: [] }], ["inbound.snapshot", inbound()],
  ["listening.snapshot", { guests: Object.entries(LISTEN).map(([v, l]) => ({ vmid: Number(v), ports: l.map(port => ({ port, first: now() - 86400, last: now() - 40, wan: Number(v) === 203 ? now() - 300 : 0, n: 120 })) })) }],
];
