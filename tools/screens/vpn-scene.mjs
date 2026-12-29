// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx
// VPN の出入口（CT 104、NIC 2 つ）から、別の VNet の VM まで。scene.mjs から、説明に要らないゲストを除いて作る
import * as S from "./scene.mjs";
export { cpu as cpu0, diagnosis, sources } from "./scene.mjs";
export const host = S.host;
const DROP = new Set([103, 201, 202, 203]), keep = l => l.filter(x => !DROP.has(x.vmid));
const PC = "203.0.113.77", V0 = "192.168.1.104", V1 = "10.3.0.1", VM = "10.1.0.12", near = v => Math.round(v * (0.8 + Math.random() * 0.4));
const f = o => ({ nic: "net0", dir: "out", proto: 6, pkts: 9, tcp_flags: { syn: 0, synack: 0, rst: 0 }, ...o });
export const cpu = () => ({ cpu: [...keep(S.cpu().cpu), { vmid: 104, used: 0.14, wait_cpu: 0 }] });
export function flows(n) {
  const d = S.flows(n), up = near(9e4), down = near(1.5e6), t = { sport: 51820, dport: 51820, proto: 17 }, a = { src: V1, dst: VM, sport: 50122, dport: 443 }, b = { src: VM, dst: V1, sport: 443, dport: 50122 };
  d.flows = keep(d.flows).filter(x => !(x.vmid === 301 && x.dst === "10.2.0.11"));
  d.flows.push(f({ vmid: 104, dir: "in", src: PC, dst: V0, bytes: up * 1.1, ...t }), f({ vmid: 104, src: V0, dst: PC, bytes: down * 1.05, ...t }),
    f({ vmid: 104, nic: "net1", ...a, bytes: up }), f({ vmid: 302, dir: "in", ...a, bytes: up }), f({ vmid: 302, ...b, bytes: down }), f({ vmid: 104, nic: "net1", dir: "in", ...b, bytes: down }));
  return d;
}
export const hello = () => S.hello().map(([t, d]) => {
  d = structuredClone(d);
  if (t === "nics.snapshot") d.nics = [...keep(d.nics), ...[["net0", "vmbr0"], ["net1", "vpndmz"]].map(([nic, bridge], i) => ({ vmid: 104, kind: "veth", nic, bridge, name: `veth104i${i}` }))];
  if (t === "guests.snapshot") d.guests = [...keep(d.guests), { vmid: 104, name: "vpn", cpus: 2 }];
  if (t === "neighbors.learned") d.neighbors = [...keep(d.neighbors), { vmid: 104, nic: "net0", ip: V0 }, { vmid: 104, nic: "net1", ip: V1 }];
  if (t === "bridges.snapshot") { d.bridges = d.bridges.filter(b => b.name !== "vmbr1"); d.bridges.push({ name: "vpndmz", type: "linux-bridge", vxlan: true, zone: "tenants", zone_type: "vxlan", uplinks: [], ips: ["10.3.0.254"], routed: true }); d.routes.push({ to: "10.3.0.0/24", dev: "vpndmz" }); }
  if (t === "exits.snapshot") { d.exits = d.exits.filter(e => e.bridge !== "vmbr1"); d.exits.push({ bridge: "vpndmz", ip: "10.3.0.254", gateway: "10.3.0.254" }); }
  if (t === "geo.learned") d.items.push({ ip: PC, country: "JP", asn: 64501, org: "Example Telecom" });
  if (t === "names.learned") d.names.push({ ip: PC, name: "laptop.example.net", verified: true, source: "dns" });
  if (t === "listening.snapshot") d.guests = keep(d.guests);
  if (t === "events.snapshot") d.events = [];
  return [t, d];
});
