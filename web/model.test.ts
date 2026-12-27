// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

import { Mask } from "./demo";
import { hops, icmpMeaning, inNet, tcpOptions } from "./model";
import { Conv, findings, outcome, Stats } from "./stats";
import test from "node:test";
import assert from "node:assert/strict";
import { Flow, isCast, isPrivate, MAX_PEERS, Model, NODE_TTL, prefix64, serviceName } from "./model";

const flow = (o: Partial<Flow>): Flow => ({
  vmid: 1, nic: "net0", dir: "out", proto: 6, src: "10.0.0.1", dst: "10.0.0.2", sport: 40000, dport: 443,
  bytes: 1000, pkts: 1, tcp_flags: { syn: 0, synack: 0, rst: 0 }, ...o,
});
const delta = (...flows: Flow[]) => ({ interval_ms: 2000, flows, others: { bytes: 0, pkts: 0 }, truncated: false });
const two = () => {
  const m = new Model();
  m.setNics([{ vmid: 1, nic: "net0", name: "tap1i0", kind: "tap" }, { vmid: 2, nic: "net0", name: "veth2i0", kind: "veth" }], 0);
  return m;
};

test("ゲストどうしの通信は 1 回だけ数える", () => {
  const m = two();
  const back = { src: "10.0.0.2", dst: "10.0.0.1", sport: 443, dport: 40000, bytes: 500 };
  // 1 回目は、in が out より先に並んでいても二重にならないこと
  m.apply(delta(flow({ vmid: 2, dir: "in" }), flow({}), flow({ vmid: 1, dir: "in", ...back }), flow({ vmid: 2, ...back })), 0);
  assert.equal(m.edges.size, 1);
  const e = m.edges.get("g1|g2")!;
  assert.equal(e.ab, 4000); // 1000 バイト / 2 秒
  assert.equal(e.ba, 2000);
  assert.deepEqual([...e.services.keys()], ["TCP 443"]);
  assert.equal(m.nodes.get("g2")!.label, "CT 2");
});

test("相手だと思っていたものがゲストだと分かったら、まとめる", () => {
  const m = two();
  m.apply(delta(flow({})), 0);
  assert.ok(m.nodes.has("p10.0.0.2"));
  m.apply(delta(flow({ vmid: 2, src: "10.0.0.2", dst: "10.0.0.1" })), 2000);
  assert.ok(!m.nodes.has("p10.0.0.2"));
  assert.deepEqual([...m.edges.keys()], ["g1|g2"]);
});

test("通信が止まれば 0 になり、時間がたてば消える", () => {
  const m = two();
  m.apply(delta(flow({ dst: "8.8.8.8" })), 0);
  assert.equal(m.nodes.get("p8.8.8.8")!.kind, "wan");
  m.apply(delta(), 2000);
  assert.equal([...m.edges.values()][0].ab, 0);
  m.apply(delta(), NODE_TTL + 1);
  assert.equal(m.edges.size, 0);
  assert.equal(m.nodes.size, 2);
});

test("相手が多すぎるときはまとめ、合計は変わらない", () => {
  const m = two();
  m.apply(delta(...Array.from({ length: 100 }, (_, i) => flow({ dst: `9.9.9.${i}` }))), 0);
  assert.equal(m.nodes.size, 2 + MAX_PEERS + 1);
  assert.equal(m.nodes.get("g1")!.bps, 100 * 4000);
});

test("ゲストが消えたら丸と線も消える", () => {
  const m = two();
  m.apply(delta(flow({})), 0);
  m.setNics([], 1);
  assert.equal(m.edges.size, 0);
  assert.ok(!m.nodes.has("g1"));
});

test("アドレスとサービスの判定", () => {
  assert.ok(isPrivate("172.31.0.1") && !isPrivate("172.32.0.1") && isPrivate("fe80::1") && !isPrivate("2001:db8::1"));
  assert.ok(isCast("224.0.0.251") && isCast("192.168.1.255") && isCast("ff02::1") && !isCast("8.8.8.255"));
  assert.equal(prefix64("2001:db8:1:2:3:4:5:6"), "2001:db8:1:2");
  assert.equal(prefix64("2001:db8::1"), "2001:db8:0:0");
  assert.equal(serviceName(flow({ sport: 50, dport: 9000, tcp_flags: { syn: 1, synack: 0, rst: 0 } })), "TCP 9000");
  assert.equal(serviceName(flow({ proto: 1, sport: 0, dport: 0 })), "ICMP");
});

test("名前は、丸が先でも後でも付く。確かめられない名前には ? を付ける", () => {
  const m = two();
  m.apply(delta(flow({ dst: "1.1.1.1" })), 0);
  m.setNames([{ ip: "1.1.1.1", name: "one.one.one.one", verified: true, source: "ptr" }, { ip: "9.9.9.9", name: "www.google.com", verified: false, source: "ptr" }]);
  m.apply(delta(flow({ dst: "9.9.9.9" })), 2000);
  assert.deepEqual([m.nodes.get("p1.1.1.1")!.label, m.nodes.get("p1.1.1.1")!.sub], ["one.one.one.one", "1.1.1.1"]);
  assert.equal(m.nodes.get("p9.9.9.9")!.label, "www.google.com ?");
});

test("DNS の名前は逆引きより優先し、忘れると逆引きに戻る", () => {
  const m = two();
  m.apply(delta(flow({ dst: "1.1.1.1" }), flow({ dst: "8.8.8.8" })), 0);
  const label = (ip: string) => m.nodes.get(`p${ip}`)!.label;
  m.setNames([{ ip: "1.1.1.1", name: "cloud.example", verified: true, source: "dns" }, { ip: "8.8.8.8", name: "g.example", verified: true, source: "dns" }]);
  m.setNames([{ ip: "1.1.1.1", name: "one.one.one.one", verified: true, source: "ptr" }]);
  assert.equal(label("1.1.1.1"), "cloud.example");
  m.forgetDns();
  assert.deepEqual([label("1.1.1.1"), label("8.8.8.8")], ["one.one.one.one", "8.8.8.8"]);
});

// クライアント 1（10.9.0.2）→ ルーター 3（10.9.0.1 と 192.168.0.3）→ 外、または VM 2（192.168.0.2）
const routed = () => {
  const m = new Model();
  m.setNics([1, 2, 3].map(v => ({ vmid: v, nic: "net0", name: `veth${v}i0`, kind: "veth" })), 0);
  m.setNeighbors([{ vmid: 1, nic: "net0", ip: "10.9.0.2" }, { vmid: 2, nic: "net0", ip: "192.168.0.2" }, { vmid: 3, nic: "net0", ip: "192.168.0.3" }, { vmid: 3, nic: "net1", ip: "10.9.0.1" }], 0);
  return m;
};
const both = (from: number, to: number, o: Partial<Flow>) => [flow({ ...o, vmid: from, dir: "out" }), flow({ ...o, vmid: to, dir: "in" })];
const C = "10.9.0.2", R = "192.168.0.3", V = "192.168.0.2", X = "8.8.8.8";

test("NAT なしの通り抜けは 1 本になり、二重に数えない", () => {
  const m = routed();
  const go = { src: C, dst: V }, back = { src: V, dst: C, sport: 443, dport: 40000, bytes: 500 };
  m.apply(delta(...both(1, 3, go), ...both(3, 2, go), ...both(2, 3, back), ...both(3, 1, back)), 0);
  assert.deepEqual([...m.edges.keys()].sort(), ["g1|g3", "g2|g3"]);
  assert.equal(m.paths.size, 1);
  const p = [...m.paths.values()][0];
  assert.deepEqual([p.a, p.via, p.b, p.name, p.ab, p.ba, p.how], ["g1", "g3", "g2", "TCP 443", 4000, 2000, "same"]);
  assert.equal(m.total(), 6000);
  assert.deepEqual([...m.related("g1").nodes].sort(), ["g1", "g2", "g3"]);
});

const nat = (sport: number, inConn?: string, outConn?: string) => {
  const m = routed();
  m.apply(delta(
    ...both(1, 3, { src: C, dst: X, conn: inConn }), flow({ vmid: 3, src: R, dst: X, sport, conn: outConn }),
    flow({ vmid: 3, dir: "in", src: X, dst: R, sport: 443, dport: sport, bytes: 500 }), ...both(3, 1, { src: X, dst: C, sport: 443, dport: 40000, bytes: 500 }),
  ), 0);
  return m;
};

test("NAT の前後は、接続の印で突き合わせる", () => {
  const m = nat(55555, "aa", "aa"); // ポートが変わっていても分かる
  assert.deepEqual([...m.edges.keys()].sort(), ["g1|g3", "g3|p8.8.8.8"]);
  const p = [...m.paths.values()];
  assert.equal(p.length, 1);
  assert.deepEqual([p[0].a, p[0].via, p[0].b, p[0].ab, p[0].ba, p[0].how], ["g1", "g3", "p8.8.8.8", 4000, 2000, "conn"]);
  assert.equal(m.total(), 6000);
});

test("印がなければポートで推定し、印が違えば別の通信とみなす", () => {
  assert.equal([...nat(40000).paths.values()][0].how, "guess");
  const m = nat(40000, "aa", "bb"); // ルーター自身の通信
  assert.equal(m.paths.size, 0);
  assert.equal(m.total(), 6000 + 6000);
});

test("ルーターが中継した IP を、ルーターの IP と間違えない", () => {
  const m = nat(40000, "aa", "aa");
  assert.equal(m.nodes.get("p8.8.8.8")!.kind, "wan");
  assert.equal(m.nodes.get("g3")!.sub, "10.9.0.1, 192.168.0.3");
});

test("ルーター自身との通信は、通り抜けにしない", () => {
  const m = routed();
  m.apply(delta(...both(1, 3, { src: C, dst: "10.9.0.1" })), 0);
  assert.equal(m.paths.size, 0);
  assert.equal(m.total(), 4000);
});

test("中継したことのないゲストは、ルーターとみなさない。中継の実績があれば、出口が見えない通信も示す", () => {
  const m = routed();
  const lost = both(1, 3, { src: C, dst: X, sport: 1 });
  m.apply(delta(...lost), 0);
  assert.equal(m.paths.size, 0);
  assert.equal(m.total(), 4000);
  m.apply(delta(...both(1, 3, { src: C, dst: V }), ...both(3, 2, { src: C, dst: V })), 2000);
  m.apply(delta(...lost), 4000);
  assert.equal([...m.paths.values()].find(p => p.b === "p8.8.8.8")!.how, "none");
  assert.equal(m.total(), 4000);
});

test("途中から出てこなくなった通信は、出口が見えないと分かる。また通れば戻る", () => {
  const m = routed();
  const go = { src: C, dst: V, dport: 4444 };
  const lost = () => m.lost([...m.paths.values()][0]);
  let t = 0;
  for (; t < 6000; t += 2000) m.apply(delta(...both(1, 3, go), ...both(3, 2, go)), t);
  assert.equal(lost(), false);
  for (; t < 14000; t += 2000) m.apply(delta(...both(1, 3, go)), t); // 同じ接続のまま、途中で止められた
  assert.equal(lost(), true);
  assert.equal([...m.paths.values()][0].from, "g1");
  m.apply(delta(...both(1, 3, go), ...both(3, 2, go)), t);
  assert.equal(lost(), false);
});

test("NIC ごとの量は、ゲストから見た向きで数える", () => {
  const m = routed();
  m.apply(delta(...both(1, 3, { src: C, dst: V })), 0);
  assert.deepEqual([m.ports.get("g1")![0].out, m.ports.get("g3")![0].in, m.ports.get("g3")![0].out], [4000, 4000, 0]);
});

// ゲスト 1 が PPPoE から H（別の回線のグローバル IP）へ。NAT を 2 回通って、P から来たようにゲスト 2 へ戻る
const H = "203.0.113.1", P = "198.51.100.9";
const synack = { syn: 0, synack: 1, rst: 0 }, syn = { syn: 1, synack: 0, rst: 0 }, none = { syn: 0, synack: 0, rst: 0 };
const trip = (o: { conn?: string; ack?: string; arrive?: boolean; flags?: boolean; port?: number } = {}) => {
  const p = o.port ?? 40000, fl = (f: typeof syn) => o.flags === false ? none : f;
  const go = flow({ vmid: 1, src: C, dst: H, sport: p, dport: 20060, conn: o.conn, tcp_flags: fl(syn) });
  if (o.arrive === false) return [go];
  return [go,
    flow({ vmid: 2, dir: "in", src: P, dst: V, sport: 61000, dport: 8080, conn: o.conn, tcp_flags: fl(syn) }),
    flow({ vmid: 2, src: V, dst: P, sport: 8080, dport: 61000, bytes: 500, conn: o.ack, tcp_flags: fl(synack) }),
    flow({ vmid: 1, dir: "in", src: H, dst: C, sport: 20060, dport: p, bytes: 500, conn: o.ack, tcp_flags: fl(synack) })];
};

test("外に出て別のゲストに戻った通信を 1 本にし、二重に数えない", () => {
  const m = routed();
  m.apply(delta(...trip({ conn: "s1", ack: "a1" })), 0);
  assert.equal(m.loops.size, 1);
  const l = [...m.loops.values()][0];
  assert.deepEqual([l.a, l.x, l.y, l.b, l.name, l.ab, l.ba], ["g1", `p${H}`, `p${P}`, "g2", "TCP 20060", 4000, 2000]);
  assert.equal(m.total(), 6000);
  m.apply(delta(...trip({ conn: "s1", ack: "a1", flags: false })), 2000); // SYN のない区間でも続く
  assert.equal(m.loops.size, 1);
  assert.equal(m.total(), 6000);
  assert.deepEqual([...m.related("g1").nodes].sort(), ["g1", "g2", `p${H}`, `p${P}`].sort());
});

test("返事の印だけが見えたときも、向きを間違えない", () => {
  const m = routed();
  m.apply(delta(...trip({ ack: "a1" })), 0);
  const l = [...m.loops.values()][0];
  assert.deepEqual([l.a, l.b, l.name, l.ab, l.ba], ["g1", "g2", "TCP 20060", 4000, 2000]);
});

test("印が違う、または時刻が離れているものは結びつけない", () => {
  const m = routed(), t = trip({ conn: "s1" });
  m.apply(delta(t[0], { ...t[1], conn: "zz" }), 0);
  assert.equal(m.loops.size, 0);
  const n = routed();
  n.apply(delta(t[0]), 0);
  n.apply(delta(), 10_000);
  n.apply(delta(t[1]), 20_000);
  assert.equal(n.loops.size, 0);
});

test("前に戻ってきた宛先に出て、戻りが見えなければ分かる。また戻れば直る", () => {
  const m = routed();
  let t = 0, port = 40000;
  const lost = () => m.lost([...m.loops.values()][0]);
  m.apply(delta(...trip({ conn: "s0", ack: "a0" })), t);
  assert.equal(lost(), false);
  for (let i = 1; i < 5; i++) m.apply(delta(...trip({ conn: `s${i}`, arrive: false, port: ++port })), t += 2000);
  assert.equal(m.loops.size, 1);
  assert.equal(lost(), true);
  assert.equal(m.total(), 4000);
  m.apply(delta(...trip({ conn: "s9", ack: "a9", port: ++port })), t += 2000);
  assert.equal(lost(), false);
  assert.equal(m.loops.size, 1);
});

test("一度も戻ってきたことのない宛先は、普通の外部への通信", () => {
  const m = routed();
  for (let t = 0; t < 10_000; t += 2000) m.apply(delta(...trip({ conn: "s1", arrive: false })), t);
  assert.equal(m.loops.size, 0);
});

test("線が通ったブリッジを覚える", () => {
  const m = routed();
  m.setNics([{ vmid: 1, nic: "net0", name: "veth1i0", kind: "veth", bridge: "vmbr1" }], 0);
  m.apply(delta(flow({ src: C, dst: X })), 0);
  assert.deepEqual([...m.edges.get(`g1|p${X}`)!.bridges.keys()], ["vmbr1"]);
});

test("外から始まった接続と相手を、国ごとにまとめる", () => {
  const m = routed(), w = { sources: 1, more: false, truncated: false, ports: [], port_kinds: 0, orgs: [], pve: 0 };
  m.setGeo([{ ip: X, country: "US", asn: 15169, org: "Example" }]);
  m.apply(delta(flow({ src: C, dst: X })), 5000);
  m.setInbound({ since: 0, windows: {
    day: { ...w, syn: 3, countries: [{ code: "CN", syn: 2, sources: 1, last: 998 }, { code: "US", syn: 1, sources: 1, last: 900 }] },
    all: { ...w, syn: 9, countries: null },
  } }, 1_000_000, 5000);
  assert.deepEqual(m.countries().map(c => [c.code, c.syn, c.peers, c.seen]), [["CN", 2, 0, 3000], ["US", 1, 1, -95_000]]);
  m.span = "all";
  assert.deepEqual(m.countries().map(c => [c.code, c.syn, c.peers]), [["US", 0, 1]]);
  assert.equal(m.nodes.get(`p${X}`)!.geo, "Example (US)");
});

test("一覧の行から、キャプチャの指定が分かる", () => {
  const m = routed();
  m.apply(delta(flow({ vmid: 2, dir: "in", src: X, dst: V, sport: 50000, dport: 22 }), flow({ src: C, dst: "9.9.9.9", proto: 1, sport: 0, dport: 0 })), 0);
  const t = (id: string) => [...m.edges.get(id)!.services.values()][0].target;
  assert.deepEqual(t(`g2|p${X}`), { vmid: 2, nic: "net0", peer: X, proto: 6, port: 22 });
  assert.deepEqual(t("g1|p9.9.9.9"), { vmid: 1, nic: "net0", peer: "9.9.9.9", proto: 1, port: 0 });
});

test("統計から、まず見るところを言葉にする", () => {
  const tcp = { data: 1000, resent: 0, late: 0, rst_a: 0, rst_b: 0, tries: 0, no_reply: 0, refused: 0, pending: 0 }, z = { pkts: 0, bytes: 0 };
  const s = (o: Partial<Stats>): Stats => ({ pkts: 5, bytes: 9, start_ms: 0, length_ms: 1, bucket_ms: 100, buckets: [], sizes: [], size_limits: [], protos: [], conv_total: 2, unreach: 0, silent: [], refusers: [], ...tcp,
    convs: [{ proto: "TCP", a: C, b: X, aport: 1, bport: 22, ab: z, ba: z, first_ms: 0, last_ms: 0, ...tcp, ...o }], ...o } as Stats);
  const f = (o: Partial<Stats>, d = 0) => findings(s(o), d, { label: ip => ip === X ? "x.example" : "CT 1", mine: ip => ip === C });
  assert.deepEqual(f({}).map(x => x.level), ["ok"]);
  assert.deepEqual(f({ resent: 5 }).map(x => x.level), ["ok", "info"]);
  assert.deepEqual(f({ resent: 50 }).map(x => x.level), ["warn"]);
  // だれが返事をしなかったのか、だれが RST を返したのかを、名前で示す
  assert.match(f({ no_reply: 2, silent: [{ ip: X, n: 2 }] })[0].text, /^x\.example から SYN への返信がありませんでした（2 回、TCP 22）/);
  assert.match(f({ no_reply: 2, silent: [{ ip: C, n: 2 }] })[0].text, /^CT 1 が SYN に何も返しませんでした（2 回/);
  assert.deepEqual(f({ no_reply: 5, silent: [{ ip: C, n: 3 }, { ip: X, n: 2 }] }).map(x => x.text.slice(0, 4)), ["CT 1", "x.ex"]);
  assert.match(f({ refused: 1, rst_b: 1, refusers: [{ ip: C, n: 1 }] })[0].text, /^CT 1 が SYN に RST を返しました/);
  assert.match(f({ refused: 1, rst_b: 1, refusers: [{ ip: X, n: 1 }] })[0].text, /^x\.example から SYN に RST が返りました/);
  assert.deepEqual(f({ tries: 1, refused: 1, rst_b: 1, refusers: [{ ip: X, n: 1 }] }).map(x => x.level), ["warn"]); // 断られた RST を、切断として重ねて数えない
  assert.match(f({}, 7)[0].text, /7 パケットを取りこぼし/);
  assert.equal(f({ pkts: 0 }).length, 1);
});

test("インターネットとの通信量は、向きと国で分け、LAN は入れない", () => {
  const m = two();
  m.setGeo([{ ip: "8.8.8.8", country: "US", asn: 0, org: "" }]);
  const back = { dir: "in" as const, dst: "10.0.0.1", sport: 443, dport: 40000 };
  m.apply(delta(flow({ dst: "8.8.8.8" }), flow({ ...back, src: "8.8.8.8", bytes: 3000 }), flow({ ...back, src: "9.9.9.9", bytes: 500 }), flow({ dst: "10.0.0.99" })), 0);
  assert.deepEqual(m.internet(null), { from: 14000, to: 4000 });
  assert.deepEqual(m.internet("US"), { from: 12000, to: 4000 });
  assert.deepEqual(m.internet("JP"), { from: 0, to: 0 });
  assert.deepEqual(m.amount("p8.8.8.8"), { from: 12000, to: 4000 });
  assert.equal(m.labelOf("10.0.0.1"), "VM 1");
  const many = Array.from({ length: MAX_PEERS + 5 }, (_, i) => flow({ dst: `8.8.4.${i}` }));
  m.apply(delta(...many), 2000);
  assert.equal(m.internet(null).to, 4000 * many.length); // まとめた分も数える
  m.apply(delta(), 4000);
  assert.deepEqual(m.internet(null), { from: 0, to: 0 });
});

test("会話の結果は、何の回数かが分かるように書く", () => {
  const o = (x: Partial<Conv>) => outcome({ proto: "TCP", tries: 1, no_reply: 0, refused: 0, pending: 0, rst_a: 0, rst_b: 0, ...x } as Conv);
  assert.deepEqual(o({ no_reply: 1 }), { text: "SYN に返信なし", note: "SYN 1 回のうち 1 回。RST も返していない", hot: true });
  assert.equal(o({ refused: 1, rst_b: 1 }).text, "SYN に RST");
  assert.deepEqual(o({ rst_a: 2 }), { text: "つながった", note: "RST を始めた側が 2 回送った", hot: false });
  assert.equal(o({ pending: 1 }).text, "返信待ちのまま終了");
  assert.equal(o({ proto: "UDP" }).text, "");
});

test("出口: ホストで調べた IP はデフォルトルートのあるブリッジに、指定した IP は名前の合うブリッジに付く", () => {
  const m = two();
  m.setPublics([{ bridge: "", public: "203.0.113.5", source: "host" }, { bridge: "vmbr1", gateway: "10.0.9.1", public: "203.0.113.9", source: "set" }]);
  assert.deepEqual(m.exits().map(e => e.bridge), ["", "vmbr1"]); // ブリッジがまだ分からない間も出す
  m.setExits([{ bridge: "vmbr0", ip: "192.168.1.10", gateway: "192.168.1.254" }, { bridge: "vmbr1" }]);
  assert.deepEqual(m.exits().map(e => [e.bridge, e.gateway, e.public, e.source]), [["vmbr0", "192.168.1.254", "203.0.113.5", "host"], ["vmbr1", "10.0.9.1", "203.0.113.9", "set"]]);
  m.apply(delta(flow({ dst: "203.0.113.9" })), 0);
  assert.equal(m.nodes.get("p203.0.113.9")!.geo, "自分のパブリック IP（vmbr1）");
});

test("SYN の特徴を読む", () => {
  assert.deepEqual(tcpOptions("020405b40402080a00000000000000000103030a"), ["MSS 1460", "SACK 可", "タイムスタンプ", "NOP", "ウィンドウ倍率 1024"]);
  assert.deepEqual(tcpOptions(""), []);
  assert.deepEqual(tcpOptions("0208"), ["壊れている"]);
  assert.deepEqual(tcpOptions("0500"), ["壊れている"]);
  assert.deepEqual([hops(52), hops(64), hops(243)], [{ start: 64, n: 12 }, { start: 64, n: 0 }, { start: 255, n: 12 }]);
});

test("ICMP のエラーは、だれが何を拒否したかの文になり、時間がたてば消える", () => {
  const m = two(), e = { vmid: 1, nic: "net0", dir: "in", from: "203.0.113.7", type: 3, code: 10, v6: false, dst: "9.9.9.9", proto: 6, dport: 4444, n: 1 };
  m.apply(delta(flow({ proto: 1, dir: "in", src: "203.0.113.7", dst: "10.0.0.1", sport: 0, dport: 0 })), 0);
  m.setIcmp([e, e], 0);
  assert.deepEqual(m.icmpNotes("p203.0.113.7", 1000), ["203.0.113.7 が、9.9.9.9 の TCP 4444 宛てを、管理上の理由で拒否しました（ICMP admin prohibited）"]);
  assert.equal(m.nodes.get("p203.0.113.7")!.geo, "途中のルーター");
  assert.deepEqual(m.icmpNotes("p203.0.113.7", 60_000), []);
  assert.match(icmpMeaning({ type: 1, code: 4, v6: true }), /待ち受けていない/);
  m.setIcmp([{ ...e, from: "9.9.9.9", code: 3 }], 0);
  assert.match(m.icmpNotes("p9.9.9.9", 0)[0], /^9\.9\.9\.9 が、自分への TCP 4444 宛てを/);
});

test("一斉送信は、同じブリッジのほかのゲストに届くはずのものとして覚え、量には足さない", () => {
  const m = new Model(), n = (vmid: number, nic: string, bridge: string) => ({ vmid, nic, name: "x", kind: "veth", bridge });
  m.setNics([n(1, "net0", "vmbr0"), n(2, "net0", "vmbr0"), n(2, "net1", "vmbr1"), n(3, "net0", "vmbr1")], 0);
  m.apply(delta(flow({ dst: "192.168.1.255", proto: 17 }), flow({ dst: "8.8.8.8" })), 0);
  assert.deepEqual([...m.casts.values()].map(c => [c.from, c.bridge, m.reach(c.from, c.bridge)]), [["g1", "vmbr0", ["g2"]]]);
  assert.equal(m.total(), 8000);
  m.apply(delta(), 60_000);
  assert.equal(m.casts.size, 0);
});

test("止めている相手の判定: 範囲・対象のゲスト・期限", () => {
  assert.ok(inNet("1.2.3.9", "1.2.3.0/24") && !inNet("1.2.4.9", "1.2.3.0/24") && inNet("250.2.3.4", "250.2.3.4/32") && !inNet("::1", "1.2.3.0/24"));
  const m = two(), r = { rst: true, since: 0, until: 0, by: "", hits: 0 };
  m.setRules([{ ...r, net: "1.2.3.0/24", vmid: 1 }, { ...r, net: "5.5.5.5/32", vmid: 0 }, { ...r, net: "6.6.6.0/24", vmid: 0, until: 1 }], [1]);
  assert.deepEqual([m.blocked("1.2.3.4", 1), m.blocked("1.2.3.4", 2), m.blocked("1.2.3.0/24", 1), m.blocked("5.5.5.5", 1), m.blocked("5.5.5.0/24", 1), m.blocked("5.5.5.5", 2), m.blocked("6.6.6.6", 1)], [true, false, true, true, false, false, false]);
  const syn = { syn: 1, synack: 0, rst: 0 };
  m.apply(delta(flow({ dir: "in", src: "1.2.3.4", dst: "10.0.0.1", tcp_flags: syn }), flow({ dir: "in", src: "9.9.9.9", dst: "10.0.0.1", tcp_flags: syn })), 0);
  assert.deepEqual([...m.stops.keys()], ["p1.2.3.4|g1"]);
});

test("デモ用の表示は、自分の IP・名前・IPv6 だけを隠し、似た IP や相手は残す", () => {
  const m = two();
  m.setExits([{ bridge: "vmbr0", gateway: "192.168.1.254", public: "203.0.113.5" }]);
  m.setNames([{ ip: "203.0.113.5", name: "a-203-0-113-5.isp.example", verified: true, source: "ptr" }, { ip: "2001:db8:1:a1b0::9", name: "home.example", verified: true, source: "dns" }, { ip: "9.9.9.9", name: "dns9.example", verified: true, source: "ptr" }]);
  m.setNeighbors([{ vmid: 1, nic: "net0", ip: "2001:db8:1:a1b0::9" }], 0);
  const k = new Mask();
  assert.equal(k.apply("203.0.113.5"), "203.0.113.5");
  assert.ok(k.add(m.mine()) && !k.add(m.mine()));
  assert.equal(k.apply("203.0.113.5 203.0.113.50 1203.0.113.5 203.0.113.5:443"), "•••.•••.•••.••• 203.0.113.50 1203.0.113.5 •••.•••.•••.•••:443");
  assert.equal(k.apply("A-203-0-113-5.isp.example / dns9.example / home.example ?"), "（自分の名前） / dns9.example / （自分の名前） ?");
  assert.equal(k.apply("2001:db8:1:a1b0::9 と 2001:db8:1::/48 と 2001:db8:12::1 と 192.168.1.254"), "••••:••••:… と ••••:••••:… と 2001:db8:12::1 と 192.168.1.254");
  k.add({ ips: ["198.51.100.9"], names: ["admin@pve"], nets: [] }); // IP が変わっても、前のものを隠し続ける
  assert.equal(k.apply("203.0.113.5 198.51.100.9 admin@pve"), "•••.•••.•••.••• •••.•••.•••.••• （自分の名前）");
});

test("CPU は使えるコアに対する割合で出し、分からないときと古いときは出さない", () => {
  const m = new Model();
  m.setCpu([{ vmid: 100, used: 0.5 }, { vmid: 101, used: 4.2 }, { vmid: 102, used: 1 }], 1000);
  assert.equal(m.load("g100", 1000), undefined); // コアの数がまだ届いていない
  m.setGuests([{ vmid: 100, name: "web", cpus: 2 }, { vmid: 101, name: "db", cpus: 4 }, { vmid: 102, name: "x", cpus: 0 }, { vmid: 103, name: "y", cpus: 1 }]);
  assert.deepEqual(m.load("g100", 1000), { part: 0.25, cpus: 2 });
  assert.equal(m.load("g101", 1000)!.part, 1); // 100% を超えても、輪の大きさは 1 まで
  assert.equal(m.load("g102", 1000), undefined);
  assert.equal(m.load("g103", 1000), undefined);
  assert.equal(m.load("p192.0.2.1", 1000), undefined);
  assert.equal(m.load("g100", 20_000), undefined);
  assert.deepEqual([m.guestName("g100"), m.guestName("g999"), m.guestName("p192.0.2.1")], ["web", "", ""]);
});

test("待ち受けポートは、いま動いているゲストの分を、外部に返したゲストから並べる", () => {
  const m = new Model(), p = (port: number, wan = 0) => ({ port, first: 1, last: 2, wan, n: 3 });
  m.setNics([1, 2, 3].map(vmid => ({ vmid, nic: "net0", name: `tap${vmid}i0`, kind: "tap" })), 0);
  m.setListening([{ vmid: 1, ports: [p(22)] }, { vmid: 3, ports: [p(22), p(80, 9)] }, { vmid: 9, ports: [p(443, 9)] }]);
  assert.deepEqual(m.listening().map(g => g.vmid), [3, 1]);
  assert.deepEqual(m.listening("g1").map(g => g.vmid), [1]);
  assert.deepEqual(m.listening("g2"), []);
});

test("最初の一覧にいたゲストは起動と見なさず、後から増えたものだけを入港にする", () => {
  const m = new Model(), nic = (vmid: number) => ({ vmid, nic: "net0", name: `tap${vmid}i0`, kind: "tap" });
  m.setNics([], 0); // ゲストが 1 台も動いていない
  m.setNics([nic(1)], 10);
  assert.deepEqual([...m.arrived.keys()], []);
  m.setNics([nic(1), nic(2)], 20);
  assert.deepEqual([...m.arrived], [["g2", 20]]);
  m.setNics([nic(1)], 30);
  assert.equal(m.arrived.size, 0);
  m.setNics([nic(1), nic(2)], 40); // 止めて、また起動した
  assert.deepEqual([...m.arrived], [["g2", 40]]);
});

test("ZeroWindow は、送った側から相手への線に付き、しばらくすると消える", () => {
  const m = new Model(), z = (dir: "in" | "out", src: string, dst: string, o = {}) => flow({ vmid: 1, dir, src, dst, sport: 8125, dport: 40000, tcp_flags: { syn: 0, synack: 0, rst: 0, zwin: 3 }, ...o });
  m.setNics([{ vmid: 1, nic: "net0", name: "tap1i0", kind: "tap" }], 0);
  m.setNeighbors([{ vmid: 1, nic: "net0", ip: "10.0.0.1" }], 0);
  m.apply(delta(z("out", "10.0.0.1", "10.0.0.9")), 1000);
  assert.deepEqual([...m.zeros.values()].map(x => [x.from, x.to]), [["g1", "p10.0.0.9"]]);
  assert.ok(m.zero(["p10.0.0.9", "g1"], "TCP 8125", 1000)); // 一覧で左右が入れ替わっていても見つかる
  assert.equal(m.zero(["g1", "p10.0.0.9"], "TCP 443", 1000), undefined);
  assert.equal(m.zero(["g1", "p10.0.0.9"], "TCP 8125", 20_000), undefined);
  m.apply(delta(z("in", "10.0.0.9", "10.0.0.1")), 30_000); // 相手が送った
  assert.deepEqual([...m.zeros.values()].map(x => [x.from, x.to]), [["p10.0.0.9", "g1"]]);
});
test("待たされている割合は、一番大きいものを丸の色に使う", () => {
  const m = new Model();
  m.setCpu([{ vmid: 1, used: 1, wait_cpu: 52, wait_io: 3 }, { vmid: 2, used: 1 }], 0);
  assert.deepEqual(m.wait("g1", 0), { cpu: 52, io: 3, mem: 0, max: 52 });
  assert.equal(m.wait("g2", 0)!.max, 0);
  assert.equal(m.wait("g1", 60_000), undefined);
});

test("入れ子の PVE どうしの corosync と VRRP は、線と一斉送信に名前で出る", () => {
  const m = new Model(), n = (vmid: number) => ({ vmid, nic: "net0", name: `tap${vmid}i0`, kind: "tap", bridge: "vmbr0" });
  m.setNics([n(13), n(14)], 0);
  m.setNeighbors([{ vmid: 13, nic: "net0", ip: "10.0.0.13" }, { vmid: 14, nic: "net0", ip: "10.0.0.14" }], 0);
  m.apply(delta(flow({ vmid: 13, src: "10.0.0.13", dst: "10.0.0.14", proto: 17, sport: 5405, dport: 5405 }), flow({ vmid: 13, src: "10.0.0.13", dst: "224.0.0.18", proto: 112, sport: 0, dport: 0 })), 1000);
  assert.deepEqual([...m.edges.get("g13|g14")!.services.keys()], ["UDP 5405"]);
  assert.deepEqual([...m.edges.get("cast|g13")!.services.keys()], ["VRRP"]);
});

test("待たされているゲストは、ホストの CPU の空きから、疑うところを分ける", () => {
  const m = new Model(), host = (used: number) => ({ cpus: 2, used, mem_total: 1, mem_used: 0, wait_cpu: 50, wait_io: 0, wait_mem: 0 });
  m.setCpu([{ vmid: 1, used: 1, wait_cpu: 50 }, { vmid: 2, used: 0, wait_io: 40 }, { vmid: 3, used: 0, wait_io: 12 }, { vmid: 4, used: 0, wait_cpu: 3 }], 0);
  assert.equal(m.suspect("g1", 0), undefined); // ホストの値がまだない
  m.setHost(host(1.02), 0); // ホストの PSI は高いが、CPU は空いている
  assert.deepEqual(m.suspect("g1", 0), { kind: "limit" });
  m.setHost(host(2), 0);
  assert.deepEqual(m.suspect("g1", 0), { kind: "full" });
  assert.deepEqual(m.suspect("g2", 0), { kind: "disk", others: 1 });
  assert.equal(m.suspect("g4", 0), undefined);
  assert.equal(m.host(60_000), undefined);
});
