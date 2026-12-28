// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx
import assert from "node:assert/strict";
import { test } from "node:test";
import { arrange, between, clearest, Deck, footId, Net, seat, Track } from "./deck";

const vnet = (i: number): Net => ({ id: `vnetpj0${i}`, nic: false, leg: { ip: `172.16.${i}.254`, gw: true } });
const vmbr0: Net = { id: "vmbr0", nic: true, leg: { ip: "192.168.1.10", gw: false } }, vmbr9: Net = { id: "vmbr9", nic: true };
const guest = (i: number, ...on: string[]) => ({ id: `g${i}`, on });
const apart = (l: Deck[]) => l.every((a, i) => l.every((b, j) => i >= j || a.x + a.w <= b.x || b.x + b.w <= a.x || a.y + a.h <= b.y || b.y + b.h <= a.y));

test("ブリッジの図: 2 列に並べ、ホストの足は内側、物理 NIC は上に付ける", () => {
  const p = arrange(828, 950, [vnet(2), vmbr9, vnet(1), vmbr0], [guest(1, "vmbr0"), guest(2, "vmbr0", "vmbr9"), guest(3, "vnetpj01")], new Map([["vmbr0", ["p192.168.1.1"]]]));
  assert.deepEqual(p.decks.map(d => [d.id, d.side, !!d.nic, !!d.leg]), [["net", 0, false, false], ["vmbr0", -1, true, true], ["vnetpj01", -1, false, true], ["vmbr9", 1, true, false], ["vnetpj02", 1, false, true]]);
  assert.ok(apart(p.decks));
  const d = new Map(p.decks.map(x => [x.id, x])), r = p.router!;
  for (const x of p.decks) if (x.leg) assert.ok(x.leg.y > r.y && x.leg.y < r.y + r.h && (x.side < 0 ? x.leg.x < r.x : x.leg.x > r.x + r.w), x.id);
  for (const [id, on] of [["g1", "vmbr0"], ["g2", "vmbr0"], ["g3", "vnetpj01"], ["p192.168.1.1", "vmbr0"]]) { const s = p.spots.get(id)!, b = d.get(on)!; assert.ok(s.x > b.x && s.x < b.x + b.w && s.y > b.y && s.y < b.y + b.h, id); }
});

test("ブリッジの図: テナントが 8 つでも重ならず、真ん中のルーターの両脇に並ぶ", () => {
  const nets = [vmbr0, ...[1, 2, 3, 4, 5, 6, 7, 8].map(vnet)], guests = [...Array.from({ length: 12 }, (_, i) => guest(100 + i, "vmbr0")), ...[1, 2, 3, 4, 5, 6, 7, 8].flatMap(i => [guest(200 + i * 2, `vnetpj0${i}`), guest(201 + i * 2, `vnetpj0${i}`)])];
  const p = arrange(828, 950, nets, guests, new Map()), r = p.router!, big = p.decks.find(d => d.id === "vmbr0")!;
  assert.ok(p.decks.slice(1).every(d => d.side < 0 ? d.x + d.w < r.x : d.x > r.x + r.w)); assert.equal(Math.round(r.x + r.w / 2), 414);
  assert.ok(apart(p.decks) && p.decks.every(d => d.id === "net" || d.h >= 138));
  assert.ok(p.height > 950); assert.equal(Math.max(...p.decks.map(d => d.y + d.h)) + 40, p.height); // 画面より高くなり、下まで入る
  assert.ok(p.decks.every(d => d.id === "net" || d === big || d.h < big.h));
  const l = [...p.spots.values()]; assert.equal(l.length, guests.length);
  assert.ok(l.every((a, i) => l.every((b, j) => i >= j || Math.hypot(a.x - b.x, a.y - b.y) > 40)));
  const more = arrange(828, 950, nets, guests, new Map([["vmbr0", ["a", "b", "c", "d", "e", "f", "g"]]])); // 相手が増えても、列は入れ替わらない
  assert.deepEqual(more.decks.map(d => [d.id, d.side]), p.decks.map(d => [d.id, d.side]));
});

test("ブリッジの図: ルーティングする先がなければ、ルーターを出さない。狭ければ 1 列", () => {
  const one = arrange(828, 950, [vmbr0], [guest(1, "vmbr0")], new Map()); assert.equal(one.router, undefined); assert.equal(one.decks[1].leg, undefined); assert.equal(one.decks[1].w, 796);
  const slim = arrange(500, 800, [vmbr0, vnet(1), vnet(2)], [], new Map());
  assert.ok(slim.decks.slice(1).every(d => d.x === 16) && apart(slim.decks) && slim.router!.x > slim.decks[1].x + slim.decks[1].w);
  assert.deepEqual(arrange(828, 950, [], [], new Map()).decks.map(d => d.id), ["net"]);
});

test("ブリッジの図: 枠の高さは、中の数で決まる", () => {
  const vm = (n: number) => Array.from({ length: n }, (_, i) => guest(i, "vmbr0")), nets = [vmbr0, vnet(1), vnet(2)], h = (p: { decks: Deck[] }, id: string) => p.decks.find(d => d.id === id)!.h;
  const few = arrange(828, 950, nets, vm(3), new Map()), lots = arrange(828, 950, nets, vm(30), new Map());
  assert.equal(few.height, 950); // 入りきるときは、画面の高さに合わせる
  assert.ok(lots.height > 1200 && h(lots, "vmbr0") > 1000);
  const at = [...lots.spots.values()]; assert.ok(at.every((a, i) => at.every((b, j) => i >= j || Math.abs(a.x - b.x) > 80 || Math.abs(a.y - b.y) > 80))); // 詰めない
  // 相手が減っても、覚えておいた数の分は空けておく
  const keep = arrange(828, 950, nets, vm(30), new Map(), new Map([["vmbr0", 9]])), busy = arrange(828, 950, nets, vm(30), new Map([["vmbr0", Array.from({ length: 9 }, (_, i) => `p${i}`)]]), new Map([["vmbr0", 9]]));
  assert.equal(keep.height, busy.height); assert.ok(keep.height > lots.height);
});

test("ブリッジの図: 丸が一直線に並ばない", () => {
  // どの 2 つを結ぶ線も、間にある丸の中心から離れているか。一番近いものを返す
  const near = (l: { x: number; y: number }[]) => Math.min(...l.flatMap((a, i) => l.slice(i + 1).flatMap(b => l.filter(p => p !== a && p !== b && p.x > a.x && p.x < b.x).map(p => Math.abs((b.x - a.x) * (p.y - a.y) - (b.y - a.y) * (p.x - a.x)) / Math.hypot(b.x - a.x, b.y - a.y)))));
  const guests = [guest(1, "vmbr0"), guest(2, "vmbr0", "vmbr9"), guest(3, "vmbr0", "vmbr9"), guest(4, "vmbr9"), guest(5, "vnetpj01"), guest(6, "vnetpj01"), guest(7, "vnetpj02")];
  const p = arrange(828, 950, [vmbr0, vmbr9, vnet(1), vnet(2)], guests, new Map([["vmbr0", ["cast:vmbr0"]], ["vnetpj01", ["cast:vnetpj01"]]])), at = (...l: string[]) => l.map(x => p.spots.get(x)!).sort((a, b) => a.x - b.x);
  assert.ok(near(at("g1", "g2", "g3", "cast:vmbr0")) > 24); assert.ok(near(at("g5", "g6", "cast:vnetpj01")) > 24);
  assert.ok(Math.abs(p.spots.get("g2")!.y - p.spots.get("g3")!.y) > 24); // 真横に伸びる点線どうし
  const many = arrange(828, 950, [vmbr0, ...[1, 2, 3, 4, 5, 6, 7, 8].map(vnet)], Array.from({ length: 9 }, (_, i) => guest(i, i < 5 ? "vmbr0" : "vnetpj01")), new Map([["vnetpj01", ["cast:vnetpj01"]]]));
  assert.deepEqual(many.spots, arrange(828, 950, [vmbr0, ...[1, 2, 3, 4, 5, 6, 7, 8].map(vnet)], Array.from({ length: 9 }, (_, i) => guest(i, i < 5 ? "vmbr0" : "vnetpj01")), new Map([["vnetpj01", ["cast:vnetpj01"]]])).spots); // 毎回同じ
  const d = new Map(many.decks.map(x => [x.id, x])); for (const [id, s] of many.spots) { const b = d.get(Number(id.slice(1)) < 5 ? "vmbr0" : "vnetpj01")!; assert.ok(s.y > b.y + 30 && s.y < b.y + b.h - 10, id); }
});

test("ゲストどうしの線は、最初の NIC ではなく、実際に通ったブリッジから出す", () => {
  const leg = (id: string) => id !== "vmbr9", vpn = ["vmbr0", "vpndmz"], used = (...l: string[]) => new Map(l.map(x => [x, 1]));
  assert.deepEqual(between(vpn, ["vnet1"], used("vpndmz", "vnet1"), leg), ["vpndmz", "vnet1"]);
  assert.deepEqual(between(["vnet1"], vpn, used("vpndmz", "vnet1"), leg), ["vnet1", "vpndmz"]);
  assert.deepEqual(between(vpn, ["vnet1"], used("vpndmz"), leg), ["vpndmz", "vnet1"]); // 相手に届いていない
  assert.deepEqual(between(vpn, ["vmbr0", "vnet1"], used("vpndmz", "vnet1"), leg), ["vpndmz", "vnet1"]); // 同じブリッジにもいるが、そこは通っていない
  assert.equal(between(vpn, ["vmbr0"], used("vmbr0"), leg), undefined); assert.equal(between(["vmbr0"], vpn, used(), leg), undefined);
  assert.deepEqual(between(["vmbr9", "vmbr0"], ["vnet1"], used(), leg), ["vmbr0", "vnet1"]); // まだ何も分からない
});

test("ブリッジの図: 2 本足のゲストは、2 つ目のブリッジの枠に足を出す", () => {
  const p = arrange(828, 950, [vmbr0, { id: "vmbr1", nic: false }], [guest(100, "vmbr0"), guest(200, "vmbr0", "vmbr1"), guest(201, "vmbr0", "vmbr1")], new Map()), d = new Map(p.decks.map(x => [x.id, x]));
  assert.deepEqual([...p.spots.keys()].sort(), ["g100", "g200", "g200@vmbr1", "g201", "g201@vmbr1"]);
  for (const id of ["g200", "g201"]) for (const [k, br] of [[id, "vmbr0"], [footId(id, "vmbr1"), "vmbr1"]]) { const s = p.spots.get(k)!, b = d.get(br)!; assert.ok(s.x > b.x && s.x < b.x + b.w && s.y > b.y + 30 && s.y < b.y + b.h - 30, k); }
});

test("道: 端から端まで、決めた点の近くを通る", () => {
  const t = Track.through([{ x: 0, y: 0 }, { x: 100, y: 0 }, { x: 100, y: 0 }, { x: 100, y: 100 }]);
  assert.deepEqual([t.at(0), t.at(1)], [[0, 0], [100, 100]]); assert.ok(t.len > 180 && t.len < 200);
  const [x, y] = t.at(0.5); assert.ok(Math.hypot(x - 100, y) < 12);
  assert.deepEqual(new Track([{ x: 3, y: 4 }]).at(0.5), [3, 4]);
});

test("線の上の札は、丸を避け、空いている間は動かない", () => {
  const at = (t: number): [number, number] => [t * 400, 100], box = (x: number) => ({ x: x - 30, y: 70, w: 60, h: 60 });
  assert.equal(clearest(at, 90, 22, []), 0.5);
  const t = clearest(at, 90, 22, [box(200)]);
  assert.ok(Math.abs(at(t)[0] - 200) >= 75);
  assert.equal(clearest(at, 90, 22, [], 0.5, t), t); // 丸がどいても、行ったり来たりしない
  assert.notEqual(clearest(at, 90, 22, [box(at(t)[0])], 0.5, t), t);
  assert.equal(clearest(at, 90, 22, [{ x: -999, y: -999, w: 2999, h: 2999 }]), 0.5); // どこも空いていなければ、いつもの場所
});

test("2 本足のゲストを、2 番目の NIC の側に置くと、1 番目の側が足になる", () => {
  assert.deepEqual(seat(["vmbr0", "vmbr9", "vmbr1"], 0), ["vmbr0", "vmbr9", "vmbr1"]);
  assert.deepEqual(seat(["vmbr0", "vmbr9", "vmbr1"], 1), ["vmbr9", "vmbr0", "vmbr1"]);
  assert.deepEqual(seat(["vmbr0", "vmbr9"], 2), ["vmbr9", "vmbr0"]);
  assert.deepEqual(seat(["vmbr0"], 1), ["vmbr0"]); assert.deepEqual(seat([], 1), []);
  const p = arrange(1000, 800, [vmbr0, vmbr9], [{ id: "g1", on: seat(["vmbr0", "vmbr9"], 1) }], new Map()), at = (id: string) => p.decks.find(d => d.id === id)!, inside = (s: string, d: string) => { const q = p.spots.get(s)!, b = at(d); return q.x > b.x && q.x < b.x + b.w && q.y > b.y && q.y < b.y + b.h; };
  assert.ok(inside("g1", "vmbr9")); assert.ok(inside(footId("g1", "vmbr0"), "vmbr0"));
});
