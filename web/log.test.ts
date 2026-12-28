// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx
import assert from "node:assert/strict";
import { test } from "node:test";
import { KEEP, Log, Row, silent } from "./log";

const row = (ids: string[], name: string, now: number, x: Partial<Row> = {}): Row => ({ ids, name, lr: 8000, rl: 4000, seen: now, ...x });
const node = (id: string) => ({ label: id.toUpperCase(), kind: id[0] === "g" ? "guest" : "wan" });
const at = (l: Log, now: number, ...rows: Row[]) => l.update(rows, 2000, now, 1_000_000 + now, node);

test("記録: 新しい接続のたびに 1 行足し、続いているだけなら足さない", () => {
  const l = new Log(), web = (t: number, fresh = 0) => at(l, t, row(["g1", "p192.0.2.1"], "TCP 443", t, { fresh, init: "g1" }));
  web(0, 1); web(2000); web(4000, 3);
  assert.deepEqual(l.lines.map(x => [x.wall, x.count, x.go, x.back, x.live]), [[1_000_000, 1, 4000, 2000, false], [1_004_000, 3, 2000, 1000, true]]);
  at(l, 10_000); assert.equal(l.lines[1].live, false);
  web(12_000); // しばらく止まっていたものが、また流れた
  assert.equal(l.lines.length, 3);
});

test("記録: 始めた側から並べる", () => {
  const l = new Log();
  at(l, 0, row(["g1", "p198.51.100.9"], "TCP 23", 0, { fresh: 1, init: "p198.51.100.9", lr: 0 }), row(["g1", "g3", "p192.0.2.1"], "TCP 443", 0, { fresh: 1, init: "g1" }));
  assert.deepEqual(l.lines.map(x => [x.ids.join(), x.kinds[0], x.go, x.back]), [["p198.51.100.9,g1", "wan", 1000, 0], ["g1,g3,p192.0.2.1", "guest", 2000, 1000]]);
});

test("記録: 前の集計で見えたものは数えず、古い順に、決めた数まで残す", () => {
  const l = new Log();
  at(l, 5000, row(["g1", "p192.0.2.1"], "TCP 80", 3000)); assert.equal(l.lines.length, 0);
  for (let i = 0; i < KEEP + 5; i++) at(l, 10_000 + i, row(["g1", `p198.51.100.${i}`], "TCP 23", 10_000 + i, { fresh: 1 }));
  assert.equal(l.lines.length, KEEP);
  assert.equal(l.lines[KEEP - 1].ids[1], `p198.51.100.${KEEP + 4}`);
});

test("記録: ルーターの先が分かったら、手前だけの仮の行を片付ける", () => {
  const l = new Log();
  at(l, 0, row(["g1", "g3"], "TCP 443", 0), row(["g2", "g3"], "TCP 443", 0), row(["g1", "g3"], "TCP 22", 0));
  at(l, 2000, row(["g1", "g3", "p192.0.2.1"], "TCP 443", 2000, { how: "conn" }));
  assert.deepEqual(l.lines.map(x => x.key), ["g2|g3|TCP 443", "g1|g3|TCP 22", "g1|g3|p192.0.2.1|TCP 443"]);
});

test("記録: 片方向だけの TCP を見分ける。始まったばかりのもの、UDP は除く", () => {
  const l = new Log(), one = { rl: 0, fresh: 1 };
  at(l, 0, row(["g1", "p192.0.2.1"], "TCP 8080", 0, one), row(["g1", "p192.0.2.2"], "UDP 514", 0, one));
  const [tcp, udp] = l.lines;
  assert.deepEqual([silent(tcp), silent(udp)], [false, false]);
  at(l, 9000);
  assert.deepEqual([silent(tcp), silent(udp)], [true, false]);
});

test("記録: 止まったことが後から分かったら、その行に付ける", () => {
  const l = new Log();
  at(l, 0, row(["g1", "g2"], "TCP 22", 0, { rl: 0, fresh: 1 }));
  at(l, 4000, row(["g1", "g2"], "TCP 22", 0, { rl: 0, lost: true }));
  assert.deepEqual(l.lines.map(x => x.lost), [true]);
});
