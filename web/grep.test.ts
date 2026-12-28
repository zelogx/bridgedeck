// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx
import assert from "node:assert/strict";
import { test } from "node:test";
import { filter, put, state } from "./grep";

const lines: [string, string[]][] = [["TCP/443", ["CT 201", "web", "cdn.example.net", "192.0.2.80"]], ["UDP/53", ["CT 201", "web", "192.168.1.1"]], ["TCP/4433", ["CT 20", "203.0.113.9"]], ["ICMP", ["VM 101", "192.168.1.1"]]];
const left = (q: string) => { const f = filter(q, lines.map(l => l[0])); return lines.flatMap(([s, x], i) => f(s, x) ? [i] : []).join(""); };

test("絞り込み: 言葉は部分一致で、すべて含む行を残す。- は除く", () => {
  assert.equal(left(""), "0123");
  assert.equal(left("192.168"), "13");
  assert.equal(left("ct 443"), "02");
  assert.equal(left("CT -udp"), "02");
  assert.equal(left("-"), "0123");
  assert.equal(left("１９２．１６８　icmp"), "3"); // 全角のままでもよい
});

test("絞り込み: プロトコルは丸ごと一致で、並べるとどれか。引用符は丸ごと一致", () => {
  assert.equal(left("TCP/443"), "0");
  assert.equal(left('tcp/443 UDP/53 "ICMP"'), "013");
  assert.equal(left('TCP/443 UDP/53 192.168'), "1");
  assert.equal(left("-TCP/443 -UDP/53"), "23");
  assert.equal(left('"CT 20"'), "2");
  assert.equal(left('"CT 2'), "012"); // 打っている途中
});

test("絞り込み: ボタンから、足す・除く・外す", () => {
  let q = put("web", "UDP/53", "only"); assert.equal(q, "web UDP/53"); assert.equal(state(q, "UDP/53"), "only");
  q = put(q, "UDP/53", "hide"); assert.equal(q, "web -UDP/53"); assert.equal(state(q, "UDP/53"), "hide");
  assert.equal(put(q, "UDP/53", ""), "web");
  q = put("", "CT 201", "only"); assert.equal(q, '"CT 201"'); assert.equal(state(q, "CT 201"), "only"); assert.equal(left(q), "01");
});
