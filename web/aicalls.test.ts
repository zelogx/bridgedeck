// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx
import assert from "node:assert/strict";
import { test } from "node:test";
import { AICall, AICalls, FIX_FOR, IDLE } from "./aicalls";

const call = (id: number, x: Partial<AICall> = {}): AICall => ({ id, conn: "a", tool: "diagnose", wait: 0, started: 1_000_000, done: false, count: 0, ...x });
const p = { client: "192.0.2.1", dst: "192.0.2.9", port: 80, from: 111, at: 110, kind: "router_stop", path: [111, 110] };

test("AI の動き: 待ちの残り、止まった場所、直った道、静かになったら消える", () => {
  const a = new AICalls();
  assert.equal(a.marks(0), null);
  a.add(call(1, { wait: 30 }), 1_000_000, 500); // サーバーと画面の時計は違う
  assert.equal(a.left(a.calls[0], 500), 30); assert.equal(a.left(a.calls[0], 12_500), 18); assert.equal(a.left(a.calls[0], 99_999), 0);
  assert.deepEqual(a.marks(600), { scan: true, look: [], stops: [], fixes: [] });
  a.add(call(1, { wait: 30, done: true, took: 3000, count: 1, problems: [p] }), 1_003_000, 3500);
  assert.equal(a.calls.length, 1);
  assert.deepEqual(a.marks(3600), { scan: false, look: [111, 110], stops: [110], fixes: [] });
  a.add(call(2, { done: true, started: 1_010_000, took: 0, recovered: [{ client: p.client, dst: p.dst, port: 80 }] }), 1_010_000, 10_500);
  const m = a.marks(10_600)!;
  assert.deepEqual([m.stops, m.fixes.map(f => f.path)], [[], [[111, 110]]]);
  assert.equal(a.marks(10_500 + FIX_FOR)!.fixes.length, 0);
  assert.equal(a.marks(10_500 + IDLE + 1), null);
});

test("AI の動き: 開いた時点の記録では、前に直ったものを光らせない", () => {
  const a = new AICalls();
  a.reset([call(2, { done: true, took: 0, recovered: [{ client: p.client, dst: p.dst, port: 80 }] }), call(1, { done: true, problems: [p] })], 1_000_100, 0);
  assert.deepEqual(a.calls.map(c => c.id), [1, 2]);
  assert.equal(a.marks(10)!.fixes.length, 0);
});
