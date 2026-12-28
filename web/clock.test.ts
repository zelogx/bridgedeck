// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx
import assert from "node:assert/strict";
import test from "node:test";
import { Clock, KEPT } from "./clock";

test("止めている間は時計が進まず、再開すると、届いた時刻のまま順に流れる", () => {
  let t = 100; const c = new Clock<string>(() => t), got: [string, number][] = [];
  assert.equal(c.hold("a", "止める前"), false);
  c.pause(); t = 150; c.pause(); // 2 回押しても、最初の時刻のまま
  assert.equal(c.now(), 100); assert.equal(c.behind(), 50);
  assert.equal(c.hold("a", "x"), true); t = 200; c.hold("b", "y"); t = 300;
  c.resume((m, at) => got.push([m, at]));
  assert.deepEqual(got, [["x", 150], ["y", 200]]);
  assert.equal(c.paused, false); assert.equal(c.now(), 300);
  c.resume(m => got.push([m, 0])); assert.equal(got.length, 2); // 2 度は流さない
});
test("長く止めると、同じ種類の古いものから捨てる", () => {
  const c = new Clock<number>(() => 0), got: number[] = [];
  c.pause(); c.hold("nics", -1);
  for (let i = 0; i < KEPT + 5; i++) c.hold("flows", i);
  c.resume(m => got.push(m));
  assert.equal(got.length, KEPT + 1); assert.deepEqual(got.slice(0, 2), [-1, 5]); assert.equal(got[got.length - 1], KEPT + 4);
});
