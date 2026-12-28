// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx
import assert from "node:assert/strict";
import test from "node:test";
import { Found, FoundList, inLan } from "./found";

const f = (id: number, count = 1): Found => ({ id, kind: "zmap", first: 1, last: 2, count });
test("検出は、同じ番号なら置き換え、新しい番号なら足す", () => {
  const l = new FoundList(); l.set([f(1), f(2)]); l.change([f(2, 9), f(3)]);
  assert.deepEqual(l.list.map(x => [x.id, x.count]), [[1, 1], [2, 9], [3, 1]]);
  assert.equal(l.unseen(1), 2); assert.equal(l.unseen(3), 0);
  assert.equal(l.unseen(50), 3); // サーバーの番号が振り直された
  assert.ok(inLan("192.168.1.0/24") && inLan("fd00::1") && !inLan("198.51.100.0/24") && !inLan("172.32.0.1"));
});
