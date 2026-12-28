// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

// 画面の時計と、一時停止。止めている間は時計を進めず、届いたものを取っておく。再開したら、届いた時刻のまま順に流して追いつく。

export const KEPT = 300; // 種類ごとに取っておく数。通信は 2 秒ごとなので、およそ 10 分

export class Clock<M> {
  private stopped: number | null = null;
  private queue: { type: string; at: number; m: M }[] = [];
  private count = new Map<string, number>();
  constructor(private real: () => number) {}
  get paused(): boolean { return this.stopped !== null; }
  now(): number { return this.stopped ?? this.real(); }
  behind(): number { return this.stopped === null ? 0 : this.real() - this.stopped; } // 止めてからの時間（ミリ秒）
  pause(): void { this.stopped ??= this.real(); }
  // 止めている間なら取っておいて true。多すぎる分は、同じ種類の古いものから捨てる
  hold(type: string, m: M): boolean {
    if (this.stopped === null) return false;
    this.queue.push({ type, at: this.real(), m });
    const n = (this.count.get(type) ?? 0) + 1;
    if (n > KEPT) this.queue.splice(this.queue.findIndex(q => q.type === type), 1);
    this.count.set(type, Math.min(n, KEPT));
    return true;
  }
  resume(play: (m: M, at: number) => void): void {
    if (this.stopped === null) return;
    const q = this.queue;
    this.stopped = null; this.queue = []; this.count.clear();
    for (const { m, at } of q) play(m, at);
  }
}
export interface Event { schema: string; type: string; node: string; ts: number; data: unknown }
export const clock = new Clock<Event>(() => performance.now());
