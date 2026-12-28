// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

// AI が Bridgedeck の道具を呼んだ記録と、そこから図に付ける目印。DOM は触らない。

export interface Fixed { client: string; dst: string; port: number }
export interface AIProblem extends Fixed { from?: number; at?: number; to?: number; kind: string; path: number[] }
export interface AICall {
  id: number; conn: string; user?: string; tool: string; wait: number; started: number; done: boolean; failed?: boolean; took?: number;
  count: number; tried?: boolean; problems?: AIProblem[]; recovered?: Fixed[];
}
export interface Fix { path: number[]; to: Fixed; at: number } // path は通ったゲスト
export interface Marks { scan: boolean; look: number[]; stops: number[]; fixes: Fix[] }

export const IDLE = 60_000, FIX_FOR = 7000; // 静かになってから畳むまでと、直った線を光らせておく時間（ミリ秒）
const key = (f: Fixed) => `${f.client}|${f.dst}|${f.port}`;

export class AICalls {
  calls: AICall[] = [];
  private clock = 0; // サーバーの時計 − この画面の時計
  private paths = new Map<string, number[]>();
  private fixes: Fix[] = [];

  reset(l: AICall[], ts: number, now: number): void {
    this.calls = [...l].sort((a, b) => a.id - b.id); this.clock = ts - now; this.paths.clear();
    for (const c of this.calls) this.learn(c);
  }
  add(c: AICall, ts: number, now: number): void {
    this.clock = ts - now;
    const i = this.calls.findIndex(x => x.id === c.id);
    if (i < 0) this.calls.push(c); else this.calls[i] = c;
    if (this.calls.length > 50) this.calls.shift();
    this.fixes = this.fixes.filter(f => now - f.at < FIX_FOR);
    if (c.done) for (const r of c.recovered ?? []) this.fixes.push({ path: this.paths.get(key(r)) ?? [], to: r, at: now });
    this.learn(c);
  }
  // 直った後の答えには通り道が入らないので、失敗していたときの分を覚えておく
  private learn(c: AICall): void {
    for (const p of c.problems ?? []) this.paths.set(key(p), [...new Set([p.from ?? 0, ...p.path, p.to ?? 0].filter(Boolean))]);
    while (this.paths.size > 200) this.paths.delete(this.paths.keys().next().value!);
  }
  // 待っている残りの秒数。答えを作る時間があるので、0 で止める
  left(c: AICall, now: number): number { return Math.max(0, Math.ceil((c.started + c.wait * 1000 - now - this.clock) / 1000)); }
  active(): boolean { return this.calls.some(c => !c.done); }
  // 最後に動いてからの時間。動いている間は 0
  quiet(now: number): number {
    const c = this.calls[this.calls.length - 1];
    return !c ? Infinity : this.active() ? 0 : Math.max(0, now + this.clock - c.started - (c.took ?? 0));
  }
  marks(now: number): Marks | null {
    const fixes = this.fixes.filter(f => now - f.at < FIX_FOR);
    if (this.quiet(now) > IDLE) return fixes.length ? { scan: false, look: [], stops: [], fixes } : null;
    const last = [...this.calls].reverse().find(c => c.done && !c.failed && c.tool === "diagnose"), l = last?.problems ?? [];
    return {
      scan: this.active(), look: [...new Set(l.flatMap(p => [p.from ?? 0, ...p.path, p.to ?? 0]).filter(Boolean))],
      stops: [...new Set(l.map(p => p.at ?? 0).filter(Boolean))], fixes,
    };
  }
}
