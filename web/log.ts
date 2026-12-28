// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

// 通信の記録。接続が始まるたびに 1 行足す。このページのメモリだけに置き、再読み込みすると消える。
import { How } from "./model";

// fresh は、いまの集計ではじめて見えた接続の数。init は始めた側
export interface Row { ids: string[]; also?: string[]; name: string; lr: number; rl: number; seen: number; how?: How; lost?: boolean; fresh?: number; init?: string }
export interface Line {
  n: number; key: string; name: string; also: string[];
  ids: string[]; labels: string[]; kinds: string[]; // 始めた側から並べる。途中のルーターも入る
  wall: number;  // 始まった時刻（UNIX ミリ秒）
  last: number;  // 最後に見た時刻（画面の時計）
  active: number; // 流れていた時間の合計（ミリ秒）
  go: number; back: number; // 合計（バイト）。次の行が出るまでの分
  count: number; live: boolean; ticks: number;
  how?: How; lost: boolean; zero: string; why: string[];
}

export const KEEP = 3_000; // 残す行の数。絞り込みで隠した行も数える
export const GAP = 5_000; // これだけ止まったら、終わったとみなす（集計 2 回分と少し）
const JOIN = 7_000; // ルーターの先が分かるまでの、仮の行を片付ける幅

export class Log {
  lines: Line[] = []; // 古い順
  private open = new Map<string, Line>(); // 通信ごとの、一番新しい行
  private serial = 0;

  // rows は、いまの集計で見えているもの。seen が now のものだけを使う
  update(rows: Row[], ms: number, now: number, wall: number, node: (id: string) => { label: string; kind: string }): void {
    for (const [k, l] of this.open) if (now - l.last > GAP) { l.live = false; this.open.delete(k); }
    for (const r of rows) {
      const key = `${r.ids.join("|")}|${r.name}`;
      if (r.seen !== now) { const l = this.open.get(key); if (l && r.lost) l.lost = true; continue; } // 止まったことは、後から分かる
      let l = this.open.get(key);
      if (!l || r.fresh) {
        if (l) l.live = false;
        else if (r.ids.length > 2) this.absorb(r, now);
        const back = r.init !== undefined && r.init === r.ids[r.ids.length - 1], ids = back ? [...r.ids].reverse() : r.ids;
        l = { n: ++this.serial, key, name: r.name, also: [], ids, labels: [], kinds: [], wall, last: now, active: 0, go: 0, back: 0, count: Math.max(1, r.fresh ?? 1), live: true, ticks: 0, lost: false, zero: "", why: [] };
        this.lines.push(l); this.open.set(key, l);
      }
      const nodes = l.ids.map(node), same = l.ids[0] === r.ids[0];
      l.also = r.also ?? []; l.labels = nodes.map(x => x.label); l.kinds = nodes.map(x => x.kind);
      l.active += Math.min(ms, now - l.last || ms); l.last = now; l.ticks++;
      l.go += (same ? r.lr : r.rl) * ms / 8000; l.back += (same ? r.rl : r.lr) * ms / 8000;
      l.how = r.how; l.lost = !!r.lost;
    }
    if (this.lines.length > KEEP) this.lines.splice(0, this.lines.length - KEEP);
  }

  // A › ルーター › B と分かる前に、A とルーターの間の通信として行ができていることがある
  private absorb(r: Row, now: number): void {
    const gone = (l: Line) => l.name === r.name && l.ids.length === 2 && now - l.last <= JOIN && l.ids.every(id => r.ids.includes(id));
    this.lines = this.lines.filter(l => { if (!gone(l)) return true; if (this.open.get(l.key) === l) this.open.delete(l.key); return false; });
  }
}

// TCP なのに、片方向しか見えていないか。始まったばかりのものは、まだ言わない
export const silent = (l: Line): boolean => l.name.startsWith("TCP") && !l.lost && (l.go === 0) !== (l.back === 0) && (l.ticks > 1 || !l.live);
