// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

// 見つけたことの記録（ZeroWindow、つながらない、スキャンの道具など）。中身はサーバーが数え、画面を閉じている間の分も残る。
export interface Found {
  id: number; kind: string; first: number; last: number; count: number; vmid?: number; nic?: string;
  src?: string; dst?: string; port?: number; ports?: number; why?: string; at?: number; country?: string; org?: string;
}
const MAX = 2_000;
export class FoundList {
  list: Found[] = []; // 古い順
  set(l: Found[]): void { this.list = [...l]; }
  change(l: Found[]): void {
    for (const f of l) {
      const i = this.list.findIndex(x => x.id === f.id);
      if (i >= 0) this.list[i] = f; else this.list.push(f);
    }
    if (this.list.length > MAX) this.list.splice(0, this.list.length - MAX);
  }
  newest(): number { return this.list[this.list.length - 1]?.id ?? 0; }
  // seen より後に見つかった数。番号が振り直されていたら、全部を新しいものとみなす
  unseen(seen: number): number { return seen > this.newest() ? this.list.length : this.list.filter(f => f.id > seen).length; }
}
// 相手が /24 などのまとまりのことがあるので、外部かどうかは文字で見る
export const inLan = (ip: string): boolean => /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|f[cd][0-9a-f]{2}:|fe80:)/i.test(ip);
