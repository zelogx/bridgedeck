// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

// 止まった接続を、PVE の FW のどこが止めるかを、サーバーに聞いて覚える。図の × の場所と文字に使う。
import { T } from "./i18n";
import type { Ask } from "./model";

// at は、out: 送る側のゲストの FW / host: ホストかブリッジの FW / in: 受ける側のゲストの FW。空は、FW では説明できない
export interface Stop { at: "out" | "host" | "in" | ""; reason?: string; made_by_msl_setup?: boolean }
// 止まった場所の説明。FW で説明できなければ、ほかの候補を書く。from と to は名前
export function whyStopped(from: string, to: string, stop?: Stop): string {
  if (stop?.at === "out") return T`${to} に届いていません。${from} の送信を、PVE の FW（ゲストの設定）が止めています`;
  if (stop?.at === "in") return T`${to} に届いていません。${to} の手前で、PVE の FW（ゲストの設定）が止めています`;
  if (stop?.at === "host") return stop.made_by_msl_setup ? T`${to} に届いていません。MSL Setup の、テナントを分けるルールが止めています` : T`${to} に届いていません。PVE の FW（ホストかデータセンターの設定）が止めています`;
  return T`${to} に届いていません。このホストの中で止まっています。PVE の FW のルール（テナントの分離など）か、経路の設定の可能性があります`;
}

const AGAIN = 30_000, MAX = 200, BUSY = 4;

export class Stops {
  private known = new Map<string, { at: number; stop?: Stop }>();
  private busy = 0;
  constructor(private ask: (q: string) => Promise<Stop>) {}
  // 分かっていれば返す。古ければ聞き直し、答えが来るまでは前の答えを返す
  get(a: Ask | undefined, now: number): Stop | undefined {
    if (!a) return;
    const q = new URLSearchParams({ from: a.from, to: a.to, port: String(a.port), proto: a.proto }).toString(), k = this.known.get(q);
    if ((!k || now - k.at > AGAIN) && this.busy < BUSY) {
      if (this.known.size >= MAX) this.known.clear();
      this.known.set(q, { at: now, stop: k?.stop }); this.busy++;
      this.ask(q).then(stop => { this.known.set(q, { at: now, stop }); }, () => { /* 次に聞き直すまで、前の答えのまま */ }).finally(() => { this.busy--; });
    }
    return k?.stop;
  }
}
