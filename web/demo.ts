// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

// デモ用の表示。自分の回線が分かるものを、画面に出る直前にすべて隠す。
// 表示する場所ごとに隠すと漏れるので、DOM と canvas の出口でまとめて置き換える。中のデータは変えない。

import { T } from "./i18n";

const IP4 = "•••.•••.•••.•••", IP6 = "••••:••••:…", NAME = T("（自分の名前）");
const KEY = "bridgedeck.demo";
export interface Own { ips: string[]; names: string[]; nets: string[] } // nets は自分の IPv6 の先頭（"2001:db8:1" の形）

const esc = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
// 一度知った自分の IP と名前は、変わった後も隠し続ける
export class Mask {
  private words = new Map<string, string>();
  private re: RegExp | null = null;
  add(o: Own): boolean {
    const before = this.words.size;
    for (const x of o.ips) if (x) this.words.set(x.includes(":") ? `(?<![0-9a-f:])${esc(x)}(?![0-9a-f:])` : `(?<![0-9.])${esc(x)}(?![0-9])`, x.includes(":") ? IP6 : IP4);
    for (const x of o.names) if (x.length > 2) this.words.set(esc(x), NAME);
    for (const x of o.nets) if (x) this.words.set(`(?<![0-9a-f:])${esc(x)}:[0-9a-f:]*(?:/[0-9]+)?`, IP6);
    if (this.words.size === before) return false;
    // 長いものから当てる（名前が、別の名前の一部になっていることがある）
    this.list = [...this.words].sort((a, b) => b[0].length - a[0].length);
    this.re = new RegExp(this.list.map(([k]) => `(${k})`).join("|"), "gi");
    return true;
  }
  private list: [string, string][] = [];
  apply(s: string): string {
    if (!this.re) return s;
    return s.replace(this.re, (...a) => this.list[a.slice(1, this.list.length + 1).findIndex(x => x !== undefined)][1]);
  }
}

const mask = new Mask();
export let on = false;
export const hide = (s: string): string => on ? mask.apply(s) : s;

function clean(n: Node): void {
  if (n.nodeType === Node.TEXT_NODE) {
    const s = n.nodeValue ?? "", t = hide(s);
    if (t !== s) n.nodeValue = t;
  } else if (n instanceof Element) {
    for (const k of ["title", "aria-label"]) {
      const s = n.getAttribute(k), t = s && hide(s);
      if (t && t !== s) n.setAttribute(k, t);
    }
    n.childNodes.forEach(clean);
  }
}
// 監視の処理は、画面が描かれる前に動く。元の文字が一瞬見えることはない
function watch(): void {
  new MutationObserver(l => {
    for (const m of l) { if (m.type === "childList") m.addedNodes.forEach(clean); else clean(m.target); }
  }).observe(document.body, { subtree: true, childList: true, characterData: true, attributes: true, attributeFilter: ["title", "aria-label"] });
}

export function learn(o: Own): void { if (mask.add(o) && on) clean(document.body); }

export function start(canvas: HTMLCanvasElement, box: HTMLInputElement): void {
  const g = canvas.getContext("2d")!;
  for (const k of ["fillText", "strokeText"] as const) { const f = g[k].bind(g); g[k] = (s: string, x: number, y: number, w?: number) => w === undefined ? f(hide(s), x, y) : f(hide(s), x, y, w); }
  const size = g.measureText.bind(g); g.measureText = (s: string) => size(hide(s));
  try { on = localStorage.getItem(KEY) === "1"; } catch { /* 保存できなければオフから始まる */ }
  box.checked = on; watch();
  box.addEventListener("change", () => {
    try { localStorage.setItem(KEY, box.checked ? "1" : "0"); } catch { /* この画面だけで切り替える */ }
    if (box.checked) { on = true; clean(document.body); } else location.reload(); // 元の文字は残していないので、読み直す
  });
}
