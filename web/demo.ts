// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

// デモ用の表示。自分の回線と、外の相手が分かるものを、画面に出る直前にすべて隠す。
// 外の相手は、一覧で覚えて消すのではなく、グローバルな IP ならすべて隠す。後から来た相手も漏れない。LAN の IP は残す。
// 表示する場所ごとに隠すと漏れるので、DOM と canvas の出口でまとめて置き換える。中のデータは変えない。

import { T } from "./i18n";
import { isCast, isPrivate } from "./model";

const IP4 = "•••.•••.•••.•••", IP6 = "••••:••••:…", NAME = T("（自分の名前）"), PEER = T("（相手の名前）"), NAME_OF = T("（ユーザー名）");
const KEY = "bridgedeck.demo";
export interface Own { ips: string[]; names: string[]; nets: string[]; guests?: { vmid: number; name: string }[] } // nets は自分の IPv6 の先頭（"2001:db8:1" の形）
// 時刻（1:23:45）や MAC アドレスを IPv6 と間違えないように、IPv6 は :: があるか、8 つに分かれたものだけ
const V4 = /(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?!\.?\d)/g, V6 = /(?<![0-9a-f:])[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,7}(?![0-9a-f:])/gi, HOST = /[\p{L}\p{N}_-]+(?:\.[\p{L}\p{N}_-]+)+/gu;
// PVE のユーザー（alice@pve など）。認証の領域に点はないので、メールアドレスや user@IP は当てはまらない。だれのものでもない root@pam は残す
const USER = /[\p{L}\p{N}_.+-]+@[A-Za-z][\w-]*(?![\w.-])/gu;
const outer = (ip: string) => !isPrivate(ip) && !isCast(ip) && !/^0\./.test(ip);

const esc = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
// 一度知った自分の IP と名前は、変わった後も隠し続ける
export class Mask {
  private words = new Map<string, string>();
  private re: RegExp | null = null;
  private peers = new Set<string>(); // 外の相手の名前。数が多いので、正規表現にはせず、名前の形の文字を引いて確かめる
  know(names: string[]): void { for (const n of names) this.peers.add(n.toLowerCase()); }
  add(o: Own): boolean {
    const before = this.words.size;
    for (const x of o.ips) if (x) this.words.set(x.includes(":") ? `(?<![0-9a-f:])${esc(x)}(?![0-9a-f:])` : `(?<![0-9.])${esc(x)}(?![0-9])`, x.includes(":") ? IP6 : IP4);
    for (const x of o.names) if (x.length > 2) this.words.set(esc(x), NAME);
    for (const x of o.nets) if (x) this.words.set(`(?<![0-9a-f:])${esc(x)}:[0-9a-f:]*(?:/[0-9]+)?`, IP6);
    for (const g of o.guests ?? []) if (g.name) for (const k of ["VM", "CT"]) this.words.set(`${k} ${g.vmid} ${esc(g.name)}(?![\\w-])`, `${k} ${g.vmid}`);
    if (this.words.size === before) return false;
    // 長いものから当てる（名前が、別の名前の一部になっていることがある）
    this.list = [...this.words].sort((a, b) => b[0].length - a[0].length);
    this.re = new RegExp(this.list.map(([k]) => `(${k})`).join("|"), "gi");
    return true;
  }
  private list: [string, string][] = [];
  apply(s: string): string {
    if (this.re) s = s.replace(this.re, (...a) => this.list[a.slice(1, this.list.length + 1).findIndex(x => x !== undefined)][1]);
    s = s.replace(V4, ip => outer(ip) ? IP4 : ip).replace(V6, ip => (ip.includes("::") ? ip !== "::" : ip.split(":").length === 8) && outer(ip.toLowerCase()) ? IP6 : ip);
    s = s.replace(USER, u => u === "root@pam" ? u : NAME_OF);
    return this.peers.size ? s.replace(HOST, x => this.peers.has(x.toLowerCase()) ? PEER : x) : s;
  }
}

const mask = new Mask();
export let on = false;
export const hide = (s: string): string => on ? mask.apply(s) : s;
// 運営元の名前。文の中から探して消すのは確かでないので、出すところで抜く
export const org = (s?: string): string => on ? "" : s ?? "";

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
export function learnPeers(l: { ip: string; name: string }[]): void { mask.know(l.filter(n => outer(n.ip)).map(n => n.name)); }

// redraw は、オンにしたときに、もう出ているものを作り直す
export function start(canvas: HTMLCanvasElement, box: HTMLInputElement, redraw: () => void): void {
  const g = canvas.getContext("2d")!;
  for (const k of ["fillText", "strokeText"] as const) { const f = g[k].bind(g); g[k] = (s: string, x: number, y: number, w?: number) => w === undefined ? f(hide(s), x, y) : f(hide(s), x, y, w); }
  const size = g.measureText.bind(g); g.measureText = (s: string) => size(hide(s));
  try { on = localStorage.getItem(KEY) === "1"; } catch { /* 保存できなければオフから始まる */ }
  box.checked = on; watch();
  box.addEventListener("change", () => {
    try { localStorage.setItem(KEY, box.checked ? "1" : "0"); } catch { /* この画面だけで切り替える */ }
    if (box.checked) { on = true; redraw(); clean(document.body); } else location.reload(); // 元の文字は残していないので、読み直す
  });
}
