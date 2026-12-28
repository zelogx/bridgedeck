// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

// 「AI が見ているもの」の小窓。AI が動いている間だけ開き、静かになったら畳む。
import { AICall, AICalls, Fixed, IDLE } from "./aicalls";
import { locale, T } from "./i18n";
import { session } from "./session";

const $ = (id: string) => document.getElementById(id)!;
export const ai = new AICalls();
let nameOf: (vmid: number) => string = String, label: (ip: string) => string = String;
let shut = false, asked = false, drawn = ""; // 自分で閉じた、自分で開いた

const target = (f: Fixed) => { const n = label(f.dst); return `${n.includes(":") ? `[${n}]` : n}:${f.port}`; };
function what(c: AICall, now: number): string {
  if (c.failed) return T("答えられませんでした");
  if (c.tool === "network") return c.done ? T`つなぎ先と IP の一覧を読みました（NIC ${c.count} 枚）` : T("つなぎ先と IP の一覧を読んでいます");
  if (c.tool === "nft") return c.done ? T("いま効いている FW のルール全体（nftables）を読みました") : T("いま効いている FW のルール全体（nftables）を読んでいます");
  if (c.tool === "firewall") return c.done ? T`FW のルールを調べました（当てはまるもの ${c.count} 個）` : T("FW のルールを調べています");
  if (c.tool === "explain") return T("数え方の説明書を読みました");
  if (!c.done) return c.wait ? T`新しい接続を待っています（最大あと ${ai.left(c, now)} 秒）` : T("診断を読んでいます");
  if (c.tried === false) return T`待つ間に、新しい接続はありませんでした（失敗 ${c.count} 件）`;
  return c.count ? T`診断を読みました（失敗 ${c.count} 件）` : T("診断を読みました（失敗なし）");
}
function line(c: AICall, now: number): HTMLElement {
  const li = document.createElement("li"), add = (tag: string, cls: string, s: string) => { const e = document.createElement(tag); e.className = cls; e.textContent = s; li.append(e); };
  li.className = c.done ? "" : "now";
  add("time", "", new Date(c.started).toLocaleTimeString(locale, { hour12: false }));
  add("span", "", what(c, now));
  const whose = c.conn === "ssh" ? "SSH" : c.user && c.user !== session?.user ? c.user : "";
  if (whose) add("span", "whose", whose);
  for (const r of c.recovered ?? []) add("b", "fix", T`直りました: ${label(r.client)} → ${target(r)}`);
  const stops = [...new Set((c.problems ?? []).map(p => p.at ?? 0).filter(Boolean))];
  if (stops.length && c.tried !== false) add("span", "stop", T`止まった場所: ${stops.map(nameOf).join(T("・"))}`);
  return li;
}
// 毎秒と、知らせが来たときに呼ぶ
export function render(now = performance.now()): void {
  const any = ai.calls.length > 0, open = any && !shut && (asked || ai.quiet(now) < IDLE);
  $("ai").hidden = !open; $("aiopen").hidden = !any || open;
  $("aiopen").classList.toggle("now", ai.active());
  // 小窓の分だけ図を縮めて、丸が隠れないようにする
  const main = $("ai").parentElement!, room = open ? `${main.clientHeight - $("ai").offsetTop}px` : "0px";
  if ($("stage").style.height !== `calc(100% - ${room})`) $("stage").style.height = `calc(100% - ${room})`;
  if (!open) { drawn = ""; return; }
  const items = ai.calls.slice(-12).map(c => line(c, now)), text = items.map(e => e.className + e.textContent).join("\n");
  $("aistate").textContent = ai.active() ? T("動いています") : T("次の依頼を待っています");
  $("aistate").className = ai.active() ? "now" : "";
  if (text === drawn) return;
  const box = $("ailist"), end = box.scrollHeight - box.scrollTop - box.clientHeight < 30;
  drawn = text; box.replaceChildren(...items);
  if (end) box.scrollTop = box.scrollHeight; // さかのぼって読んでいる間は、動かさない
}
export function start(name: (vmid: number) => string, ip: (ip: string) => string): void {
  nameOf = name; label = ip;
  $("aiclose").addEventListener("click", () => { shut = true; asked = false; render(); $("aiopen").focus(); });
  $("aiopen").addEventListener("click", () => { shut = false; asked = true; render(); $("ailist").scrollTop = $("ailist").scrollHeight; $("aiclose").focus(); });
  setInterval(() => { if (!document.hidden) render(); }, 500);
}
