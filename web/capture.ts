// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

// キャプチャの操作と、その状態の表示。
import { locale, srv, T } from "./i18n";
import { Target } from "./model";
import { body, findingList, findings, size, Stats, Who } from "./stats";

interface Capture extends Target {
  id: string; state: "running" | "done" | "error"; started: number; full: boolean; seconds: number; ended: number;
  packets: number; bytes: number; dropped: number; reason: string; error: string;
}

const $ = (id: string) => document.getElementById(id)!;
const PROTO: Record<number, string> = { 1: "ICMP", 6: "TCP", 17: "UDP", 58: "ICMPv6" };
const REASON: Record<string, string> = { time: T("時間が来たので終了"), packets: T("1 万パケットに達したので終了"), size: T("20 MB に達したので終了"), stopped: T("止めました") };
const UNTIL = 12 * 3600; // 「止めるまで」。サーバー側の上限と同じ
const TIMES: [number, string][] = [[30, T("30 秒")], [300, T("5 分")], [3600, T("1 時間")], [UNTIL, T("止めるまで")]];
let choosing: Target | null = null, withBody = false;
let enabled = false, list: Capture[] = [], error = "", closed = "";
let nameOf: (ip: string) => string = ip => ip, ownerOf: (ip: string) => number | undefined = () => undefined;
const whoFor = (c: Capture): Who => ({ label: nameOf, mine: ip => ownerOf(ip) === c.vmid });

const stats = new Map<string, Stats | null>(); // null は読み込み中か、読めなかったもの
let shown = ""; // 大きく表示している ID

async function load(id: string): Promise<void> {
  if (stats.has(id)) return;
  stats.set(id, null);
  try {
    const r = await fetch(`/api/captures/${encodeURIComponent(id)}/stats`);
    if (r.ok) stats.set(id, await r.json() as Stats);
  } catch { /* 下で「読めない」と出す */ }
  if (!stats.get(id)) failed.add(id);
  render(); if (shown === id) sheet();
}
const failed = new Set<string>();

// 統計の大きな表示。図の上に重ねる
function sheet(): void {
  const c = list.find(x => x.id === shown), box = $("stats");
  if (!c) shown = "";
  box.hidden = !c;
  if (!c) return;
  const s = stats.get(c.id);
  $("statwhat").textContent = T`${new Date(c.started * 1000).toLocaleTimeString(locale)}　${what(c)}`;
  $("statbody").replaceChildren(...(s ? body(s, c.dropped, whoFor(c)) : [p(failed.has(c.id) ? T("統計を作れませんでした。pcap はダウンロードできます") : T("読み込んでいます"))]));
}
function open(id: string): void {
  shown = id; void load(id); sheet();
  $("stats").scrollTop = 0; $("statclose").focus();
}
function close(): void { shown = ""; sheet(); }
$("statclose").addEventListener("click", close);
document.addEventListener("keydown", e => { if (e.key === "Escape" && shown) close(); });

function what(t: Target): string {
  const kind = !t.proto ? T("すべて") : t.port ? `${PROTO[t.proto]} ${t.port}` : PROTO[t.proto] ?? `proto ${t.proto}`;
  return T`${t.vmid} の ${t.nic}${t.peer ? ` ⇄ ${nameOf(t.peer)}` : ""}・${kind}`;
}

async function call(path: string, body: object): Promise<void> {
  error = "";
  try {
    const r = await fetch(path, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
    if (!r.ok) error = srv((await r.text()).trim()) || T("できませんでした");
  } catch { error = T("Bridgedeck につながりません"); }
  render();
}

export function start(t: Target, seconds: number, full = false): void {
  closed = ""; choosing = null;
  void call("/api/captures", { vmid: t.vmid, nic: t.nic, peer: t.peer, proto: t.proto, port: t.port, full, seconds });
}

// 行のボタンを押したら、まず時間を選ぶ
function choose(t: Target): void {
  choosing = t; withBody = false; error = "";
  render();
  $("cap").scrollIntoView({ block: "nearest" });
  $("capbody").querySelector<HTMLButtonElement>(".times button")?.focus();
}
function chooser(t: Target): HTMLElement[] {
  const times = document.createElement("div"), label = document.createElement("label"), box = document.createElement("input"), acts = document.createElement("div");
  times.className = "acts times"; acts.className = "acts";
  times.append(...TIMES.map(([s, text]) => button(text, () => start(t, s, withBody))));
  box.type = "checkbox"; box.checked = withBody;
  box.addEventListener("change", () => { withBody = box.checked; });
  label.className = "withbody"; label.append(box, T("中身も含める（パスワードなどが入ることがあります）"));
  acts.append(button(T("やめる"), () => { choosing = null; render(); }));
  return [p(what(t), "what"), p(T("どれだけ取りますか？")), times, label, p(T("どの時間でも、1 万パケットか 20 MB で終わります。「止めるまで」は最長 12 時間です。"), "what"), acts];
}
const span = (s: number) => s < 90 ? T`${Math.ceil(s)} 秒` : s < 5400 ? T`${Math.round(s / 60)} 分` : T`${(s / 3600).toFixed(1)} 時間`;

export function captureButton(t: Target | undefined): HTMLButtonElement | null {
  if (!enabled || !t) return null;
  const b = document.createElement("button");
  b.type = "button"; b.className = "capbtn"; b.textContent = T("キャプチャ");
  b.setAttribute("aria-label", T`${what(t)} をキャプチャ`);
  b.disabled = list.some(c => c.state === "running");
  b.addEventListener("click", () => choose(t));
  return b;
}

export function setStatus(s: { enabled: boolean; captures: Capture[] | null }, name: (ip: string) => string, owner: (ip: string) => number | undefined): void {
  enabled = s.enabled; list = s.captures ?? []; nameOf = name; ownerOf = owner;
  for (const id of stats.keys()) if (!list.some(c => c.id === id)) { stats.delete(id); failed.delete(id); }
  if (list[0]?.state === "done") void load(list[0].id);
  render(); if (shown) sheet();
}

function button(text: string, f: () => void): HTMLButtonElement {
  const b = document.createElement("button");
  b.type = "button"; b.textContent = text; b.addEventListener("click", f);
  return b;
}
function link(c: Capture, text: string): HTMLAnchorElement {
  const a = document.createElement("a");
  a.href = `/api/captures/${encodeURIComponent(c.id)}.pcap`; a.textContent = text; a.setAttribute("download", "");
  return a;
}
function p(text: string, cls = ""): HTMLElement {
  const e = document.createElement("p");
  e.textContent = text; e.className = cls;
  return e;
}

export function render(): void {
  const box = $("cap"), c = list[0];
  box.hidden = !choosing && !error && (!c || c.id === closed);
  if (box.hidden) return;
  const out: HTMLElement[] = [], acts = document.createElement("div");
  acts.className = "acts";
  if (error) out.push(p(error, "bad"));
  if (choosing) { $("capbody").replaceChildren(...out, ...chooser(choosing)); return; }
  if (c && c.id !== closed) {
    out.push(p(what(c), "what"));
    const amount = T`${c.packets.toLocaleString(locale)} パケット、${size(c.bytes)}`, kind = c.full ? T("中身も含む") : T("ヘッダーだけ");
    if (c.state === "running") {
      const past = Math.max(0, Date.now() / 1000 - c.started), left = Math.max(0, c.seconds - past);
      out.push(p(T`キャプチャ中… ${amount}（${kind}、${c.seconds >= UNTIL ? T`${span(past)}経過` : T`残り約 ${span(left)}`}）`));
      acts.append(button(T("止める"), () => void call("/api/captures/stop", {})));
    } else if (c.state === "error") {
      out.push(p(T`キャプチャできませんでした: ${srv(c.error)}`, "bad"));
    } else {
      out.push(p(T`${amount}（${kind}）。${REASON[c.reason] ?? c.reason}`));
      const s = stats.get(c.id);
      if (s) out.push(findingList(findings(s, c.dropped, whoFor(c)).slice(0, 3), true));
      else if (failed.has(c.id)) out.push(p(T("統計を作れませんでした"), "bad"));
      if (s?.pkts) acts.append(button(T("統計を見る"), () => open(c.id)));
      if (c.packets) acts.append(link(c, T("pcap をダウンロード")));
      if (!c.full) acts.append(button(T("中身も含めて取り直す"), () => start(c, c.seconds, true)));
    }
  }
  if (c?.state !== "running") acts.append(button(T("閉じる"), () => { error = ""; closed = c?.id ?? ""; render(); }));
  out.push(acts);
  const old = list.slice(1).filter(x => x.state === "done" && x.packets);
  if (old.length && c?.id !== closed) {
    const d = document.createElement("details"), s = document.createElement("summary"), ul = document.createElement("ul");
    d.open = (box.querySelector("details") as HTMLDetailsElement | null)?.open ?? false;
    s.textContent = T`前のキャプチャ（${old.length} 件、24 時間で消えます）`;
    ul.append(...old.map(x => {
      const li = document.createElement("li"), at = new Date(x.started * 1000).toLocaleTimeString(locale, { hour: "2-digit", minute: "2-digit" });
      const see = button(T`${at}　${what(x)}`, () => open(x.id));
      see.className = "see";
      li.append(see, link(x, "pcap"), button(T("消す"), () => void call("/api/captures/delete", { id: x.id })));
      return li;
    }));
    d.append(s, ul); out.push(d);
  }
  $("capbody").replaceChildren(...out);
}
setInterval(() => { if (!choosing && list[0]?.state === "running") render(); }, 1000);
