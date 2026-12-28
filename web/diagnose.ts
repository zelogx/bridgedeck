// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

// つながらない通信の診断と、AI に渡す文。判断はサーバーがして、ここは並べるだけにする。
import { hide } from "./demo";
import { lang, locale, T } from "./i18n";
import { session } from "./session";

interface Hop { vmid: number; nic: string; dir: "out" | "in"; src: string; dst: string; answered?: string }
interface Problem {
  seen: string; proves: string[] | null; possible: string[] | null; path?: Hop[]; kind: string; client: string; from?: number; dst: string; port: number;
  at?: number; to?: number; tries: number; last_seconds_ago: number;
}
interface Diagnosis {
  collector: boolean; problems: Problem[]; recovered: { client: string; dst: string; port: number; seconds_ago: number }[];
  mtu_mismatches: { vmid: number; nic: string; guest_mtu: number; bridge: string; bridge_mtu: number }[] | null; new_attempt_while_waiting?: boolean;
  arp_unanswered?: { vmid: number; nic: string; ip: string; gateway?: boolean }[] | null;
}

const $ = (id: string) => document.getElementById(id)!;
const button = (id: string) => $(id) as HTMLButtonElement;
let nameOf: (vmid: number) => string = String;
interface Console { vmid: number; ip: string; bridge: string; direct: boolean }
let ask = "", turn = 0, asked = 0, consoles: Console[] = [], picked = false;

function el(tag: string, cls: string, text = "", ...kids: Node[]): HTMLElement {
  const e = document.createElement(tag);
  e.className = cls; if (text) e.textContent = text;
  e.append(...kids);
  return e;
}
const ago = (s: number) => s < 60 ? T`${s} 秒前` : T`${Math.floor(s / 60)} 分前`;
const target = (x: { dst: string; port: number }) => `${x.dst.includes(":") ? `[${x.dst}]` : x.dst}:${x.port}`;
const list = (title: string, items: string[] | null, tag = "ul") => items?.length ? [el("h4", "", title), el(tag, "", "", ...items.map(x => el("li", "", x)))] : [];

// 通った所を、進んだ順に並べる。同じゲストの入りと出は 1 つにまとめる。止まった所は色を変え、その先に ✕ を置く
function way(p: Problem): HTMLElement {
  const box = el("div", "way"), ids: number[] = [], path = p.path ?? [];
  for (const h of path) if (ids[ids.length - 1] !== h.vmid) ids.push(h.vmid);
  if (!p.from) box.append(el("span", "hop far", p.client), el("span", "arrow", "→"));
  ids.forEach((id, i) => {
    if (i) box.append(el("span", "arrow", "→"));
    box.append(el("span", id === p.at ? "hop stop" : "hop", nameOf(id)));
  });
  if (p.kind === "no_reply" || p.kind === "refused" && p.at) box.append(el("span", "cut", "✕")); // 宛先まで届いた
  else if (p.kind === "refused") box.append(el("span", "arrow", "→"), el("span", "hop stop", p.dst), el("span", "cut", "✕"));
  else if (!p.kind.startsWith("reply")) box.append(el("span", "cut", "✕"), el("span", "hop far", p.to ? nameOf(p.to) : p.dst));
  return box;
}

const card = (p: Problem) => el("li", "card", "",
  el("b", "", `${p.from ? nameOf(p.from) : p.client} → ${target(p)}`),
  el("span", "when", T`${p.tries} 回失敗・最後は ${ago(p.last_seconds_ago)}`),
  way(p), el("p", "seen", p.seen),
  ...list(T("残る原因（上から順に確かめてください）"), p.possible, "ol"), ...list(T("調べ直さなくてよいこと"), p.proves));

function show(d: Diagnosis, waited: boolean): void {
  const out: Node[] = [];
  if (!d.collector) out.push(el("p", "", T("通信の集計が動いていないので、調べられません")));
  else if (!d.problems.length && !d.arp_unanswered?.some(x => x.gateway)) out.push(el("p", "", T("失敗した接続は見つかっていません。つながらないときは、もう一度つないでから「いまの状態を調べる」を押してください")));
  if (d.recovered.length) out.push(el("ul", "fixed", "", ...d.recovered.map(r => el("li", "", T`直りました: ${r.client} → ${target(r)}（${ago(r.seconds_ago)}から）`))));
  const deaf = (d.arp_unanswered ?? []).filter(x => x.gateway);
  const cards = [...deaf.map(x => el("li", "card", "",
    el("b", "", T`${nameOf(x.vmid)} のゲートウェイ ${x.ip} が応答しません`),
    el("p", "seen", T`${nameOf(x.vmid)}（${x.nic}）が ARP で聞いていますが、返事がありません。このままでは、外に何も送れません`),
    ...list(T("残る原因（上から順に確かめてください）"), [T("ゲートウェイの機器が止まっているか、ホストにその IP がない"), T("ゲストに設定したゲートウェイの IP が間違っている"), T("ゲストのつなぎ先のブリッジか VLAN が違う")], "ol"))), ...(d.mtu_mismatches ?? []).map(m => el("li", "card", "",
    el("b", "", T`${nameOf(m.vmid)} の MTU が大きすぎます`),
    el("p", "seen", T`ゲストの中は ${m.guest_mtu}、つなぎ先の ${m.bridge} は ${m.bridge_mtu} です。つながるのに、途中で固まることがあります。ゲストの中の MTU を ${m.bridge_mtu} にしてください`))), ...d.problems.map(card)];
  if (cards.length) out.push(el("ul", "cards", "", ...cards));
  $("diagbody").replaceChildren(...out);
  $("diagstate").textContent = waited && !d.new_attempt_while_waiting ? T("30 秒の間に、新しい接続はありませんでした。つなぎ直しながら、もう一度押してください") : "";
}

async function load(wait = false): Promise<void> {
  const me = ++turn;
  button("diagagain").disabled = button("diagwait").disabled = true;
  $("diagstate").textContent = wait ? T("待っています。いま、もう一度つないでみてください（最大 30 秒）") : T("調べています");
  try {
    const r = await fetch(`/api/diagnose?lang=${lang}${wait ? "&wait=30" : ""}`);
    if (!r.ok) throw new Error();
    const d = await r.json() as Diagnosis;
    if (me !== turn) return;
    show(d, wait);
    await guests(d.problems[0]?.at);
    if (me === turn) await request();
  } catch {
    if (me === turn) $("diagstate").textContent = T("読み込めませんでした。少し待って、もう一度押してください");
  } finally {
    if (me === turn) button("diagagain").disabled = button("diagwait").disabled = false;
  }
}

const input = (id: string) => $(id) as HTMLInputElement, pick = $("fixguest") as HTMLSelectElement;
const fixing = () => (document.querySelector('input[name="askmode"]:checked') as HTMLInputElement).value === "fix";
// 管理画面の開き方。PC から直接届きそうにないゲストは、PVE のホストを通る 1 行を出す
function route(): { url: string; cmd: string; note: string } | null {
  const port = Number(input("fixport").value), c = consoles.find(x => x.vmid === Number(pick.value));
  if (!c || !Number.isInteger(port) || port < 1 || port > 65535) return null;
  const scheme = port === 80 ? "http" : "https", here = location.hostname, local = here === "localhost" || here === "127.0.0.1";
  const cmd = `ssh -t -L 8443:127.0.0.1:18443 root@${local ? T("<PVE の IP>") : here} bridgedeck ${lang === "ja" ? "--lang ja " : ""}tunnel ${c.vmid} ${port}`;
  if (c.direct && !input("fixvia").checked) return { url: `${scheme}://${c.ip}${port === 80 || port === 443 ? "" : `:${port}`}`, cmd: "", note: "" };
  // Bridgedeck を localhost で開いているときは、ログインの Cookie が機器に届かないように、名前を変える
  return { url: `${scheme}://${here === "localhost" ? "127.0.0.1" : "localhost"}:8443`, cmd, note: T("PVE のホストか、同じネットワークにいる CT を通ります。PVE の設定は変えません。終わったら、ターミナルで Ctrl+C を押してください") };
}
async function guests(at?: number): Promise<void> {
  const r = await fetch("/api/consoles");
  if (!r.ok) throw new Error();
  consoles = await r.json() as Console[];
  const ids = [...new Set(consoles.map(c => c.vmid))], keep = picked ? Number(pick.value) : at;
  pick.replaceChildren(...ids.map(id => { const o = el("option", "", nameOf(id)) as HTMLOptionElement; o.value = String(id); o.selected = id === keep; return o; }));
}
// AI に渡す文を、いまの選び方で作り直す
async function request(): Promise<void> {
  const me = ++asked, fix = fixing(), way = fix ? route() : null;
  $("fix").hidden = !fix; ask = ""; button("askcopy").disabled = true; compose(); $("askstate").textContent = "";
  if (fix) {
    $("fixviarow").hidden = !consoles.find(x => x.vmid === Number(pick.value))?.direct;
    $("fixtunnel").hidden = !way?.cmd; $("fixcmd").textContent = hide(way?.cmd ?? ""); $("fixurl").textContent = hide(way?.url ?? "");
    $("fixnote").textContent = way ? hide(way.note) : T("管理画面の場所が分かりません。機器が動いているかと、ポートを確かめてください");
    if (!way) return;
  }
  const q = new URLSearchParams({ text: "ask", lang });
  if (way) { q.set("url", way.url); if (input("fixfree").checked) q.set("free", "1"); }
  try {
    const r = await fetch(`/api/diagnose?${q}`);
    if (!r.ok) throw new Error();
    const text = await r.text();
    if (me !== asked) return;
    ask = text; compose(); button("askcopy").disabled = false;
  } catch { if (me === asked) $("askstate").textContent = T("読み込めませんでした。少し待って、もう一度押してください"); }
}
for (const x of [...document.querySelectorAll('input[name="askmode"]'), $("fixport"), $("fixvia"), $("fixfree")]) x.addEventListener("change", () => void request());
pick.addEventListener("change", () => { picked = true; void request(); });
button("fixcopy").addEventListener("click", async () => {
  try { await navigator.clipboard.writeText($("fixcmd").textContent!); button("fixcopy").textContent = T("コピーしました"); setTimeout(() => { button("fixcopy").textContent = T("1 行をコピー"); }, 2000); }
  catch { getSelection()?.selectAllChildren($("fixcmd")); }
});

const words = $("asktext") as HTMLTextAreaElement, preview = $("askview") as HTMLTextAreaElement;
// 見せたものと同じ文を渡す。デモ用の表示なら、隠したまま渡す
function compose(): string {
  const w = words.value.trim();
  return preview.value = hide(ask && w ? `${T("困っていること:")}\n${w}\n\n${ask}` : ask);
}
words.addEventListener("input", compose);
button("askcopy").addEventListener("click", async () => {
  const text = compose();
  try {
    await navigator.clipboard.writeText(text);
    $("askstate").textContent = T("コピーしました。AI のチャットに貼り付けてください");
  } catch { // 許可されていないブラウザでは、選んだ状態にする
    (preview.closest("details") as HTMLDetailsElement).open = true;
    preview.focus(); preview.select();
    $("askstate").textContent = T("下の文を選びました。Ctrl+C（Mac は ⌘C）でコピーしてください");
  }
});

function open(yes: boolean): void {
  $("diagbox").hidden = !yes; $("askstate").textContent = "";
  if (yes) { $("diagbox").focus(); $("diagbox").scrollTop = 0; void load(); void connections(); } else { turn++; $("diagopen").focus(); }
}
$("diagopen").addEventListener("click", () => open(true));
$("diagclose").addEventListener("click", () => open(false));
$("diagagain").addEventListener("click", () => void load());
$("askgo").addEventListener("click", () => { $("ask").scrollIntoView({ block: "end" }); words.focus({ preventScroll: true }); });
$("diagwait").addEventListener("click", () => void load(true));
document.addEventListener("keydown", e => { if (e.key === "Escape" && !$("diagbox").hidden) open(false); });

interface Conn { id: string; user: string; created: number; used: number }
const day = (t: number) => new Date(t * 1000).toLocaleDateString(locale);
const post = (path: string, body: object) => fetch(path, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });

// Claude のアプリとの接続。自分の分を作れる。キャプチャできる人には、全員の分が出る（判定はサーバー）
async function connections(): Promise<void> {
  $("conn").hidden = !session?.login;
  if ($("conn").hidden) return;
  try {
    const r = await fetch("/api/connections");
    if (!r.ok) throw new Error();
    $("connlist").replaceChildren(...(await r.json() as Conn[]).map(c => {
      const b = el("button", "", T("取り消す")) as HTMLButtonElement; b.type = "button";
      b.addEventListener("click", async () => {
        b.disabled = true;
        try {
          const r = await post("/api/connections/remove", { id: c.id });
          if (r.status !== 507 && !r.ok) throw new Error();
          $("connstate").textContent = r.ok ? T("取り消しました。そのファイルでは、もう見られません") : T("いまは使えなくしましたが、ディスクに保存できていません。Bridgedeck を再起動する前に、ホストの空きを確かめてください");
        } catch { $("connstate").textContent = T("取り消せませんでした"); }
        void connections();
      });
      return el("li", "", "", el("span", "", T`${c.user}・${day(c.created)} に作成・${c.used ? T`最後に使ったのは ${day(c.used)}` : T("まだ使われていません")}`), b);
    }));
  } catch { $("connlist").replaceChildren(); $("connstate").textContent = T("つないだアプリの一覧を読み込めませんでした"); }
}
button("connmake").addEventListener("click", async () => {
  button("connmake").disabled = true; $("connstate").textContent = "";
  try {
    const r = await post("/api/connections", {});
    if (r.status === 409) { $("connstate").textContent = T("1 人 5 個まで作れます。使っていないものを取り消してください"); return; }
    if (!r.ok) throw new Error();
    const a = document.createElement("a");
    a.href = URL.createObjectURL(await r.blob());
    a.download = /filename="([^"]+)"/.exec(r.headers.get("Content-Disposition") ?? "")?.[1] ?? "bridgedeck.mcpb";
    a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 60_000);
    $("connsteps").hidden = false; $("connstate").textContent = T`${a.download} をダウンロードしました`;
    void connections();
  } catch { $("connstate").textContent = T("ファイルを作れませんでした"); } finally { button("connmake").disabled = false; }
});

async function summary(): Promise<void> {
  if (!session || document.hidden) return;
  try {
    const r = await fetch("/api/diagnose?brief=1");
    if (!r.ok) return;
    const d = await r.json() as { collector: boolean; problems: number; gateways: number };
    $("diagsum").textContent = !d.collector ? T("通信の集計が動いていないので、調べられません") : d.gateways ? T`ゲートウェイが応答しないゲストがあります（${d.gateways} 件）` : d.problems ? T`この 10 分に ${d.problems} 件あります` : T("この 10 分には見つかっていません");
    $("diag").classList.toggle("bad", d.problems + d.gateways > 0);
  } catch { /* 次に聞く */ }
}
export function start(name: (vmid: number) => string): void {
  nameOf = name;
  setInterval(() => void summary(), 5000); setTimeout(() => void summary(), 1500);
}
