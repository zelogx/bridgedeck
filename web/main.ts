// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

import { hms, locale, srv, start as startLang, T } from "./i18n";
import { blockButton, BlockStatus, init as initBlock, setCan, setNode, setStatus as setBlocks } from "./block";
import { captureButton, setStatus as setCaptures } from "./capture";
import { hide, learn, learnPeers, on as demoOn, org, start as startDemo } from "./demo";
import { filter, put, state, State } from "./grep";
import { Line, Log, Row, silent } from "./log";
import { size } from "./stats";
import { ai, render as renderAi, start as startAi } from "./ai";
import { AICall } from "./aicalls";
import { start as startDiagnose } from "./diagnose";
import { orgKind, infraName, portName } from "./known";
import { clock, Event as Msg } from "./clock";
import { Found, FoundList, inLan } from "./found";
import { countryName } from "./map";
import { Stop, Stops, whyStopped } from "./stops";
import { BridgeKind, castId, Exit, FlowsDelta, Geo, Guest, GuestCpu, HostLoad, hops, How, IcmpError, Inbound, ListenGuest, InSource, InSources, isExit, Model, Name, Neighbor, Nic, Span, tcpOptions } from "./model";
import { ready, Session, setSession, start as onLogin } from "./session";
import { COLOR, heat, Mode, short, View } from "./view";

const $ = (id: string) => document.getElementById(id)!;
startLang();
const model = new Model();
initBlock(model);
const NET = "net"; // 一覧で、外を回った区間を表す印
let dnsOn = false, collector = false, linked = false, received = false, mismatch = false, storage = ""; // storage: 保存先の様子。low か failed なら知らせる

export function rate(bps: number): string {
  for (const [k, u] of [[1e9, "Gbps"], [1e6, "Mbps"], [1e3, "kbps"]] as [number, string][]) {
    if (bps >= k) { const v = bps / k; return `${v < 10 ? v.toFixed(1) : Math.round(v)} ${u}`; }
  }
  return `${Math.round(bps)} bps`;
}

// 表示する文字列は、すべてテキストとして入れる
function el(tag: string, cls: string, text = ""): HTMLElement {
  const e = document.createElement(tag);
  e.className = cls; e.textContent = text;
  return e;
}

const dnsBox = $("dns") as HTMLInputElement;
function dnsSwitch(): void {
  dnsBox.checked = dnsOn;
  dnsBox.disabled = !linked || !collector;
  $("dnsmark").hidden = !dnsOn;
}
dnsBox.addEventListener("change", async () => {
  dnsBox.disabled = true; // 結果は dns_names.status で届く
  $("dnserr").textContent = "";
  try {
    const r = await fetch("/api/dns-names", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ enabled: dnsBox.checked }) });
    if (!r.ok) throw new Error();
  } catch {
    $("dnserr").textContent = T("切り替えられませんでした。collector が動いているか確かめてください");
    dnsSwitch();
  }
});

let stopped = ""; // 一時停止した時刻
function status(): void {
  dnsSwitch();
  const [text, ok] = mismatch ? [T("データ形式の版が合いません。Bridgedeck を更新してください"), false]
    : !linked ? [T("Bridgedeck につなぎ直しています"), false]
    : !collector ? [T("collector の起動を待っています"), false]
    : clock.paused ? [T`${stopped} で停止中`, true]
    : storage === "failed" ? [T("記録を保存できません"), false]
    : storage ? [T("ディスクの空きがわずかです"), false]
    : [T("受信中"), true];
  $("status").textContent = text as string;
  $("status").title = storage === "failed" ? T("Proxmox VE のホストのディスクに書けません。空きを確かめてください。書けるようになると、1 分ほどで保存し直して、この表示は消えます")
    : storage ? T("Proxmox VE のホストのディスクの空きが 100 MB を切りました。いっぱいになると、記録・キャプチャ・ブロックを保存できません") : "";
  $("status").className = !ok ? "ng" : clock.paused ? "held" : "ok";
}

function name(id: string): string {
  return id === NET ? T("インターネット") : model.nodes.get(id)?.label ?? "";
}

const busy = (id: string) => $(id).matches(":hover, :focus-within") && $(id).childElementCount > 0;
const count = (n: number) => n.toLocaleString(locale);
function ago(unix: number): string {
  const s = Math.max(0, Date.now() / 1000 - unix);
  return s < 60 ? T("たった今") : s < 3600 ? T`${Math.floor(s / 60)} 分前` : s < 86400 ? T`${Math.floor(s / 3600)} 時間前` : T`${Math.floor(s / 86400)} 日前`;
}
function bars(id: string, items: { name: string; note?: string; n: number }[]): void {
  $(id).replaceChildren(...items.map(x => {
    const li = el("li", ""), bar = el("i", ""), left = el("span", "", x.name);
    if (x.note) left.append(el("span", "note", x.note));
    bar.style.width = `${Math.max(2, 100 * x.n / Math.max(1, items[0].n))}%`;
    li.append(left, el("b", "", T`${count(x.n)} 回`), bar);
    return li;
  }));
}

// ブリッジごとの出口。分からないものは、分からないと出す
function exitsPanel(): void {
  const all = model.exits(), l = all.filter(isExit), rest = all.filter(e => !isExit(e));
  $("exits").hidden = !all.length;
  $("demomark").hidden = !demoOn; // 設定を閉じていても、オンのままだと分かるように印を出す
  $("exitsum").textContent = l.length ? T`${count(l.length)} か所` : T("まだ見つかっていません");
  $("exitold").hidden = !l.some(e => e.source === "old");
  if (busy("exitlist")) return; // 選んでコピーしている間は描き直さない
  const item = (e: Exit): HTMLElement => {
    const li = el("li", ""), dl = el("dl", "");
    const add = (k: string, v: string, big = false) => { const d = el("div", big ? "pub" : ""); d.append(el("dt", "", k), el("dd", v ? "" : "dim", v || T("不明"))); dl.append(d); };
    add(T("パブリック IP"), e.public ?? "", true);
    add(T("ゲートウェイ"), e.gateway ?? "");
    if (e.ip) add(T("ホストの IP"), e.ip);
    const h = el("h3", "", e.bridge || T("このホスト"));
    const from = { set: T("起動時に指定"), old: T("最近は確かめられていません") }[e.source ?? ""];
    if (from) h.append(el("span", "note", from));
    li.append(h, dl);
    if (e.line_name) li.append(el("p", "linename", T`回線種別（想定）: ${srv(e.line_name)}`));
    if (e.line_text) li.append(el("p", e.line!.kind === "full" && e.line!.inbound !== "no" ? "" : "linewarn", srv(e.line_text)));
    if (e.line?.ranges?.length && !demoOn) { // ポートの並びからも、回線が分かる
      const d = document.createElement("details"), id = e.bridge;
      d.open = openLines.has(id);
      d.addEventListener("toggle", () => { if (d.open) openLines.add(id); else openLines.delete(id); });
      d.append(el("summary", "", T`使えるポート（${count(e.line.ports)}）`), el("p", "ranges", e.line.ranges.join(T("、"))));
      li.append(d);
    }
    return li;
  };
  const items = l.map(item);
  if (rest.length) { // ゲストがつながっているだけのブリッジ。出口の数には入れない
    const li = el("li", ""), d = document.createElement("details"), ul = el("ul", "");
    d.className = "noexit"; d.open = restOpen; d.addEventListener("toggle", () => { restOpen = d.open; });
    ul.append(...rest.map(item)); d.append(el("summary", "", T`出口が見つからないブリッジ（${count(rest.length)}）`), ul); li.append(d); items.push(li);
  }
  $("exitlist").replaceChildren(...items);
}
let restOpen = false;
const openLines = new Set<string>();

function scansPanel(country: string | null, map: boolean): void {
  const w = model.window(), l = country === null ? w.scans ?? [] : [];
  $("scans").hidden = !l.length;
  if (!l.length || busy("scanlist")) return;
  $("scantitle").textContent = T`ポートスキャンの疑い（${count(w.scan_nets ?? 0)} か所）`;
  $("scanlist").replaceChildren(...l.slice(0, map ? 8 : 4).map(s => {
    const li = el("li", ""), head = el("div", "marks"), nums = el("div", "nums");
    for (const [on, text] of [[s.fast, T("速い")], [s.slow, T("間隔を空ける")], [s.split, T("IP を分ける")]] as [boolean, string][]) if (on) head.append(el("span", "note scanmark", text));
    nums.append(el("span", "svc", T`${count(s.sources)} の IP から ${count(s.kinds)} 種類のポート`), el("span", ""), el("span", "num", ago(s.last)));
    li.title = T`最近のポート: ${s.ports.join(T("、"))}`;
    const on = model.ports.get(`g${s.vmid}`) ?? [], cap = on.length === 1 ? captureButton({ vmid: s.vmid, nic: on[0].nic, peer: s.net, proto: 6, port: 0 }) : null;
    if (cap) li.append(cap);
    const stop = model.blocked(s.net, s.vmid) ? null : blockButton(s.net, s.vmid);
    if (stop) li.append(stop);
    if (model.blocked(s.net, s.vmid)) head.append(el("span", "note stopmark", T("止めています")));
    li.append(el("span", "who", s.net), head, nums, el("div", "geo", [countryName(s.country), orgKind(s.org), org(s.org)].filter(Boolean).join(T("・"))));
    if ((s.known ?? 0) >= 3) li.append(el("div", "geo", T`特徴が分かる ${count(s.known!)} の IP のうち、${count(s.same!)} が同じ特徴${s.tool ? T`（${TOOL[s.tool] ?? s.tool}）` : ""}`));
    return li;
  }));
}

// 待ち受けているポート。ゲストが返した SYN-ACK から分かったものだけ
function listenPanel(sel: string | null): void {
  const l = model.listening(sel), all = l.flatMap(g => g.ports), wan = all.filter(p => p.wan).length, max = sel ? 200 : 10;
  $("lissum").textContent = sel ? T`${name(sel)}: ${count(all.length)} ポート` : T`${count(l.length)} 台、${count(all.length)} ポート`;
  $("liswan").hidden = !wan; $("liswan").textContent = T`外部 ${count(wan)}`;
  $("lisempty").hidden = all.length > 0;
  const shown = l.slice(0, sel ? 1 : 8), rest = l.length - shown.length;
  $("lisrest").hidden = !rest; $("lisrest").textContent = T`ほか ${count(rest)} 台は、丸を選ぶと出ます`;
  if (busy("lislist")) return;
  $("lislist").replaceChildren(...shown.map(g => {
    const li = el("li", ""), id = `g${g.vmid}`, chips = el("div", "ports");
    const ports = [...g.ports].sort((a, b) => Number(!!b.wan) - Number(!!a.wan) || a.port - b.port);
    for (const p of ports.slice(0, max)) {
      const known = portName(String(p.port)), c = el("span", p.wan ? "chip wan" : "chip", known ? `${p.port} ${known}` : String(p.port));
      c.title = [T`CT・VM が SYN-ACK を返した回数: ${count(p.n)}`, T`最後: ${ago(p.last)}`, p.wan ? T`外部の相手に最後に返した: ${ago(p.wan)}` : T("外部の相手には、まだ返していない")].join("\n");
      chips.append(c);
    }
    if (ports.length > max) chips.append(el("span", "more", T`ほか ${count(ports.length - max)}`));
    li.append(el("span", "who", name(id)), el("span", "gname", demoOn ? "" : model.guestName(id)), chips);
    return li;
  }));
}

// 外から始まった接続。詳しい内訳は、地図のときだけ出す
function inboundPanel(country: string | null): void {
  const w = model.window(), map = view.mode === "map", list = w.countries ?? [];
  const mine = country === null ? null : list.find(c => c.code === country);
  const sources = country === null ? w.sources : mine?.sources ?? 0, syn = country === null ? w.syn : mine?.syn ?? 0;
  $("inbound").textContent = T`${count(sources)} 件${w.more ? T("以上") : ""}の相手、${count(syn)} 回`;
  const abroad = list.filter(c => c.code && c.code !== model.home).reduce((t, c) => t + c.syn, 0);
  $("abroad").hidden = !model.located || !model.home || !w.syn || country !== null;
  $("abroad").textContent = T`海外から ${count(abroad)} 回（全体の ${Math.round(100 * abroad / Math.max(1, w.syn))}%）`;
  for (const k of ["day", "week", "all"] as Span[]) $(`span-${k}`).setAttribute("aria-pressed", String(k === model.span));

  scansPanel(country, map);

  const detail = map && country === null && w.syn > 0;
  $("detail").hidden = !detail;
  if (detail) {
    const h = w.hours ?? [], max = Math.max(1, ...h);
    $("hours").hidden = !h.length;
    $("hours").setAttribute("aria-label", T`1 時間ごとの回数。最大 ${count(max)} 回`);
    $("hours").replaceChildren(...h.map((n, i) => {
      const b = el("i", n ? "" : "zero");
      b.style.height = `${n ? Math.max(6, 100 * n / max) : 3}%`;
      b.title = T`${h.length - 1 - i ? T`${h.length - 1 - i} 時間前` : T("この 1 時間")}: ${count(n)} 回`;
      return b;
    }));
    $("hourmax").textContent = h.length ? T`1 時間ごと（最大 ${count(max)} 回）` : "";
    bars("tops", list.slice(0, 5).map(c => ({ name: countryName(c.code), n: c.syn })));
    bars("ports-in", w.ports.slice(0, 10).map(p => ({ name: p.key, note: portName(p.key), n: p.syn })));
    bars("orgs-in", w.orgs.slice(0, 5).map(o => ({ name: demoOn ? T("（運営元）") : short(o.key || T("不明"), 26, true), note: orgKind(o.key), n: o.syn })));
    // 過ぎた時間はポートの上位 100 だけを残すので、期間の種類は「以上」になりうる
    $("kinds").textContent = T`狙われたポート（${count(w.port_kinds)} 種類${model.span !== "all" && w.port_kinds >= 100 ? T("以上") : ""}）`;
    $("pve").textContent = w.pve ? T`Proxmox VE の画面（8006）を狙ったもの: ${count(w.pve)} 回` : T("Proxmox VE の画面（8006）を狙ったものは、まだありません");
    const since = new Date(model.inbound.since * 1000).toLocaleString(locale, { month: "numeric", day: "numeric", hour: "2-digit", minute: "2-digit" });
    $("since").textContent = T`${since} から数えています。${w.truncated ? T("通信が多く、数えきれなかった時間があります。") : ""}目印は、番号や名前からの推定です`;
  }
  sourcesPanel(country, map);
}

// 相手の一覧。並びと国を web に頼んで、最大 50 件を受け取る
let sortBy: "count" | "recent" = "count", shownKey = "", asked = 0, waiting = false, sources: InSources = { total: 0, sources: [] };
const opened = new Set<string>();
function sourcesPanel(country: string | null, map: boolean): void {
  const q = new URLSearchParams({ span: model.span, sort: sortBy });
  if (country !== null) q.set("country", country);
  const key = q.toString(), now = performance.now(), fresh = key !== shownKey;
  // 切り替えたときはすぐに、それ以外は新しい接続が届いていれば 4 秒に 1 回まで
  if (linked && (fresh || !waiting && now - asked > 4000 && model.inbound.since)) {
    shownKey = key; asked = now; waiting = true;
    if (fresh) opened.clear();
    fetch(`/api/inbound?${key}`).then(r => r.ok ? r.json() as Promise<InSources> : Promise.reject()).then(d => {
      if (key !== shownKey) return;
      sources = d; drawSources(country, map, fresh);
    }).catch(() => { if (key === shownKey) shownKey = ""; asked = performance.now(); }).finally(() => { waiting = false; });
  }
  for (const k of ["count", "recent"]) $(`sort-${k}`).setAttribute("aria-pressed", String(k === sortBy));
  $("sourcehead").hidden = !model.window().syn;
}

const TOOL: Record<string, string> = { zmap: "ZMap", masscan: "masscan", mirai: T("Mirai 系"), crafted: T("自作のパケット") };
const TOOL_WHY: Record<string, string> = {
  zmap: T("ZMap と見られます（IP の ID が既定の 54321）"), masscan: T("masscan と見られます（IP の ID が、宛先と SEQ から作った値と一致）"),
  mirai: T("Mirai の系統のマルウェアと見られます（SEQ が宛先の IP と同じ）"), crafted: T("OS ではなく、道具が組み立てたパケットと考えられます（TCP オプションがない）"),
};
function packetInfo(e: InSource): HTMLElement {
  const p = e.packet, box = el("div", "packet");
  if (!p) { box.append(el("p", "", T("この相手の SYN の特徴は、まだ記録していません。次に来たときに記録します。"))); return box; }
  const h = hops(p.ttl), dl = el("dl", "");
  const add = (k: string, v: string) => { const d = el("div", ""); d.append(el("dt", "", k), el("dd", "", v)); dl.append(d); };
  add(T("道具の見当"), (p.tool && TOOL_WHY[p.tool]) || T("目印は見当たりません"));
  add("TTL", T`${p.ttl}（初期値 ${h.start} なら、途中のルーターは約 ${h.n} 台）`);
  add(T("ウィンドウサイズ"), count(p.win));
  add(T("TCP オプション"), tcpOptions(p.opts).join(T("、")) || T("なし"));
  add("IP", [T`長さ ${p.len}`, ...p.v6 ? [] : [`ID ${p.id}`, p.df ? T("分割禁止") : T("分割可")], ...p.tos ? [`TOS ${p.tos}`] : []].join(T("、")));
  add(T("ポート"), `${p.sport} → ${p.dport}`);
  add(T("記録した時刻"), new Date(p.at * 1000).toLocaleString(locale));
  box.append(dl);
  return box;
}

function drawSources(country: string | null, map: boolean, force = false): void {
  const all = sources.sources, l = all.slice(0, map ? country === null ? 10 : 50 : 5);
  $("recent").textContent = T`相手の一覧（${count(sources.total)} 件のうち ${l.length} 件）`;
  $("sortnote").hidden = sortBy !== "count" || model.span === "all";
  if (!force && busy("inlist")) return;
  $("inlist").replaceChildren(...l.map(e => {
    const li = el("li", ""), n = model.nameOf(e.ip), who = el("button", "who open", short(n, 30)) as HTMLButtonElement, nums = el("div", "nums");
    who.type = "button"; who.style.color = COLOR.wan;
    who.title = n === e.ip ? e.ip : `${n}\n${e.ip}`;
    who.setAttribute("aria-expanded", String(opened.has(e.ip)));
    let info = opened.has(e.ip) ? packetInfo(e) : null;
    who.addEventListener("click", () => {
      if (info) { info.remove(); info = null; opened.delete(e.ip); } else { info = packetInfo(e); li.append(info); opened.add(e.ip); }
      who.setAttribute("aria-expanded", String(!!info));
    });
    const ports = e.ports.slice(0, 3).map(p => portName(String(p)) ? `${p} ${portName(String(p))}` : String(p)).join(T("、"));
    const svc = el("span", "svc", `→ ${ports}${e.ports.length > 3 ? T(" ほか") : ""}`), top = sortBy === "count";
    nums.append(svc, el("span", ""), el("span", "num", top ? T`${count(e.syn)} 回` : ago(e.last)));
    const on = model.ports.get(`g${e.vmid}`) ?? [], cap = on.length === 1 ? captureButton({ vmid: e.vmid, nic: on[0].nic, peer: e.ip, proto: 6, port: 0 }) : null;
    if (cap) li.append(cap);
    const marks = el("div", "marks"), stopped = model.blocked(e.ip, e.vmid), stop = stopped ? null : blockButton(e.ip, e.vmid);
    if (stop) li.append(stop);
    if (stopped) marks.append(el("span", "note stopmark", T("止めています")));
    if (e.scan) marks.append(el("span", "note scanmark", T("スキャン")));
    if (e.packet?.tool) marks.append(el("span", "note scanmark", TOOL[e.packet.tool] ?? e.packet.tool));
    li.append(who, nums, el("div", "geo", [country === null ? countryName(e.country) : "", top ? ago(e.last) : T`${count(e.syn)} 回`, `${name(`g${e.vmid}`) || e.vmid}: ${reply(e)[0]}`, org(e.org)].filter(Boolean).join(T("・"))));
    (li.lastElementChild as HTMLElement).title = `${reply(e)[0]}: ${reply(e)[1]}`;
    if (marks.childElementCount) li.append(marks);
    if (info) li.append(info);
    return li;
  }));
}

// 通り抜けの確かさ。確かなものには何も付けない
const NOTE: Record<How, string> = { same: "", conn: "NAT", guess: T("NAT・推定"), none: T("確認中") };

// いま見えている通信。並ぶ丸の左端から右端へが lr。ゲストを左に置く
function allRows(now: number): Row[] {
  const rows: Row[] = [];
  const row = (ids: string[], name: string, ab: number, ba: number, seen: number, how?: How, lost?: boolean, fresh = 0, init = "") => {
    const flip = model.nodes.get(ids[0])?.kind !== "guest" && model.nodes.get(ids[ids.length - 1])?.kind === "guest";
    rows.push(flip ? { ids: ids.reverse(), name, lr: ba, rl: ab, seen, how, lost, fresh, init } : { ids, name, lr: ab, rl: ba, seen, how, lost, fresh, init });
  };
  for (const e of model.edges.values()) for (const s of e.services.values()) row([e.a, e.b], s.name, s.ab, s.ba, s.seen, undefined, model.halted(s, now), s.fresh, s.init);
  for (const p of model.paths.values()) row([p.a, p.via, p.b], p.name, p.ab, p.ba, p.seen, p.how, model.lost(p), p.fresh, p.init);
  for (const l of model.loops.values()) rows.push({ ids: [l.a, NET, l.b], also: [l.x, l.y], name: l.name, lr: l.ab, rl: l.ba, seen: l.seen, how: "same", lost: model.lost(l) });
  return rows;
}

const stops = new Stops(async q => { const r = await fetch(`/api/stopped?${q}`); if (!r.ok) throw new Error(); return await r.json() as Stop; });
const whyLine = (l: Line): string => whyStopped(name(l.ids[0]), name(l.ids[1]), stops.get(model.edges.get([l.ids[0], l.ids[1]].sort().join("|"))?.asks?.get(l.ids[0]), clock.now()));
const log = new Log();
// 記録。新しい行を上に足して流す。下へさかのぼって読んでいる間と、マウスを乗せている間は、流れを止める
const box = $("log"), drawn = new Map<number, { sig: string; li: HTMLElement }>();
let follow = true, jump = false, top = 0, read = 0, latest = 0; // top は、最後に描いたときの位置。 read は、流れが止まる前に見えていた一番新しい行の番号
// 記録の欄に並べる 1 行。通信と検出で共通。文字は、表示か絞り込みに使うときだけ作る。全部の行を毎回作ると、記録がたまるほど画面が重くなる
interface Entry { n: number; svc: string; words: () => string[]; sig: () => string; make: () => HTMLElement }
const lasted = (ms: number) => ms < 60_000 ? T`${Math.max(1, Math.round(ms / 1000))} 秒` : ms < 3_600_000 ? T`${Math.floor(ms / 60_000)} 分` : T`${(ms / 3_600_000).toFixed(1)} 時間`;
const labelIn = (l: Line, i: number) => l.ids[i] === NET ? name(NET) : model.nodes.get(l.ids[i])?.label ?? (l.ids[i].startsWith("p") ? model.nameOf(l.ids[i].slice(1)) : l.labels[i]);
const serviceIn = (l: Line) => l.name.replace(" ", "/");
function logLine(l: Line, labels: string[]): HTMLElement {
  const end = labels.length - 1, li = el("li", l.lost || silent(l) ? "odd" : "");
  const who = (i: number) => { const e = el("span", l.kinds[i] === "guest" ? "who mine" : "who", labels[i]); e.style.color = COLOR[(l.kinds[i] || "rest") as keyof typeof COLOR]; e.dataset.word = labels[i]; return e; };
  const svc = el("span", "svc", serviceIn(l)); svc.dataset.word = serviceIn(l);
  li.append(el("time", "", hms(l.wall)), who(0), el("span", "to", end > 1 ? "»" : "→"), who(end), svc);
  if (l.count > 1) li.append(el("span", "times", `×${l.count}`));
  const notes = [labels.join(" › "), [l.name, infraName(l.name), l.how && NOTE[l.how]].filter(Boolean).join(T("、")), T`→ ${size(Math.round(l.go))}　← ${size(Math.round(l.back))}`, l.live ? "" : lasted(l.active)];
  if (l.lost) notes.push(l.ids[1] === NET ? T("インターネットに出たあと、戻ってくるのが見えません。回線、ルーターの転送、FW のどこかで止まっている可能性があります")
    : l.ids.length === 2 ? whyLine(l)
    : T`${name(l.ids[1])} に入ったあと、出ていくのが見えません。FW や経路の設定で止まっている可能性があります`);
  if (silent(l)) notes.push(T("片方の向きのパケットしか見えていません。返信がないか、返りが別の道を通っている可能性があります"));
  if (l.live) for (const c of model.casts.values()) if (l.ids.includes(castId(c.bridge)) && l.ids.includes(c.from)) {
    notes.push(T`届く範囲の目安: ${c.bridge} の ${model.reach(c.from, c.bridge).map(name).join(T("・")) || T("ほかのゲストはなし")}`);
  }
  li.title = [...notes, l.zero, ...l.why].filter(Boolean).join("\n");
  return li;
}
// 人が動かしたかを、描く直前に見る。scroll の知らせは、描き直しより遅れて届くことがある
const moved = () => { if (box.scrollTop !== top) follow = atTop(); };
// 絞り込み。デモ用の表示のときは、隠した後の文字で比べる
const SHOW = 500, CHIPS = 16, grep = $("grep") as HTMLInputElement;
let chipped = "";
const entryOf = (l: Line): Entry => {
  const labels = () => l.ids.map((_, i) => labelIn(l, i));
  return { n: l.n, svc: serviceIn(l), words: () => wordsOf(l), sig: () => [labels().join(), l.live, l.go, l.back, l.lost, l.how, l.zero, l.why.join()].join("|"), make: () => logLine(l, labels()) };
};
const wordsOf = (l: Line): string[] => l.ids.flatMap((id, i) => {
  const n = model.nodes.get(id);
  return [labelIn(l, i), n?.ip, n?.sub, id.startsWith("p") ? id.slice(1) : "", id.startsWith("g") ? model.guestName(id) : ""];
}).concat(infraName(l.name), /^(TCP|UDP) /.test(l.name) ? portName(l.name.slice(4)) : "").filter((w): w is string => !!w).map(hide);
function grepped(lines: Entry[]): Entry[] {
  if (demoOn && hide(grep.value) !== grep.value) grep.value = hide(grep.value); // 入力欄の文字は、ほかの場所のようには隠れない
  const count = new Map<string, number>(); // 出てきた順のまま並べる。多い順だと、ボタンが動き続ける
  for (const l of lines) count.set(l.svc, (count.get(l.svc) ?? 0) + 1);
  const least = [...count.values()].sort((a, b) => b - a)[CHIPS - 1] ?? 0, q = grep.value;
  let room = CHIPS;
  const shown = [...count].filter(([s, n]) => state(q, hide(s)) || n >= least && room-- > 0).map(([s]) => s);
  const sig = JSON.stringify([q, shown]);
  if (sig !== chipped && (!$("chips").matches(":hover") || !chipped.startsWith(JSON.stringify([q]).slice(0, -1)))) {
    chipped = sig;
    const had = (document.activeElement as HTMLElement | null)?.closest<HTMLElement>("#chips button")?.dataset.word;
    $("chips").replaceChildren(...shown.map(s => {
      const now = state(q, hide(s)), b = el("button", `chip ${now}`, now === "hide" ? `−${s}` : s) as HTMLButtonElement;
      b.type = "button"; b.dataset.word = s; b.setAttribute("aria-pressed", String(now !== ""));
      b.title = now === "only" ? T("これだけを表示しています。押すと、隠す側に変えます") : now === "hide" ? T("隠しています。押すと、元に戻します") : T("押すと、これだけを表示します");
      return b;
    }));
    if (had) [...$("chips").children].find((b): b is HTMLElement => (b as HTMLElement).dataset.word === had)?.focus();
  }
  $("grepclear").hidden = !q;
  if (!q.trim()) { $("logcount").textContent = ""; return lines.slice(-SHOW); }
  const ok = filter(q, [...count.keys()].map(hide)), out = lines.filter(l => ok(hide(l.svc), l.words()));
  $("logcount").textContent = T`${lines.length.toLocaleString(locale)} 行のうち ${out.length.toLocaleString(locale)} 行`;
  return out.slice(-SHOW);
}
// 絞り込みを変えたら、一番上から見せる
function regrep(q?: string): void { if (q !== undefined) grep.value = q; jump = true; panel(); }
const word = (e: Event) => (e.target as HTMLElement).closest<HTMLElement>("[data-word]")?.dataset.word;
grep.addEventListener("input", () => regrep());
grep.addEventListener("keydown", e => { if (e.key === "Escape" && !e.isComposing) regrep(""); });
$("grepclear").addEventListener("click", () => { regrep(""); grep.focus(); });
$("chips").addEventListener("click", e => {
  const w = word(e), next: Record<State, State> = { "": "only", only: "hide", hide: "" };
  if (w) regrep(put(grep.value, hide(w), next[state(grep.value, hide(w))]));
});
// 行の相手やポートを押すと、それで絞る。もう一度押すと外す。Alt を押しながらなら隠す
box.addEventListener("click", e => {
  const w = word(e);
  if (!w || getSelection()?.toString()) return; // 文字を選んでいるだけのときは、絞らない
  const to: State = e.altKey ? "hide" : "only";
  regrep(put(grep.value, hide(w), state(grep.value, hide(w)) === to ? "" : to));
});

// 検出。中身はサーバーから届く
const found = new FoundList();
let tab: "log" | "found" = "log", seenId = 0;
const newestIn = () => tab === "found" ? found.newest() : log.lines[log.lines.length - 1]?.n ?? 0;
const FOUND: Record<string, string> = { zero_window: "ZeroWindow", failed: T("通信途絶"), refused: T("接続拒否"), recovered: T("復旧"), gateway: T("GW 無応答"), port_scan: T("ポートスキャン"), zmap: "ZMap", masscan: "masscan", mirai: T("Mirai 系") };
const LOOK: Record<string, string> = { zero_window: "zero", failed: "bad", refused: "bad", gateway: "bad", recovered: "good" }; // ほかはスキャン
const foundIds = (f: Found): string[] => {
  const id = (ip: string) => { const v = model.owner(ip); return v === undefined ? `p${ip}` : `g${v}`; };
  return [f.src ? id(f.src) : `g${f.vmid}`, f.dst ? id(f.dst) : `g${f.vmid}`];
};
function whyFound(f: Found): string {
  const at = f.at ? name(`g${f.at}`) || String(f.at) : "", dst = f.dst ? model.labelOf(f.dst) : "";
  if (TOOL_WHY[f.kind]) return TOOL_WHY[f.kind];
  if (f.kind === "zero_window") return T("左の側の受信バッファーに空きがなく、右の側に送るのを止めるよう伝えました");
  if (f.kind === "refused") return T("RST で断られました。そのポートで待ち受けていないか、拒否する設定です");
  if (f.kind === "recovered") return T("つながらなかった相手に、つながるようになりました");
  if (f.kind === "gateway") return T`${f.nic ?? ""} が ARP で聞いていますが、ゲートウェイから返事がありません`;
  if (f.kind === "port_scan") return T`同じまとまりから、${f.ports ?? 0} 種類のポートが試されています`;
  switch (f.why) {
    case "no_reply": return T`${at} まで届きましたが、返事がありません`;
    case "left_no_reply": return T`${at} から出ていきましたが、返事がありません`;
    case "not_delivered": return T`${at} から出ましたが、${dst} に届いていません`;
    case "reply_stop": case "reply_lost": return T`返事が、${at} のあたりで止まっています`;
    default: return at ? T`${at} に入ったあと、その先に進んでいません` : T("返事がありません");
  }
}
function foundEntry(f: Found): Entry {
  const ids = foundIds(f), kind = FOUND[f.kind] ?? f.kind, port = f.port ? `TCP/${f.port}` : "";
  const labelsOf = () => ids.map(id => id[0] === "g" ? model.nodes.get(id)?.label ?? id.slice(1) : id.includes("/") ? id.slice(1) : model.nameOf(id.slice(1)));
  const isToday = () => new Date(f.first * 1000).toDateString() === new Date().toDateString();
  return {
    n: f.id, svc: kind,
    words: () => [...labelsOf(), f.src, f.dst, port, port && portName(String(f.port)), org(f.org), f.country && countryName(f.country), ...ids.map(id => id[0] === "g" ? model.guestName(id) : "")].filter((w): w is string => !!w).map(hide),
    sig: () => [labelsOf().join(), f.count, f.last, f.ports, f.why, isToday()].join("|"),
    make: () => {
      const labels = labelsOf(), svc = f.kind === "port_scan" ? T`${f.ports ?? 0} ポート` : port, when = new Date(f.first * 1000), time = hms(f.first * 1000), day = `${when.getMonth() + 1}/${when.getDate()}`;
      const li = el("li", ""), tag = el("span", `found ${LOOK[f.kind] ?? "scan"}`, kind); tag.dataset.word = kind;
      const who = (i: number) => { const g = ids[i][0] === "g", e = el("span", g ? "who mine" : "who", labels[i]); e.style.color = COLOR[g ? "guest" : inLan(ids[i].slice(1)) ? "lan" : "wan"]; e.dataset.word = labels[i]; return e; };
      li.append(el("time", "", isToday() ? time : `${day} ${time}`), tag, who(0), el("span", "to", "→"), who(1));
      const s = el("span", "svc", svc); if (port) s.dataset.word = port;
      li.append(s); if (f.count > 1) li.append(el("span", "times", `×${count(f.count)}`));
      const till = new Date(f.last * 1000).toLocaleString(locale, { hour12: false });
      li.title = [labels.join(" → "), whyFound(f), [f.country && countryName(f.country), org(f.org)].filter(Boolean).join(T("、")), f.last > f.first ? T`${count(f.count)} 回、最後は ${till}` : ""].filter(Boolean).join("\n");
      return li;
    },
  };
}
const queries = { log: "", found: "" };
function setTab(t: typeof tab, save = true): void {
  if (t !== tab) { queries[tab] = grep.value; grep.value = queries[t]; }
  tab = t; drawn.clear(); box.replaceChildren(); chipped = ""; latest = newestIn();
  grep.placeholder = t === "found" ? T("絞り込み（例: masscan -TCP/23）") : T("絞り込み（例: 192.168 -UDP/53）");
  for (const k of ["log", "found"]) $(`tab-${k}`).setAttribute("aria-pressed", String(k === t));
  if (save) { try { localStorage.setItem("bridgedeck.tab", t); } catch { /* 保存できなくても動く */ } regrep(); }
}
function foundBadge(): void {
  if (tab === "found" && found.newest() !== seenId && found.list.length) {
    seenId = found.newest();
    try { localStorage.setItem("bridgedeck.seen", String(seenId)); } catch { /* 保存できなくても動く */ }
  }
  const n = tab === "found" ? 0 : found.unseen(seenId);
  $("foundnew").hidden = !n; $("foundnew").textContent = n > 99 ? "99+" : String(n);
}
for (const k of ["log", "found"] as const) $(`tab-${k}`).addEventListener("click", () => setTab(k));

const atTop = () => box.scrollTop < 24;
function logPanel(lines: Entry[]): void {
  moved();
  if (jump) follow = true;
  const newest = lines[lines.length - 1]?.n ?? 0, going = jump || follow && !box.matches(":hover");
  jump = false;
  const keep = new Set<number>(), items = [...lines].reverse().map(l => {
    keep.add(l.n);
    const sig = l.sig(), old = drawn.get(l.n);
    if (old?.sig === sig) return old.li;
    const li = l.make();
    if (l.n > latest) li.classList.add("new"); // 絞り込みを変えて出し直した行は、光らせない
    if (old) { old.li.className = li.className; old.li.title = li.title; old.li.replaceChildren(...li.childNodes); old.sig = sig; return old.li; }
    drawn.set(l.n, { sig, li });
    return li;
  });
  latest = newestIn();
  for (const n of drawn.keys()) if (!keep.has(n)) drawn.delete(n);
  const shown = new Set<Element>(items);
  // 止めている間は、いま見えている一番上の行を、同じ高さに保つ
  const edge = box.getBoundingClientRect().top, hold = going ? undefined : [...box.children].find(c => shown.has(c) && c.getBoundingClientRect().bottom > edge), at = hold?.getBoundingClientRect().top ?? 0;
  for (const c of [...box.children]) if (!shown.has(c)) c.remove();
  items.forEach((li, i) => { if (box.children[i] !== li) box.insertBefore(li, box.children[i] ?? null); });
  if (going) { box.scrollTop = 0; read = newest; } else if (hold) box.scrollTop += hold.getBoundingClientRect().top - at;
  top = box.scrollTop;
  const fresh = lines.filter(l => l.n > read).length;
  $("lognew").hidden = going || !fresh;
  $("lognew").textContent = T`▲ 新しい ${fresh} 件`;
}
box.addEventListener("mouseleave", () => panel());
$("lognew").addEventListener("click", () => regrep());

// 届いたものによる描き直しは、短い間の分を 1 回にまとめる。人の操作では、すぐに panel() を呼ぶ
let soon = 0;
function panelSoon(): void { soon ||= window.setTimeout(panel, 200); }
function panel(): void {
  clearTimeout(soon); soon = 0;
  const guests = [...model.nodes.values()].filter(n => n.kind === "guest");
  $("peers").textContent = String(model.nodes.size - guests.length);
  $("others").textContent = rate(model.others) + (model.truncated ? T("（件数の上限あり）") : "");

  const h = model.host(clock.now());
  const whole = (t: string) => t.replace(/ /g, "\u00a0"); // 「メモリ」と「0%」の間で折り返さない
  $("hostrow").hidden = $("waitrow").hidden = !h;
  if (h) {
    const pc = (n: number) => `${Math.round(n)}%`, max = Math.max(h.wait_cpu, h.wait_io, h.wait_mem);
    $("hostname").textContent = T`ホスト（${h.cpus} コア）`;
    $("hostload").textContent = [`CPU ${pc(100 * h.used / h.cpus)}`, h.mem_total ? T`メモリ ${pc(100 * h.mem_used / h.mem_total)}` : ""].filter(Boolean).map(whole).join(T("、"));
    $("hostwait").textContent = [`CPU ${pc(h.wait_cpu)}`, T`ディスク ${pc(h.wait_io)}`, T`メモリ ${pc(h.wait_mem)}`].map(whole).join(T("、"));
    $("waitrow").title = T("直近 10 秒のうち、CPU・ディスク・メモリを待たされた処理があった時間の割合です。中の VM・CT の待ちも入ります");
    $("hostwait").style.color = max > 5 ? heat(max) : "";
  }

  const seats = view.places(), at = Math.min(view.place, seats - 1) + 1;
  $("place").hidden = view.mode !== "deck" || seats < 2;
  $("place").textContent = `⇄ NIC ${at}/${seats}`;
  $("place").title = T`NIC が 2 枚以上ある VM・CT を、${at} 番目の NIC のブリッジに置いています。押すと、${at % seats + 1} 番目の側に移します`;
  const country = view.selected?.startsWith("c") && view.mode === "map" ? view.selected.slice(1) : null;
  inboundPanel(country);
  exitsPanel();
  listenPanel(view.selected?.startsWith("g") && view.mode !== "map" ? view.selected : null);
  const sel = view.selected && model.nodes.has(view.selected) ? view.selected : null;
  if (tab === "found") $("scope").textContent = country !== null ? T`${countryName(country)} の検出` : sel ? T`${[name(sel), demoOn ? "" : model.guestName(sel)].filter(Boolean).join(" ")} の検出` : T("すべての検出");
  else $("scope").textContent = country !== null ? T`${countryName(country)} との通信` : sel ? T`${[name(sel), demoOn ? "" : model.guestName(sel)].filter(Boolean).join(" ")} の通信` : T("すべての通信");
  $("clear").hidden = !sel && country === null;

  // 一番上の通信量は、選んだものに合わせる
  const map = view.mode === "map", node = sel ? model.nodes.get(sel)! : null, guest = node?.kind === "guest";
  const both = map ? model.internet(country) : node && !guest ? model.amount(node.id) : null;
  const whose = map ? country !== null ? countryName(country) : T("インターネット") : node?.label ?? "";
  const gap = /[!-~]$/.test(whose) ? " " : "";
  $("totalname").textContent = both ? T`${short(whose, 22)}${gap}から` : guest ? T`${whose} の通信量（NIC ごと）` : T("通信量（全体）");
  $("total").textContent = guest ? "" : rate(both ? both.from : model.total());
  $("toname").textContent = both ? T`${short(whose, 22)}${gap}へ` : "";
  $("to").textContent = both ? rate(both.to) : "";
  $("torow").hidden = !both;
  $("allrow").hidden = !both && !guest;
  $("all").textContent = rate(model.total());

  const ports = sel ? model.ports.get(sel) ?? [] : [];
  if (!busy("ports")) $("ports").replaceChildren(...ports.map(p => {
    const li = el("li", ""), head = el("div", "port"), nums = el("div", "nums");
    head.append(el("b", "", p.nic), el("span", "sep", "→"), el("b", "", p.bridge || T("不明")));
    if (p.firewall) head.append(el("span", "note", T("PVE の FW")));
    nums.append(el("span", "svc", p.name), el("span", "num", T`送 ${rate(p.out)}`), el("span", "num", T`受 ${rate(p.in)}`));
    const cap = captureButton({ vmid: p.vmid, nic: p.nic, peer: "", proto: 0, port: 0 });
    if (cap) head.append(cap);
    const ips = model.ipsOf(p.vmid, p.nic), addr = el("div", ips.length ? "ips" : "ips none", ips.join("\n") || T("IP はまだ分かりません")); // 1 行に 1 つ
    if (!ips.length) addr.title = T("このゲストが通信すると分かります。動いている CT と、QEMU ゲストエージェントが有効な VM は、PVE からも読みます");
    li.append(head, addr, nums);
    const kind = model.kindOf(p.bridge ?? "").join(T("・")); if (kind) li.append(el("div", "geo", kind));
    return li;
  }));

  const inside = (id: string) => id.startsWith("p") && (model.geo.get(id.slice(1))?.country ?? "") === country;
  const match = (ids: string[], also: string[], from = "") => country !== null ? ids.some(inside) || from === country : !sel || ids.includes(sel) || also.includes(sel);
  const scoped = tab === "found" ? found.list.filter(f => match(foundIds(f), [], f.country)).map(foundEntry) : log.lines.filter(l => match(l.ids, l.also)).map(entryOf), lines = grepped(scoped);
  logPanel(lines);
  foundBadge();
  const empty = $("empty");
  empty.hidden = scoped.length > 0;
  empty.textContent = !received ? T("最初のデータを待っています") : tab === "found" ? T("まだ何も見つかっていません") : guests.length === 0 ? T("取り付けているゲストがありません") : T("いまは通信がありません");
}

// ゲストが返したパケットを、その名前で出す。意味は、行に重ねると出る
const reply = (e: { answered: number; reset?: number }): [string, string] =>
  e.answered ? ["SYN-ACK", T("接続を受け入れた")] : e.reset ? ["RST", T("接続を断った")]
    : [T("返信なし（DROP など）"), T("何も返していない。ファイアウォールが捨てた（DROP）か、ゲストが止まっている")];

// 出口はほとんど変わらないので、最初は閉じておく。開閉はブラウザが覚える
const exitBox = $("exitbox") as HTMLDetailsElement;
try { exitBox.open = localStorage.getItem("bridgedeck.exits") === "open"; } catch { /* 閉じたまま */ }
exitBox.addEventListener("toggle", () => { try { localStorage.setItem("bridgedeck.exits", exitBox.open ? "open" : "closed"); } catch { /* 保存できなくても動く */ } });

const lisBox = $("lisbox") as HTMLDetailsElement;
try { lisBox.open = localStorage.getItem("bridgedeck.listening") === "open"; } catch { /* 閉じたまま */ }
lisBox.addEventListener("toggle", () => { try { localStorage.setItem("bridgedeck.listening", lisBox.open ? "open" : "closed"); } catch { /* 保存できなくても動く */ } });

function openSettings(open: boolean, focus = true): void {
  $("settings").hidden = !open;
  $("setbtn").setAttribute("aria-expanded", String(open));
  if (focus) $(open ? "settings" : "setbtn").focus();
}
$("setbtn").addEventListener("click", () => openSettings($("settings").hidden));
$("setclose").addEventListener("click", () => openSettings(false));
document.addEventListener("keydown", e => { if (e.key === "Escape" && !$("settings").hidden) openSettings(false); });
document.addEventListener("pointerdown", e => { // 外を押したら閉じる
  if (!$("settings").hidden && !(e.target as Element).closest("#settings, #setbtn")) openSettings(false, false);
});

startDemo($("stage") as HTMLCanvasElement, $("demo") as HTMLInputElement, () => {
  $("inlist").replaceChildren(); shownKey = ""; // 聞き直して、出し直す
  drawn.clear(); box.replaceChildren(); panel();
});
const view = new View($("stage") as HTMLCanvasElement, model, panel); // 図を触っているので、一覧は必ず描き直される
// 2 列目（通信量と記録）の幅。境目をドラッグするか、矢印キーで変える。ダブルクリックで元に戻す
const split = $("split"), widthNow = () => Math.round($("mid").getBoundingClientRect().width);
function setWidth(px: number | null, save = true): void {
  const s = document.body.style;
  if (px === null) s.removeProperty("--mid"); else s.setProperty("--mid", `${Math.round(px)}px`);
  if (px !== null) s.setProperty("--mid", `${widthNow()}px`); // 画面に入る幅に丸めた後の値を使う
  split.setAttribute("aria-valuenow", String(widthNow()));
  if (save) try { if (px === null) localStorage.removeItem("bridgedeck.width"); else localStorage.setItem("bridgedeck.width", String(widthNow())); } catch { /* 保存できなくても動く */ }
}
split.addEventListener("pointerdown", e => {
  if (e.button) return;
  e.preventDefault(); split.focus(); split.setPointerCapture(e.pointerId);
  const from = e.clientX, was = widthNow(), move = (m: PointerEvent) => setWidth(was + from - m.clientX, false);
  const done = () => { split.removeEventListener("pointermove", move); if (widthNow() !== was) setWidth(widthNow()); };
  split.addEventListener("pointermove", move); split.addEventListener("lostpointercapture", done, { once: true });
});
split.addEventListener("dblclick", () => setWidth(null));
split.addEventListener("keydown", e => { const d = { ArrowLeft: 20, ArrowRight: -20 }[e.key]; if (d) { e.preventDefault(); setWidth(widthNow() + d); } });
let width = 0;
try { width = Number(localStorage.getItem("bridgedeck.width")); } catch { /* 初期値を使う */ }
if (width >= 300) setWidth(width, false); else split.setAttribute("aria-valuenow", String(widthNow()));

function setMode(m: Mode): void {
  if ((view.mode === "map") !== (m === "map")) view.selected = null; // 丸と国は別物なので、選択は持ち越さない
  view.mode = m;
  for (const k of ["float", "deck", "map"] as Mode[]) $(`mode-${k}`).setAttribute("aria-pressed", String(k === m));
  panel();
  $("legend").hidden = m === "map"; $("maplegend").hidden = m !== "map";
}
for (const k of ["float", "deck", "map"] as Mode[]) $(`mode-${k}`).addEventListener("click", () => {
  setMode(k);
  try { localStorage.setItem("bridgedeck.view", k); } catch { /* 保存できなくても動く */ } // 自分で選んだときだけ覚える
});
$("place").addEventListener("click", () => {
  view.place = (Math.min(view.place, view.places() - 1) + 1) % view.places(); panel();
  try { localStorage.setItem("bridgedeck.place", String(view.place)); } catch { /* 保存できなくても動く */ }
});
try { view.place = Math.max(0, Math.min(31, Math.trunc(Number(localStorage.getItem("bridgedeck.place"))) || 0)); } catch { /* 1 番目の側 */ }

// 一時停止。通信の情報を、押した瞬間のまま固定する。図の粒と丸は動き続ける
$("pause").addEventListener("click", () => {
  if (clock.paused) { clock.resume(take); learn(model.mine()); }
  else { stopped = hms(Date.now()); clock.pause(); }
  $("pause").setAttribute("aria-pressed", String(clock.paused));
  $("pause").setAttribute("aria-label", clock.paused ? T("再開") : T("一時停止"));
  $("pause").title = clock.paused ? T("再開します。止めている間の通信も、記録に入ります（直近の約 10 分）") : T("いまの通信のまま、表示を固定します。止めている間も、裏で受信を続けます");
  document.body.classList.toggle("held", clock.paused);
  status(); panel();
});
$("pause").title = T("いまの通信のまま、表示を固定します。止めている間も、裏で受信を続けます");

try { seenId = Math.max(0, Number(localStorage.getItem("bridgedeck.seen")) || 0); if (localStorage.getItem("bridgedeck.tab") === "found") setTab("found", false); } catch { /* 初期値を使う */ }

let saved: string | null = null;
try { const old = localStorage.getItem("bridgedeck.mode"); saved = localStorage.getItem("bridgedeck.view") ?? (old === "float" ? null : old); /* 0.2 までは、開いただけで float と覚えていた */ if (localStorage.getItem("bridgedeck.sort") === "recent") sortBy = "recent"; } catch { /* 初期値を使う */ }
setMode(saved === "float" || saved === "map" ? saved : "deck");
for (const k of ["day", "week", "all"] as Span[]) $(`span-${k}`).addEventListener("click", () => { model.span = k; panel(); });
for (const k of ["count", "recent"] as const) $(`sort-${k}`).addEventListener("click", () => {
  sortBy = k; panel();
  try { localStorage.setItem("bridgedeck.sort", k); } catch { /* 保存できなくても動く */ }
});
$("clear").addEventListener("click", () => { view.selected = null; panel(); });

// 止めている間も、すぐに受け取るもの。操作の結果と、つながりの状態
const LIVE = new Set(["session.status", "hub.status", "dns_names.status", "capture.status", "block.status"]);
function take(e: Msg, now: number): void {
  if (e.node) { $("node").textContent = e.node; setNode(e.node); }
  if (e.type === "hub.status") {
    const s = e.data as { collector: boolean; version?: string; storage?: string };
    collector = s.collector; storage = s.storage ?? ""; $("version").textContent = s.version ? `Bridgedeck ${s.version}` : "Bridgedeck";
    // 公開版は v0.2.0、試作の版（0.3.0~git…）は v0.3.0-dev。重ねると全体が出る
    const [num, dev] = (s.version ?? "").split("~"); $("ver").textContent = /^\d/.test(num) ? `v${num}${dev ? "-dev" : ""}` : num; $("ver").title = s.version ?? "";
    if (!collector) { dnsOn = false; model.forgetDns(); }
  }
  if (e.type === "dns_names.status") {
    dnsOn = (e.data as { enabled: boolean }).enabled;
    if (!dnsOn) model.forgetDns();
  }
  if (e.type === "nics.snapshot") model.setNics((e.data as { nics: Nic[] }).nics, now);
  if (e.type === "guests.snapshot") { const l = (e.data as { guests: Guest[] }).guests; learn({ ips: [], names: [], nets: [], guests: l }); model.setGuests(l); }
  if (e.type === "listening.snapshot") model.setListening((e.data as { guests: ListenGuest[] }).guests);
  if (e.type === "host.load") model.setHost(e.data as HostLoad, now);
  if (e.type === "guests.cpu") model.setCpu((e.data as { cpu: GuestCpu[] }).cpu, now);
  if (e.type === "session.status") { learn({ ips: [], names: [(e.data as Session).user], nets: [] }); setSession(e.data as Session); setCan((e.data as Session).block); }
  if (e.type === "block.status") setBlocks(e.data as BlockStatus);
  if (e.type === "ai.calls") { ai.reset((e.data as { calls: AICall[] }).calls, e.ts, now); renderAi(now); }
  if (e.type === "ai.call") { ai.add(e.data as AICall, e.ts, now); renderAi(now); }
  if (e.type === "arp.unanswered") model.setSilent((e.data as { items: { vmid: number; nic: string; ip: string }[] }).items);
  if (e.type === "guests.addrs") model.setAddrs((e.data as { nics: { vmid: number; nic: string; ips: string[]; gateway?: string }[] }).nics);
  if (e.type === "bridges.snapshot") { const b = e.data as { bridges: BridgeKind[]; routes: { to: string; dev: string }[] }; model.setBridges(b.bridges, b.routes); }
  if (e.type === "exits.snapshot") model.setExits((e.data as { exits: Exit[] | null }).exits ?? []);
  if (e.type === "public_ips.status") model.setPublics((e.data as { exits: Exit[] | null }).exits ?? []);
  if (e.type === "icmp.errors") model.setIcmp((e.data as { errors: IcmpError[] }).errors, now);
  if (e.type === "neighbors.learned") model.setNeighbors((e.data as { neighbors: Neighbor[] }).neighbors, now);
  if (e.type === "geo.status") {
    const g = e.data as { enabled: boolean; built: string; home: string };
    model.located = g.enabled; model.home = g.home;
    $("credit").hidden = !g.enabled; $("built").textContent = T`（${g.built}）`;
  }
  if (e.type === "capture.status") setCaptures(e.data as Parameters<typeof setCaptures>[0], ip => model.labelOf(ip), ip => model.owner(ip));
  if (e.type === "inbound.snapshot") model.setInbound(e.data as Inbound, e.ts, now);
  if (e.type === "geo.learned") model.setGeo((e.data as { items: Geo[] }).items);
  if (e.type === "events.snapshot") found.set((e.data as { events: Found[] }).events);
  if (e.type === "events.changed") found.change((e.data as { events: Found[] }).events);
  if (e.type === "names.learned") { const l = (e.data as { names: Name[] }).names; learnPeers(l); model.setNames(l); }
  if (e.type === "flows.delta") {
    const d = e.data as FlowsDelta;
    received = true; model.apply(d, now);
    log.update(allRows(now), d.interval_ms, now, e.ts, id => id === NET ? { label: "", kind: "wan" } : model.nodes.get(id) ?? { label: "", kind: "rest" });
    for (const l of log.lines) if (l.live) {
      const z = model.zero(l.ids, l.name, now);
      if (z) l.zero = T`${name(z.from)} が ZeroWindow を送りました。${name(z.from)} の受信バッファーに空きがなく、${name(z.to)} に送るのを止めるよう伝えています`;
      if (l.name === "ICMP" || l.name === "ICMPv6") l.why = l.ids.flatMap(id => model.icmpNotes(id, now)).slice(0, 3);
    }
  }
}

async function connect(wait: number, why = ""): Promise<void> {
  if (!await ready(why)) return; // ログインすると、また呼ばれる
  const ws = new WebSocket(`${location.protocol === "https:" ? "wss" : "ws"}://${location.host}/ws`);
  ws.onopen = () => { linked = true; wait = 1000; status(); };
  ws.onclose = e => {
    linked = collector = false; status();
    setTimeout(() => connect(Math.min(wait * 2, 8000), e.code === 4001 ? T("ログアウトしました。続けるには、もう一度ログインしてください") : ""), e.code === 4001 ? 300 : wait); // 300: 別のタブでのログインなら、新しい Cookie が先に届くように
  };
  ws.onmessage = m => {
    const e = JSON.parse(m.data as string) as Msg;
    mismatch = e.schema !== "v1";
    if (!mismatch && (LIVE.has(e.type) || !clock.hold(e.type, e))) {
      take(e, clock.now());
      learn(model.mine());
      panelSoon();
    }
    status();
  };
}
const guestLabel = (id: number) => [model.nodes.get(`g${id}`)?.label ?? String(id), demoOn ? "" : model.guestName(`g${id}`)].filter(Boolean).join(" ");
startDiagnose(guestLabel);
startAi(guestLabel, ip => model.labelOf(ip));
view.ai = now => ai.marks(now);
view.stop = (a, now) => stops.get(a, now);
onLogin(() => void connect(1000));
status(); panel(); void connect(1000);
