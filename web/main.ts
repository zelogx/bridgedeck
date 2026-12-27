// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

import { locale, srv, start as startLang, T } from "./i18n";
import { blockButton, BlockStatus, init as initBlock, setCan, setNode, setStatus as setBlocks } from "./block";
import { captureButton, setStatus as setCaptures } from "./capture";
import { learn, on as demoOn, start as startDemo } from "./demo";
import { orgKind, infraName, portName } from "./known";
import { countryName } from "./map";
import { Exit, FlowsDelta, Geo, Guest, GuestCpu, HostLoad, hops, How, IcmpError, Inbound, ListenGuest, InSource, InSources, Model, Name, Neighbor, Nic, Span, Target, tcpOptions } from "./model";
import { ready, Session, setSession, start as onLogin } from "./session";
import { COLOR, heat, Mode, short, View } from "./view";

const $ = (id: string) => document.getElementById(id)!;
startLang();
const model = new Model();
initBlock(model);
const NET = "net"; // 一覧で、外を回った区間を表す印
let dnsOn = false, collector = false, linked = false, received = false, mismatch = false;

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

function status(): void {
  dnsSwitch();
  const [text, ok] = mismatch ? [T("データ形式の版が合いません。Bridgedeck を更新してください"), false]
    : !linked ? [T("Bridgedeck につなぎ直しています"), false]
    : !collector ? [T("collector の起動を待っています"), false]
    : [T("受信中"), true];
  $("status").textContent = text as string;
  $("status").className = ok ? "ok" : "ng";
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
  const l = model.exits();
  $("exits").hidden = !l.length;
  const unknown = l.filter(e => !e.public).map(e => e.bridge || T("このホスト"));
  $("demowarn").hidden = !demoOn || !unknown.length && !!l.length;
  $("demowarn").textContent = l.length ? T`${unknown.join(T("、"))} のパブリック IP がまだ分かりません。分かるまでは、図や一覧に写ることがあります` : T("自分のパブリック IP がまだ分かりません。分かるまでは、図や一覧に写ることがあります");
  // 設定を閉じていても、オンのままだと分かるように印を出す
  $("demomark").hidden = !demoOn;
  $("demomark").classList.toggle("warn", !$("demowarn").hidden);
  $("demomark").textContent = $("demowarn").hidden ? T("自分の IP は非表示") : T("自分の IP が写るかもしれません");
  $("exitsum").textContent = T`${count(l.length)} か所`;
  $("exitold").hidden = !l.some(e => e.source === "old");
  if (busy("exitlist")) return; // 選んでコピーしている間は描き直さない
  $("exitlist").replaceChildren(...l.map(e => {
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
  }));
}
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
    li.append(el("span", "who", s.net), head, nums, el("div", "geo", [countryName(s.country), orgKind(s.org), s.org].filter(Boolean).join(T("・"))));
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
    bars("orgs-in", w.orgs.slice(0, 5).map(o => ({ name: short(o.key || T("不明"), 26, true), note: orgKind(o.key), n: o.syn })));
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
    li.append(who, nums, el("div", "geo", [country === null ? countryName(e.country) : "", top ? ago(e.last) : T`${count(e.syn)} 回`, `${name(`g${e.vmid}`) || e.vmid}: ${reply(e)[0]}`, e.org].filter(Boolean).join(T("・"))));
    (li.lastElementChild as HTMLElement).title = `${reply(e)[0]}: ${reply(e)[1]}`;
    if (marks.childElementCount) li.append(marks);
    if (info) li.append(info);
    return li;
  }));
}

interface Row { ids: string[]; name: string; lr: number; rl: number; seen: number; how?: How; lost?: boolean; target?: Target }
// 通り抜けの確かさ。確かなものには何も付けない
const NOTE: Record<How, string> = { same: "", conn: "NAT", guess: T("NAT・推定"), none: T("確認中") };

function panel(): void {
  const guests = [...model.nodes.values()].filter(n => n.kind === "guest");
  $("peers").textContent = String(model.nodes.size - guests.length);
  $("others").textContent = rate(model.others) + (model.truncated ? T("（件数の上限あり）") : "");

  const h = model.host(performance.now());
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

  const country = view.selected?.startsWith("c") && view.mode === "map" ? view.selected.slice(1) : null;
  inboundPanel(country);
  exitsPanel();
  listenPanel(view.selected?.startsWith("g") && view.mode !== "map" ? view.selected : null);
  const sel = view.selected && model.nodes.has(view.selected) ? view.selected : null;
  $("scope").textContent = country !== null ? T`${countryName(country)} との通信` : sel ? T`${[name(sel), demoOn ? "" : model.guestName(sel)].filter(Boolean).join(" ")} の通信` : T("すべての通信");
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
    li.append(head, nums);
    return li;
  }));

  // 並ぶ丸の左端から右端へが lr。ゲストを左に置く
  const rows: Row[] = [];
  const row = (ids: string[], name: string, ab: number, ba: number, seen: number, target: Target, how?: How, lost?: boolean) => {
    if (sel && !ids.includes(sel)) return;
    const flip = model.nodes.get(ids[0])?.kind !== "guest" && model.nodes.get(ids[ids.length - 1])?.kind === "guest";
    rows.push(flip ? { ids: ids.reverse(), name, lr: ba, rl: ab, seen, how, lost, target } : { ids, name, lr: ab, rl: ba, seen, how, lost, target });
  };
  for (const e of model.edges.values()) for (const s of e.services.values()) row([e.a, e.b], s.name, s.ab, s.ba, s.seen, s.target);
  for (const p of model.paths.values()) row([p.a, p.via, p.b], p.name, p.ab, p.ba, p.seen, p.target, p.how, model.lost(p));
  for (const l of model.loops.values()) if (!sel || [l.x, l.y].includes(sel) || [l.a, l.b].includes(sel)) {
    rows.push({ ids: [l.a, NET, l.b], name: l.name, lr: l.ab, rl: l.ba, seen: l.seen, how: "same", lost: model.lost(l), target: l.target });
  }
  // 出口が見えないものは、量が少なくても先に出す
  if (country !== null) {
    const codeOf = (ip: string) => model.geo.get(ip)?.country ?? "";
    const inside = (id: string) => { const ip = model.nodes.get(id)?.ip; return !!ip && codeOf(ip) === country; };
    rows.splice(0, rows.length, ...rows.filter(r => r.ids.some(inside)));
  }
  rows.sort((x, y) => Number(y.lost ?? false) - Number(x.lost ?? false) || y.lr + y.rl - x.lr - x.rl || y.seen - x.seen);
  // 操作している間は並べ替えない（押そうとした行が動かないように）
  if (!busy("list")) $("list").replaceChildren(...rows.slice(0, 14).map(({ ids, name: svc, lr, rl, how, lost, target }) => {
    const li = el("li", lr + rl > 0 ? "" : "idle");
    const pair = el("div", "pair");
    ids.forEach((id, i) => {
      const n = model.nodes.get(id), who = el("span", "who", short(name(id), how ? 24 : 34));
      if (n?.ip && (n.sub || n.geo)) who.title = [n.label, n.sub, n.geo].filter(Boolean).join("\n");
      who.style.color = COLOR[id === NET ? "wan" : n?.kind ?? "rest"];
      if (i && how) pair.append(el("span", "sep", "›"));
      pair.append(who);
    });
    const nums = el("div", "nums"), label = el("span", "svc", svc);
    if (infraName(svc)) label.append(el("span", "note", infraName(svc)));
    if (lost) {
      const out = ids[1] === NET;
      label.append(el("span", "note lost", out ? T("戻りが見えない") : T("出口が見えない")));
      li.title = out ? T("インターネットに出たあと、戻ってくるのが見えません。回線、ルーターの転送、FW のどこかで止まっている可能性があります")
        : T`${name(ids[1])} に入ったあと、出ていくのが見えません。FW や経路の設定で止まっている可能性があります`;
    } else if (how && NOTE[how]) label.append(el("span", "note", NOTE[how]));
    const z = model.zero(ids, svc, performance.now());
    if (z) {
      const note = el("span", "note zero", "ZeroWindow");
      note.title = T`${name(z.from)} が ZeroWindow を送りました。${name(z.from)} の受信バッファーに空きがなく、${name(z.to)} に送るのを止めるよう伝えています`;
      label.append(note);
    }
    nums.append(label);
    if (lr + rl > 0) nums.append(el("span", "num", `→ ${rate(lr)}`), el("span", "num", `← ${rate(rl)}`));
    else nums.append(el("span", ""), el("span", "num", T("停止中")));
    li.append(pair, nums);
    if (svc === "ICMP" || svc === "ICMPv6") for (const t of ids.flatMap(id => model.icmpNotes(id, performance.now())).slice(0, 3)) li.append(el("div", "why", t));
    if (ids.includes("cast")) for (const c of model.casts.values()) if (ids.includes(c.from)) {
      const to = model.reach(c.from, c.bridge).map(name);
      li.append(el("div", "geo", T`届く範囲の目安: ${c.bridge} の ${to.join(T("・")) || T("ほかのゲストはなし")}`));
    }
    const cap = captureButton(target);
    if (cap) li.append(cap);
    return li;
  }));
  const empty = $("empty");
  empty.hidden = rows.length > 0;
  empty.textContent = !received ? T("最初のデータを待っています") : guests.length === 0 ? T("取り付けているゲストがありません") : T("いまは通信がありません");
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

startDemo($("stage") as HTMLCanvasElement, $("demo") as HTMLInputElement);
const view = new View($("stage") as HTMLCanvasElement, model, panel); // 図を触っているので、一覧は必ず描き直される
function setMode(m: Mode): void {
  if ((view.mode === "map") !== (m === "map")) view.selected = null; // 丸と国は別物なので、選択は持ち越さない
  view.mode = m;
  for (const k of ["float", "deck", "map"] as Mode[]) $(`mode-${k}`).setAttribute("aria-pressed", String(k === m));
  panel();
  $("legend").hidden = m === "map"; $("maplegend").hidden = m !== "map";
  try { localStorage.setItem("bridgedeck.mode", m); } catch { /* 保存できなくても動く */ }
}
for (const k of ["float", "deck", "map"] as Mode[]) $(`mode-${k}`).addEventListener("click", () => setMode(k));
let saved: string | null = null;
try { saved = localStorage.getItem("bridgedeck.mode"); if (localStorage.getItem("bridgedeck.sort") === "recent") sortBy = "recent"; } catch { /* 初期値を使う */ }
setMode(saved === "deck" || saved === "map" ? saved : "float");
for (const k of ["day", "week", "all"] as Span[]) $(`span-${k}`).addEventListener("click", () => { model.span = k; panel(); });
for (const k of ["count", "recent"] as const) $(`sort-${k}`).addEventListener("click", () => {
  sortBy = k; panel();
  try { localStorage.setItem("bridgedeck.sort", k); } catch { /* 保存できなくても動く */ }
});
$("clear").addEventListener("click", () => { view.selected = null; panel(); });

async function connect(wait: number, why = ""): Promise<void> {
  if (!await ready(why)) return; // ログインすると、また呼ばれる
  const ws = new WebSocket(`${location.protocol === "https:" ? "wss" : "ws"}://${location.host}/ws`);
  ws.onopen = () => { linked = true; wait = 1000; status(); };
  ws.onclose = e => {
    linked = collector = false; status();
    setTimeout(() => connect(Math.min(wait * 2, 8000), e.code === 4001 ? T("ログアウトしました。続けるには、もう一度ログインしてください") : ""), e.code === 4001 ? 0 : wait);
  };
  ws.onmessage = m => {
    const e = JSON.parse(m.data as string) as { schema: string; type: string; node: string; ts: number; data: unknown };
    mismatch = e.schema !== "v1";
    if (!mismatch) {
      const now = performance.now();
      if (e.node) { $("node").textContent = e.node; setNode(e.node); }
      if (e.type === "hub.status") {
        const s = e.data as { collector: boolean; version?: string };
        collector = s.collector; $("version").textContent = s.version ? `Bridgedeck ${s.version}` : "Bridgedeck";
        // 公開版は v0.2.0、試作の版（0.3.0~git…）は v0.3.0-dev。重ねると全体が出る
        const [num, dev] = (s.version ?? "").split("~"); $("ver").textContent = /^\d/.test(num) ? `v${num}${dev ? "-dev" : ""}` : num; $("ver").title = s.version ?? "";
        if (!collector) { dnsOn = false; model.forgetDns(); }
      }
      if (e.type === "dns_names.status") {
        dnsOn = (e.data as { enabled: boolean }).enabled;
        if (!dnsOn) model.forgetDns();
      }
      if (e.type === "nics.snapshot") model.setNics((e.data as { nics: Nic[] }).nics, now);
      if (e.type === "guests.snapshot") model.setGuests((e.data as { guests: Guest[] }).guests);
      if (e.type === "listening.snapshot") model.setListening((e.data as { guests: ListenGuest[] }).guests);
      if (e.type === "host.load") model.setHost(e.data as HostLoad, now);
      if (e.type === "guests.cpu") model.setCpu((e.data as { cpu: GuestCpu[] }).cpu, now);
      if (e.type === "session.status") { learn({ ips: [], names: [(e.data as Session).user], nets: [] }); setSession(e.data as Session); setCan((e.data as Session).block); }
      if (e.type === "block.status") setBlocks(e.data as BlockStatus);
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
      if (e.type === "names.learned") model.setNames((e.data as { names: Name[] }).names);
      if (e.type === "flows.delta") { received = true; model.apply(e.data as FlowsDelta, now); }
      learn(model.mine());
      panel();
    }
    status();
  };
}
onLogin(() => void connect(1000));
status(); panel(); void connect(1000);
