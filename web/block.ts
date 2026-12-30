// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

// 相手を止める操作と、止めているものの一覧。判定はすべてサーバー側で行う。
import { locale, srv, T } from "./i18n";
import { BlockRule, Model } from "./model";

export interface BlockStatus { enabled: boolean; guests: number[]; rules: BlockRule[]; gone?: Record<string, number> }
interface Preview { sources: number; syn: number; answered: number; last: number }

const $ = (id: string) => document.getElementById(id)!;
const DAY = 86400;
const FIRST = 600; // 既定は短くする。まちがえて自分や取引先を止めても、放っておけば戻る
const TIMES: [number, string][] = [[FIRST, T("10 分")], [3600, T("1 時間")], [DAY, T("1 日")], [7 * DAY, T("7 日")], [0, T("期限なし")]];
let status: BlockStatus = { enabled: false, guests: [], rules: [] }, can = false, error = "", note = "";
let choosing: { ip: string; net: string; vmid: number } | null = null; // ip が空なら、/24 だけ
let opt = { net: "", vmid: 0, rst: true, seconds: FIRST }, preview: Preview | null = null, asked = 0, node = "";
let model: Model;

function el(tag: string, cls: string, text = ""): HTMLElement {
  const e = document.createElement(tag);
  e.className = cls; e.textContent = text;
  return e;
}
function button(text: string, f: () => void, cls = ""): HTMLButtonElement {
  const b = el("button", cls, text) as HTMLButtonElement;
  b.type = "button"; b.addEventListener("click", f);
  return b;
}
const count = (n: number) => n.toLocaleString(locale);
const guest = (vmid: number): string => vmid ? model.nodes.get(`g${vmid}`)?.label ?? String(vmid) : status.guests.length === 1 ? guest(status.guests[0]) : T("すべてのゲスト");

async function call(path: string, body: object): Promise<boolean> {
  error = "";
  try {
    const r = await fetch(path, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
    if (!r.ok) error = srv((await r.text()).trim()) || T("できませんでした");
  } catch { error = T("Bridgedeck につながりません"); }
  render();
  return !error;
}

export function init(m: Model): void { model = m; }
export function setNode(n: string): void { node = n; }
export function setCan(v: boolean): void { if (can === v) return; can = v; if (!v) choosing = null; render(); }
export function setStatus(s: BlockStatus): void { status = s; model.setRules(s.enabled ? s.rules : [], s.guests); render(); }

// target は IP か、1.2.3.0/24 のようなまとまり
export function blockButton(target: string, vmid: number): HTMLButtonElement | null {
  if (!can || !status.enabled || target.includes(":") || status.guests.length && !status.guests.includes(vmid)) return null;
  const b = button(T("止める"), () => choose(target, vmid), "capbtn blkbtn");
  b.setAttribute("aria-label", T`${target} を止める`);
  return b;
}

function choose(target: string, vmid: number): void {
  const single = !target.includes("/"), net = single ? `${target.split(".").slice(0, 3).join(".")}.0/24` : target;
  choosing = { ip: single ? target : "", net, vmid };
  opt = { net: single ? `${target}/32` : net, vmid: status.guests.length === 1 ? 0 : vmid, rst: true, seconds: FIRST };
  error = note = "";
  void look(); render();
  $("blk").scrollIntoView({ block: "nearest" });
  $("blkbody").querySelector<HTMLInputElement>("input")?.focus();
}
async function look(): Promise<void> {
  const mine = ++asked;
  preview = null;
  try {
    const r = await fetch(`/api/blocks/preview?${new URLSearchParams({ net: opt.net })}`);
    if (mine !== asked) return;
    if (r.ok) { preview = await r.json() as Preview; error = ""; } else error = srv((await r.text()).trim());
  } catch { if (mine === asked) error = T("Bridgedeck につながりません"); }
  render();
}

function radios<T>(title: string, name: string, items: [T, string][], now: T, pick: (v: T) => void): HTMLElement {
  const f = el("fieldset", "pick"), l = el("legend", "", title);
  f.append(l, ...items.map(([v, text]) => {
    const label = el("label", ""), i = document.createElement("input");
    i.type = "radio"; i.name = name; i.checked = v === now;
    i.addEventListener("change", () => pick(v));
    label.append(i, text);
    return label;
  }));
  return f;
}

function form(c: NonNullable<typeof choosing>): HTMLElement[] {
  const out: HTMLElement[] = [], acts = el("div", "acts");
  const nets: [string, string][] = c.ip ? [[`${c.ip}/32`, T`${c.ip} だけ`], [c.net, T`${c.net}（256 個の IP）`]] : [[c.net, T`${c.net}（256 個の IP）`]];
  out.push(radios(T("範囲"), "blknet", nets, opt.net, v => { opt.net = v; void look(); }));
  if (status.guests.length !== 1) out.push(radios(T("守るゲスト"), "blkvm", [[c.vmid, T`${guest(c.vmid)} だけ`], [0, T("すべてのゲスト")]], opt.vmid, v => { opt.vmid = v; }));
  out.push(radios(T("返し方"), "blkhow", [[true, T("RST を返す（閉じていると伝える）")], [false, T("捨てる（何も返さない）")]], opt.rst, v => { opt.rst = v; }));
  out.push(radios(T("期限"), "blkuntil", TIMES, opt.seconds, v => { opt.seconds = v; render(); }));
  if (preview) {
    out.push(el("p", "", preview.sources ? T`この範囲からは、これまでに ${count(preview.sources)} の IP から ${count(preview.syn)} 回来ています。` : T("この範囲から来た記録はありません。")));
    if (preview.answered) out.push(el("p", "bad", T`そのうち ${count(preview.answered)} の IP には、ゲストが SYN-ACK を返していました。使っている人がいるかもしれません。`));
  }
  out.push(el("p", "what", T("止めるのは、相手から始まる TCP の接続だけです。つながっている通信と、ゲストから始める通信は止まりません。")));
  out.push(el("p", "what", opt.seconds ? T("期限が来ると、自動で通るようになります。Bridgedeck が止まっていても同じです。") : T("期限なしは、解除するまで止め続けます。あなたが VPN で外からつないでいるなら、その回線の IP を止めていないか確かめてください。")));
  const go = button(T`${guest(opt.vmid)} への接続を止める`, async () => {
    if (await call("/api/blocks", { net: opt.net, vmid: opt.vmid, rst: opt.rst, seconds: opt.seconds })) { note = T`${opt.net} を止めました`; choosing = null; render(); }
  }, "danger");
  go.disabled = !!error;
  acts.append(go, button(T("やめる"), () => { choosing = null; error = ""; render(); }));
  out.push(acts);
  return out;
}

function left(until: number): string {
  if (!until) return T("期限なし");
  const s = Math.max(0, until - Date.now() / 1000);
  return s < 90 ? T`あと ${Math.ceil(s)} 秒` : s < 5400 ? T`あと ${Math.round(s / 60)} 分` : s < 2 * DAY ? T`あと ${Math.round(s / 3600)} 時間` : T`あと ${Math.round(s / DAY)} 日`;
}
// ずっと止めたいときのための、PVE の FW のコマンド。ルールは最初に 1 回だけ作り、あとは IPSet に足す。Bridgedeck は実行しない
const SET = "bridgedeck-block";
let picked = "", permanent = false;
function setup(): string {
  // 対象が「すべてのゲスト」なら、いま止めている規則のゲスト。規則もすべてのゲスト向けなら、見えているゲスト全部
  const all = [...model.nodes.values()].filter(n => n.kind === "guest").map(n => Number(n.id.slice(1)));
  const vmids = status.guests.length ? status.guests : status.rules.some(r => !r.vmid) ? all : [...new Set(status.rules.map(r => r.vmid))];
  return [T`pvesh create /cluster/firewall/ipset --name ${SET} --comment "Bridgedeck で見つけた相手"`,
    ...vmids.map(v => `pvesh create /nodes/${node}/${model.nodes.get(`g${v}`)?.label.startsWith("VM") ? "qemu" : "lxc"}/${v}/firewall/rules --type in --action DROP --source +dc/${SET} --enable 1`)].join("\n");
}
const addTo = (net: string) => `pvesh create /cluster/firewall/ipset/${SET} --cidr ${net}`;
function forever(l: BlockRule[]): HTMLElement {
  const d = document.createElement("details"), nets = [...new Set(l.map(r => r.net))];
  if (picked && !nets.includes(picked)) picked = "";
  d.className = "forever"; d.open = permanent;
  d.addEventListener("toggle", () => { permanent = d.open; });
  const sel = document.createElement("select"), add = el("pre", "", (picked ? [picked] : nets).map(addTo).join("\n"));
  sel.setAttribute("aria-label", T("足す相手"));
  sel.append(new Option(T`止めているものすべて（${nets.length} 件）`, ""), ...nets.map(n => new Option(n.replace("/32", ""), n)));
  sel.value = picked;
  sel.addEventListener("change", () => { picked = sel.value; add.textContent = (picked ? [picked] : nets).map(addTo).join("\n"); });
  d.append(el("summary", "", T("ずっと止めるには")),
    el("p", "", T("PVE の FW に入れます。Bridgedeck は実行しません。データセンター・ゲスト・NIC で FW が有効なときだけ効きます。FW を初めて有効にすると、ほかの通信も止まることがあるので、先に設定を確かめてください。")),
    el("h4", "", T("最初に 1 回だけ（IPSet とルールを作る）")), el("pre", "", setup()), el("h4", "", T("相手を IPSet に足す")), sel, add);
  return d;
}

export function render(): void {
  const box = $("blk"), l = status.rules;
  box.hidden = !choosing && !error && !(status.enabled && l.length) && !note;
  if (box.hidden) return;
  const out: HTMLElement[] = [];
  if (error) out.push(el("p", "bad", error));
  if (choosing) out.push(...form(choosing));
  else if (note) out.push(el("p", "", note));
  if (l.length) {
    const row = el("div", "row"), ul = el("ul", "rules");
    row.append(el("h3", "", T`止めているもの（${l.length} 件）`));
    if (can && l.length > 1) row.append(button(T("すべて解除"), () => { note = T("すべて解除しました"); void call("/api/blocks/clear", {}); }));
    ul.append(...l.map(r => {
      const li = el("li", ""), head = el("div", "row");
      head.append(el("span", "who", r.net.replace("/32", "")));
      if (can) head.append(button(T("解除"), () => { note = T`${r.net} を解除しました`; void call("/api/blocks/delete", { net: r.net, vmid: r.vmid }); }));
      const made = r.vmid ? status.gone?.[r.vmid] ?? 0 : 0;
      li.append(head, el("div", "geo", T`${guest(r.vmid)}・${r.rst ? "RST" : T("捨てる")}・${left(r.until)}・止めた回数 ${count(r.hits)}${r.by ? T`・${r.by}` : ""}`));
      if (made > r.since) li.append(el("p", "bad", T`ゲスト ${r.vmid} は、このブロックの後に消されています。同じ番号で作り直したゲストにも、このまま効きます。前のゲスト向けなら、解除してください。`));
      return li;
    }));
    out.push(row, ul);
    if (can) out.push(forever(l));
  }
  $("blkbody").replaceChildren(...out);
}
setInterval(() => { if (!choosing && status.rules.length && !$("blk").matches(":hover, :focus-within")) render(); }, 10_000); // 残り時間
