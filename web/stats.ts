// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

// キャプチャの統計の表示。計算はサーバー側（internal/capstat）で済んでいる。

import { locale, srv, T } from "./i18n";

export interface Count { pkts: number; bytes: number }
export interface Tcp { data: number; resent: number; late: number; rst_a: number; rst_b: number; tries: number; no_reply: number; refused: number; pending: number }
export interface Conv extends Tcp { proto: string; a: string; b: string; aport: number; bport: number; ab: Count; ba: Count; first_ms: number; last_ms: number }
export interface Side { ip: string; n: number } // 接続を受けた側の IP と回数
// IP の見せ方と、それがキャプチャした NIC のゲスト自身かどうか
export interface Who { label(ip: string): string; mine(ip: string): boolean }
export interface Stats extends Count, Tcp {
  start_ms: number; length_ms: number; bucket_ms: number; buckets: Count[]; sizes: number[]; size_limits: number[];
  protos: (Count & { key: string })[]; convs: Conv[]; conv_total: number; unreach: number; silent: Side[]; refusers: Side[];
}
export interface Finding { level: "warn" | "info" | "ok"; text: string; why?: string }

const n = (v: number) => v.toLocaleString(locale);
export const size = (b: number) => b < 1000 ? `${b} B` : b < 1e6 ? `${(b / 1e3).toFixed(1)} KB` : `${(b / 1e6).toFixed(1)} MB`;
const pct = (a: number, b: number) => { const v = a / b * 100; return v < 0.1 ? T("0.1% 未満") : `${v < 10 ? v.toFixed(1) : Math.round(v)}%`; };
const service = (c: Conv) => c.bport ? `${c.proto} ${c.bport}` : c.proto;

// 数字から、まず見るところを言葉にする。原因は言い切らない
export function findings(s: Stats, dropped: number, who: Who): Finding[] {
  const out: Finding[] = [], name = who.label;
  // 接続を受けた側が、このゲスト自身か、相手側かで分けて出す。どちらが返事をしなかったのかを、必ず名前で示す
  const split = (l: Side[], total: number, f: (c: Conv) => number, say: (mine: boolean, who: string, count: string) => Finding) => {
    const mine = l.filter(x => who.mine(x.ip)), theirs = l.filter(x => !who.mine(x.ip)), own = mine.reduce((t, x) => t + x.n, 0);
    for (const [g, sum, isMine] of [[mine, own, true], [theirs, total - own, false]] as [Side[], number, boolean][]) {
      if (!sum || !g.length) continue;
      const ports = [...new Set(s.convs.filter(c => f(c) && g.some(x => x.ip === c.b)).map(service))];
      const names = [...new Set(g.map(x => name(x.ip)))];
      out.push(say(isMine, names.length > 1 ? T`${names[0]} など ${n(names.length)} の相手` : names[0],
        T`${n(sum)} 回${ports.length ? T`、${ports.slice(0, 3).join(T("・"))}${ports.length > 3 ? T(" など") : ""}` : ""}`));
    }
  };
  const worst = (f: (c: Conv) => number) => {
    const c = s.convs.reduce<Conv | null>((m, x) => f(x) > (m ? f(m) : 0) ? x : m, null);
    if (!c || s.conv_total < 2) return "";
    const who = T`${name(c.a)} → ${name(c.b)}（${service(c)}）`;
    return f(c) >= f(s as unknown as Conv) ? T`${who}です。` : T`一番多いのは ${who}です。`;
  };
  if (!s.pkts) return [{ level: "info", text: T("この間、当てはまるパケットはありませんでした") }];
  if (dropped > 0) out.push({ level: "warn", text: T`${n(dropped)} パケットを取りこぼしました`, why: T("通信が多く、キャプチャが追いつかなかったようです。下の数字、とくに再送は目安として見てください。") });
  split(s.silent, s.no_reply, c => c.no_reply, (mine, w, k) => mine
    ? { level: "warn", text: T`${w} が SYN に何も返しませんでした（${k}）`, why: T`SYN は ${w} の NIC まで届いています。${w} の中のファイアウォールが捨てた（DROP）か、${w} が返せない状態と考えられます。` }
    : { level: "warn", text: T`${w} から SYN への返信がありませんでした（${k}）`, why: T("SYN は、このゲストから出ています。相手側か途中（PVE の FW を含む）で捨てられた（DROP）か、相手が止まっていると考えられます。") });
  split(s.refusers, s.refused, c => c.refused, (mine, w, k) => mine
    ? { level: "warn", text: T`${w} が SYN に RST を返しました（${k}）`, why: T`${w} の中で、そのポートを待ち受けているものがないか、${w} の中のファイアウォールが拒否した（REJECT）と考えられます。` }
    : { level: "warn", text: T`${w} から SYN に RST が返りました（${k}）`, why: T("相手がそのポートで待ち受けていないか、相手側や途中のファイアウォールが、拒否（REJECT）として RST を返したと考えられます。") });
  if (s.unreach) out.push({ level: "warn", text: T`ICMP unreachable（届けられないという知らせ）が ${n(s.unreach)} 回ありました`, why: T("経路がないか、ポートが閉じているか、途中のファイアウォールが拒否を返していると考えられます。") });
  const lost = s.resent + s.late;
  if (lost && s.data) {
    const bad = lost / s.data >= 0.01, where = s.resent > s.late
      ? T("ここを通ったあとで失われているものが多いようです。") : s.late > s.resent
      ? T("ここに届く前に失われたか、順番が入れ替わったものが多いようです。") : "";
    out.push({ level: bad ? "warn" : "info", text: T`TCP の送り直しなどが ${n(lost)} 回（データの ${pct(lost, s.data)}）`, why: bad ? `${worst(c => c.resent + c.late)}${where}` : T("この割合なら、ふつうは気にしなくてよい程度です。") });
  }
  const reset = s.rst_a + s.rst_b - s.refused;
  if (reset > 0) out.push({ level: "info", text: T`つながった後などの切断（RST）が ${n(reset)} 回`, why: T`接続を始めた側から ${n(s.rst_a)} 回、受けた側から ${n(s.rst_b - s.refused)} 回。${worst(c => c.rst_a + c.rst_b - c.refused)}アプリが急いで閉じただけのことも多くあります。` });
  if (!out.some(f => f.level === "warn")) out.unshift({ level: "ok", text: T("目立った問題は見つかりませんでした") });
  return out;
}

// 表示する文字列は、すべてテキストとして入れる
function el(tag: string, cls = "", text = "", kids: HTMLElement[] = []): HTMLElement {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  e.textContent = text;
  e.append(...kids);
  return e;
}

export function findingList(l: Finding[], brief = false): HTMLElement {
  return el("ul", "finds", "", l.map(f => el("li", f.level, "", [el("b", "", f.text), ...(f.why && !brief ? [el("span", "", f.why)] : [])])));
}

function bars(rows: [string, number, string][]): HTMLElement {
  const max = Math.max(1, ...rows.map(r => r[1]));
  return el("ol", "bars", "", rows.map(([label, v, text]) => {
    const i = el("i");
    i.style.width = `${v / max * 100}%`;
    return el("li", "", "", [el("span", "", label), el("b", "", text), i]);
  }));
}

function timeline(s: Stats): HTMLElement {
  const per = 8000 / s.bucket_ms, max = Math.max(1, ...s.buckets.map(b => b.bytes));
  const rate = (b: number) => { const v = b * per; return v < 1e3 ? `${Math.round(v)} bps` : v < 1e6 ? `${(v / 1e3).toFixed(1)} kbps` : v < 1e9 ? `${(v / 1e6).toFixed(1)} Mbps` : `${(v / 1e9).toFixed(1)} Gbps`; };
  const box = el("div", "time", "", s.buckets.map((b, i) => {
    const e = el("i", b.bytes ? "" : "zero");
    e.style.height = b.bytes ? `max(2px, ${b.bytes / max * 100}%)` : "1px";
    e.title = T`${(i * s.bucket_ms / 1000).toFixed(1)} 秒: ${rate(b.bytes)}、${n(b.pkts)} パケット`;
    return e;
  }));
  box.setAttribute("role", "img");
  box.setAttribute("aria-label", T`通信量の推移。最大 ${rate(max)}`);
  return el("div", "", "", [box, el("p", "axis", "", [el("span", "", T("0 秒")), el("span", "", T`最大 ${rate(max)}`), el("span", "", T`${(s.length_ms / 1000).toFixed(1)} 秒`)])]);
}

// 会話の結果を、言葉と補足で。回数は、何の回数かが分かるように必ず単位を付ける
export function outcome(c: Conv): { text: string; note: string; hot: boolean } {
  if (c.proto !== "TCP") return { text: "", note: "", hot: false };
  if (c.no_reply) return { text: T("SYN に返信なし"), note: T`SYN ${n(c.tries)} 回のうち ${n(c.no_reply)} 回。${c.rst_b ? "" : T("RST も返していない")}`, hot: true };
  if (c.refused) return { text: T("SYN に RST"), note: T`SYN ${n(c.tries)} 回のうち ${n(c.refused)} 回`, hot: true };
  const rst = [c.rst_a && T`始めた側が ${n(c.rst_a)} 回`, c.rst_b && T`受けた側が ${n(c.rst_b)} 回`].filter(Boolean).join(T("、"));
  return { text: c.pending ? T("返信待ちのまま終了") : c.tries ? T("つながった") : T("途中から見た通信"), note: rst && T`RST を${rst}送った`, hot: false };
}

function table(s: Stats, name: Who["label"]): HTMLElement {
  const tcp = s.convs.some(c => c.proto === "TCP");
  const head: [string, string?][] = [[T("始めた側")], [T("受けた側")], [T("種類")], ["→", "r"], ["←", "r"], ...(tcp ? [[T("送り直しなど"), "r"], [T("結果")]] as [string, string?][] : [])];
  const rows = s.convs.map(c => {
    const who = (ip: string) => { const e = el("td", "ip", name(ip)); if (name(ip) !== ip) e.title = ip; return e; };
    const amount = (x: Count) => el("td", "r", size(x.bytes), [el("small", "", T`${n(x.pkts)} パケット`)]);
    const lost = c.resent + c.late, o = outcome(c);
    return el("tr", "", "", [who(c.a), who(c.b), el("td", "", service(c)), amount(c.ab), amount(c.ba),
      ...(tcp ? [el("td", lost ? "r hot" : "r", c.proto === "TCP" ? n(lost) : ""), el("td", o.hot ? "hot" : "", o.text, o.note ? [el("small", "", o.note)] : [])] : [])]);
  });
  const titles = head.map(([t, c]) => { const e = el("th", c, t); e.setAttribute("scope", "col"); return e; });
  return el("div", "scroll", "", [el("table", "", "", [el("thead", "", "", [el("tr", "", "", titles)]), el("tbody", "", "", rows)])]);
}

export function body(s: Stats, dropped: number, who: Who): HTMLElement[] {
  const part = (title: string, ...kids: HTMLElement[]) => el("section", "", "", [el("h3", "", title), ...kids]);
  const out = [findingList(findings(s, dropped, who))];
  if (!s.pkts) return out;
  const label = (i: number) => i === s.size_limits.length ? T`${s.size_limits[i - 1] + 1} 以上` : T`${i ? s.size_limits[i - 1] + 1 : 0}〜${s.size_limits[i]}`;
  const sizes = part(T("パケットの大きさ（バイト）"), bars(s.sizes.map((v, i) => [label(i), v, n(v)])));
  if (s.sizes[s.sizes.length - 1]) sizes.append(el("p", "", T("1519 以上は、分割や結合を NIC に任せているため、まとめて渡されたものです。異常ではありません。")));
  out.push(part(T("通信量の推移"), timeline(s)),
    part(T`会話（${n(s.conv_total)} 件${s.conv_total > s.convs.length ? T`のうち、量の多い ${n(s.convs.length)} 件` : ""}）`, table(s, who.label)),
    el("div", "two", "", [part(T("プロトコル"), bars(s.protos.map(p => [srv(p.key), p.bytes, T`${size(p.bytes)}・${n(p.pkts)}`]))), sizes]));
  return out;
}
