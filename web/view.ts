// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

// Canvas 2D での描画と、丸の配置。
import { clock } from "./clock";
import { T } from "./i18n";
import { hide, on as demo, org } from "./demo";
import { FIX_FOR, Marks } from "./aicalls";
import { WorldMap } from "./map";
import { arrange, between, Box, clearest, Deck, footId, Net, Plan, Point, seat, Track } from "./deck";
import { whyStopped, type Stop } from "./stops";
import { Ask, castId, Edge, Exit, GNode, Kind, Loop, Model, Port, Suspect, Zero, ZERO_TTL } from "./model";

const TAU = Math.PI * 2;
export const COLOR: Record<Kind, string> = { guest: "#4de1c1", lan: "#8fa8ff", wan: "#ff9d5c", cast: "#8793a8", rest: "#8793a8" };
export const LOST = "#ff5d6e";
export const AI = "#7cc4ff"; // AI が見ている所
export const ZERO = "#f29bff"; // ZeroWindow
// 待たされている割合（%）→ 丸の色。5% までは緑のまま、30% で黄、60% 以上で赤
const HEAT: [number, number[]][] = [[5, [77, 225, 193]], [30, [255, 214, 77]], [60, [255, 70, 82]]];
export function heat(wait: number): string {
  const i = HEAT.findIndex(([at]) => wait <= at);
  if (i === 0) return COLOR.guest;
  const [, last] = HEAT[HEAT.length - 1];
  if (i < 0) return `rgb(${last.join(",")})`;
  const [a, from] = HEAT[i - 1], [b, to] = HEAT[i], k = (wait - a) / (b - a);
  return `rgb(${from.map((c, n) => Math.round(c + (to[n] - c) * k)).join(",")})`;
}

// 長い名前は、組織が分かる後ろの側を残す
// 縮めると隠す相手だと分からなくなるので、先に隠す
export const short = (raw: string, max = 30, head = false, s = hide(raw)) => s.length <= max ? s : head ? `${s.slice(0, max - 6)}…${s.slice(-5)}` : `…${s.slice(1 - max)}`;

const SAIL = 2600, STAY = 6000; // 入港にかける時間と、「起動しました」を出しておく時間（ミリ秒）
interface Ghost { x: number; y: number; r: number; label: string; at: number }
interface Body { x: number; y: number; vx: number; vy: number; r: number; phase: number; born: number }

// 1Gbps で 1。小さな通信（ping など）も見えるように、下限を設ける
const level = (bps: number) => bps <= 0 ? 0 : Math.min(1.15, Math.max(0.16, (Math.log10(bps) - 3) / 6));
// CPU の使用率は、面積の増え方に近くなるように平方根で大きさにする。低い使用率でも違いが見える
const grow = (part: number) => Math.sqrt(part);
export const percent = (part: number) => `${part > 0 && part < 0.01 ? "<1" : Math.round(part * 100)}%`;
const hash = (s: string) => { let h = 0; for (const c of s) h = (h * 31 + c.charCodeAt(0)) | 0; return (h >>> 0) / 2 ** 32; };

const EXIT_NAME = "600 12.5px system-ui, sans-serif", EXIT_IP = "12px ui-monospace, 'SF Mono', Consolas, monospace", SMALL_IP = "11px ui-monospace, 'SF Mono', Consolas, monospace", ROUTER = "#8f7ff0", BUD = 5; // BUD は、本体に付ける NIC の丸の半径
// 「渡す先 → 外から見える IP」
const exitText = (e?: Exit) => [e?.gateway, e?.public].filter(Boolean).join(" → ");

// from から to への曲線の制御点。行きと帰りは反対側にふくらむ
function bend(from: Point, to: Point, via?: Point): [number, number] {
  if (via) return [2 * via.x - (from.x + to.x) / 2, 2 * via.y - (from.y + to.y) / 2]; // ちょうど via を通る
  const dx = to.x - from.x, dy = to.y - from.y, len = Math.hypot(dx, dy) || 1, k = (len * 0.05 + 5) / len;
  return [(from.x + to.x) / 2 - dy * k, (from.y + to.y) / 2 + dx * k];
}
function along(from: Point, to: Point, t: number, c = bend(from, to)): [number, number] {
  const [mx, my] = c, u = 1 - t;
  return [u * u * from.x + 2 * u * t * mx + t * t * to.x, u * u * from.y + 2 * u * t * my + t * t * to.y];
}

export type Mode = "float" | "deck" | "map";

interface Bud extends Body { nic: string; bridge: string; ux: number; uy: number } // 本体に付けた NIC の丸

export class View {
  mode: Mode = "float";
  private world: WorldMap;
  private decks: Deck[] = [];
  private router: Plan["router"];
  private hosts = new Map<string, string>(); // ホスト自身の IP の相手 → その札のあるブリッジ
  private feet = new Map<string, Body>(); // ブリッジの図で、2 つ目からの NIC の足。"g200@vmbr1" ごと
  private plan?: Plan; private planKey = "";
  private hold = new Map<string, { n: number; at: number }>(); // ブリッジごとに、空けておく相手の数
  private top = 0; // スクロールした量
  private box: HTMLElement; private rest: HTMLElement;
  private signs = new Map<string, { x: number; y: number; w: number; name: string; ips: string }>(); // 物理 NIC の札
  private open = new Set<string>(); // 詳細を開いたブリッジ
  private ghosts: Ghost[] = []; // 止まって、出ていくゲスト
  private moored = new Map<string, Point>(); // 入港の途中の、本来の位置
  private quiet = new Set<string>(); // 名前を省く丸（相手が多いとき）
  selected: string | null = null;
  ai: (now: number) => Marks | null = () => null;
  stop: (a: Ask | undefined, now: number) => Stop | undefined = () => undefined; // 止まった接続を、FW のどこが止めるか
  private hover: string | null = null;
  private crosses: { x: number; y: number; title: string; say: () => string[] }[] = []; // いま描いた × と、その説明
  private mouse: Point | null = null; private tip$ = document.getElementById("xtip")!; private told = "";
  private bodies = new Map<string, Body>();
  private shown = new Map<string, [number, number]>(); // なめらかにした線の太さ
  private apex = new Map<string, { x: number; y: number; text: string; color: string; alpha: number }>(); // 弧の文字
  private g: CanvasRenderingContext2D;
  private w = 0; private h = 0; private last = 0; private time = 0;
  private still = matchMedia("(prefers-reduced-motion: reduce)");

  constructor(private canvas: HTMLCanvasElement, private model: Model, onSelect: (id: string | null) => void) {
    this.g = canvas.getContext("2d")!;
    this.world = new WorldMap(model);
    this.box = canvas.parentElement!; this.rest = canvas.nextElementSibling as HTMLElement;
    new ResizeObserver(() => this.resize()).observe(canvas);
    this.resize();
    canvas.addEventListener("pointermove", e => {
      this.mouse = { x: e.offsetX, y: e.offsetY };
      const cross = this.cross();
      this.hover = cross ? null : this.hit(e.offsetX, e.offsetY + this.top); // × の説明を読む間は、ほかを暗くしない
      canvas.style.cursor = cross ? "help" : this.hover || this.header(e.offsetX, e.offsetY + this.top) ? "pointer" : "";
    });
    canvas.addEventListener("pointerleave", e => { this.hover = null; if (e.pointerType !== "touch") this.mouse = null; });
    canvas.addEventListener("click", e => {
      this.mouse = { x: e.offsetX, y: e.offsetY };
      if (this.cross()) return; // 指で触ったときは、ここで説明が出る
      const id = this.hit(e.offsetX, e.offsetY + this.top), head = id ? undefined : this.header(e.offsetX, e.offsetY + this.top);
      if (head) {
        if (!this.open.delete(head)) this.open.add(head);
        try { localStorage.setItem("bridgedeck.decks", JSON.stringify([...this.open])); } catch { /* 保存できなくても動く */ }
        return;
      }
      this.selected = id === this.selected ? null : id;
      onSelect(this.selected);
    });
    try { for (const x of JSON.parse(localStorage.getItem("bridgedeck.decks") ?? "[]")) if (typeof x === "string") this.open.add(x); } catch { /* 閉じたまま */ }
    requestAnimationFrame(t => this.frame(t));
  }
  // ブリッジの名前の行。押すと詳細を開け閉めする
  private header(x: number, y: number): string | undefined {
    return this.mode === "deck" ? this.decks.find(d => d.id !== "net" && x > d.x && x < d.x + Math.min(d.w, 230) && y > d.y && y < d.y + 32)?.id : undefined;
  }

  private resize(): void {
    const dpr = Math.min(devicePixelRatio || 1, 2);
    this.w = this.canvas.clientWidth; this.h = this.canvas.clientHeight;
    this.canvas.width = Math.round(this.w * dpr); this.canvas.height = Math.round(this.h * dpr);
    this.g.setTransform(dpr, 0, 0, dpr, 0, 0);
  }

  private hit(x: number, y: number): string | null {
    if (this.mode === "map") return this.world.hit(x, y);
    let best: string | null = null, d = 14;
    for (const [id, b] of this.bodies) {
      const k = Math.hypot(b.x - x, b.y - y) - b.r;
      if (k < d) { d = k; best = id; }
    }
    if (this.mode === "deck") for (const [id, b] of this.feet) { const k = Math.hypot(b.x - x, b.y - y) - b.r; if (k < d) { d = k; best = id.split("@")[0]; } } // 足を押しても、本体を選ぶ
    return best;
  }

  private cross() {
    const m = this.mouse; let best: (typeof this.crosses)[number] | undefined, d = 15;
    if (m) for (const c of this.crosses) { const k = Math.hypot(c.x - m.x, c.y - this.top - m.y); if (k < d) { d = k; best = c; } }
    return best;
  }
  // × に重ねたときの説明。文字は textContent で入れる
  private explain(): void {
    const c = this.cross(), el = this.tip$;
    if (!c) { if (!el.hidden) { el.hidden = true; this.told = ""; } return; }
    const lines = [c.title, ...c.say()], text = lines.join("\n");
    if (text !== this.told) { this.told = text; el.replaceChildren(...lines.map((s, i) => { const p = document.createElement(i ? "p" : "b"); p.textContent = s; return p; })); }
    el.hidden = false;
    const w = el.offsetWidth, h = el.offsetHeight, y = c.y - this.top;
    el.style.left = `${Math.max(12, Math.min(c.x - w / 2, this.w - w - 12))}px`;
    el.style.top = `${y + 34 + h < this.h - 8 ? y + 34 : Math.max(8, y - 18 - h)}px`; // 下に入らなければ、上に出す
  }

  private frame(t: number): void {
    requestAnimationFrame(t => this.frame(t)); // 先に予約する。1 コマの失敗で画面が止まらないように
    const dt = Math.min(0.05, (t - this.last) / 1000 || 0);
    this.last = t; this.time += dt; // 一時停止の間も進める。止まるのは通信の情報だけで、粒と丸は動き続ける
    if (this.mode === "map") {
      this.stretch(0); this.crosses = []; this.explain();
      this.g.clearRect(0, 0, this.w, this.h);
      this.world.draw(this.g, this.w, this.h, this.time, this.still.matches, this.hover ?? this.selected);
      return;
    }
    for (const [id, p] of this.moored) { const b = this.bodies.get(id); if (b) { b.x = p.x; b.y = p.y; } }
    this.moored.clear();
    if (this.mode === "deck") this.deckLayout(dt); else { this.stretch(0); this.quiet.clear(); this.hosts.clear(); this.layout(dt); }
    this.sail();
    this.g.save(); this.g.translate(0, -this.top);
    this.crosses = [];
    this.draw(clock.paused ? 0 : dt); // 線の太さは、止めた時のまま
    this.g.restore();
    this.fade();
    this.explain();
  }

  // 図の全体が画面より高いとき、はみ出す分だけスクロールできるようにする。描く面は画面の大きさのまま、中身だけをずらす
  private stretch(more: number): void {
    const px = `${Math.ceil(more)}px`;
    if (this.rest.style.height !== px) { this.rest.style.height = px; this.box.tabIndex = more ? 0 : -1; }
    this.top = more ? Math.min(this.box.scrollTop, more) : 0;
  }
  // 上の見出しと下の凡例に、スクロールした中身が重ならないように消す
  private fade(): void {
    const { g } = this, more = this.rest.offsetHeight, foot = this.w < 700 ? 58 : 38;
    const wipe = (from: number, to: number, y: number, h: number) => {
      const c = g.createLinearGradient(0, from, 0, to); c.addColorStop(0, "#000"); c.addColorStop(1, "transparent");
      g.globalCompositeOperation = "destination-out"; g.fillStyle = c; g.fillRect(0, y, this.w, h); g.globalCompositeOperation = "source-over";
    };
    if (this.top > 0) wipe(46, 60, 0, 60);
    if (more - this.top > 1) wipe(this.h - foot + 6, this.h - foot - 8, this.h - foot - 8, foot + 8);
  }

  // なくなった丸を片付ける。ゲストなら、出ていく様子を残す
  private sweep(): void {
    for (const [id, b] of this.bodies) {
      if (this.model.nodes.has(id)) continue;
      if (id[0] === "g") this.ghosts.push({ x: b.x, y: b.y, r: b.r, label: this.labels.get(id) ?? "", at: performance.now() });
      this.bodies.delete(id); this.labels.delete(id);
    }
    for (const n of this.model.nodes.values()) if (n.kind === "guest") this.labels.set(n.id, n.label);
  }
  private labels = new Map<string, string>();

  // 起動したゲストは、画面の左の外から入ってきて、いつもの場所に着く
  private sail(): void {
    if (this.still.matches) return;
    for (const [id, at] of this.model.arrived) {
      const b = this.bodies.get(id), t = (performance.now() - at) / SAIL;
      if (!b || t >= 1) continue;
      this.moored.set(id, { x: b.x, y: b.y });
      const e = 1 - (1 - t) ** 3; // だんだん遅くなって着く
      b.y += Math.sin(t * Math.PI) * -34; b.x = -60 + (b.x + 60) * e;
    }
  }

  // 入港の航跡と、着いたときの波紋。出港は、縮みながら右へ消える
  private harbor(): void {
    const { g } = this, now = performance.now(), text = (s: string, x: number, y: number, a: number, c: string) => {
      g.globalAlpha = a; g.font = "600 13px system-ui, sans-serif"; g.textAlign = "center"; g.textBaseline = "middle"; g.lineJoin = "round"; g.lineWidth = 4; g.strokeStyle = "#070b14";
      g.strokeText(s, x, y); g.fillStyle = c; g.fillText(s, x, y);
    };
    for (const [id, at] of this.model.arrived) {
      const b = this.bodies.get(id), age = now - at, t = age / SAIL;
      if (!b || age > STAY) continue;
      if (!this.still.matches) {
        g.strokeStyle = g.fillStyle = COLOR.guest;
        if (t < 1) {
          const w = g.createLinearGradient(Math.max(0, b.x - 420), 0, b.x, 0);
          w.addColorStop(0, "rgba(77,225,193,0)"); w.addColorStop(1, "rgba(77,225,193,.55)");
          g.globalAlpha = 1 - t * 0.6; g.strokeStyle = w; g.lineCap = "round";
          for (const k of [-1, 1]) { // 八の字に広がる航跡
            g.lineWidth = 2; g.beginPath(); g.moveTo(b.x - b.r * 0.4, b.y + k * b.r * 0.8); g.lineTo(b.x - 60 - 360 * (1 - t), b.y + k * (b.r + 22 + 46 * (1 - t))); g.stroke();
          }
        } else for (const lag of [0, 260, 520]) {
          const k = (age - SAIL - lag) / 1300;
          if (k <= 0 || k >= 1) continue;
          g.strokeStyle = COLOR.guest; g.globalAlpha = 0.7 * (1 - k); g.lineWidth = 2; g.beginPath(); g.arc(b.x, b.y, b.r + 70 * k, 0, TAU); g.stroke();
        }
      }
      if (t >= 1 || this.still.matches) text(T("起動しました"), b.x, b.y - b.r - 16, Math.min(1, (STAY - age) / 800), "#a8f5e2");
    }
    this.ghosts = this.ghosts.filter(o => now - o.at < 2400);
    for (const o of this.ghosts) {
      const t = (now - o.at) / 2400, x = o.x + (this.still.matches ? 0 : 90 * t * t), r = o.r * (1 - 0.6 * t);
      g.globalAlpha = 0.8 * (1 - t); g.lineWidth = 2; g.strokeStyle = COLOR.rest; g.setLineDash([4, 5]);
      g.beginPath(); g.arc(x, o.y, r, 0, TAU); g.stroke(); g.setLineDash([]);
      text(T`${o.label} が止まりました`, x, o.y + o.r + 16, 1 - t * t, "#b7c2d6");
    }
    g.globalAlpha = 1;
  }

  // 一番上がインターネット、その下にブリッジごとの枠。丸はそれぞれの枠に置く
  private deckLayout(dt: number): void {
    const { nodes, edges, ports } = this.model, { model, g } = this;
    const home = new Map<string, string>(); // LAN の相手は、最後に通信したブリッジの枠に置く。ホストがルーティングしていれば、その先の枠
    const all = new Set([...ports.values()].flat().map(p => p.bridge || T("不明")));
    for (const nd of nodes.values()) {
      if (nd.kind === "guest" || nd.kind === "wan" || nd.kind === "rest") continue;
      let br = "", at = -Infinity;
      for (const e of edges.values()) if (e.a === nd.id || e.b === nd.id) for (const [b, t] of e.bridges) if (t > at) { br = b; at = t; }
      if (br) { br = nd.kind === "lan" ? model.hostOn(nd.ip) ?? model.beyond(br, nd.ip) : br; home.set(nd.id, br); all.add(br); }
    }
    for (const b of [...all]) all.add(model.beyond(b, "")); // 出口になる枠は、ゲストがいなくても出す
    const exits = new Map(model.exits().map(e => [e.bridge, e])), some = [...all][0] ?? "net";
    const quiet = model.silent().filter(q => q.gateway).map(q => ({ ip: q.ip, bridge: ports.get(`g${q.vmid}`)?.find(p => p.nic === q.nic)?.bridge }));
    const nets: Net[] = [...all].map(id => {
      const e = exits.get(id), gw = model.beyond(id, "") !== id || !!e?.ip && e.ip === e.gateway;
      const lost = quiet.find(q => q.bridge === id); // ホストに IP がなく、ゲートウェイが応答しない網。札だけを出し、ルーターにはつながない
      return { id, nic: model.outlet(id), leg: e?.ip || model.routed(id) ? { ip: e?.ip || model.hostIp(id) || (gw ? e?.gateway : "") || "", gw } : lost && !model.outlet(id) ? { ip: lost.ip, gw: true, dead: true } : undefined };
    });
    // ホスト自身の IP が相手なら、丸は置かず、線をホストの札（GW・IP）で終わらせる。札が出るのは、足が 2 つ以上あるとき
    const legs = new Set(nets.filter(n => n.leg && !n.leg.dead).map(n => n.id)), many = nets.filter(n => n.leg).length > 1;
    this.hosts.clear();
    for (const nd of nodes.values()) { const on = nd.kind === "lan" ? model.hostOn(nd.ip) : undefined; if (on && many && legs.has(on)) this.hosts.set(nd.id, on); }
    const rows = new Map<string, string[]>(), guests: GNode[] = [];
    for (const nd of nodes.values()) {
      if (nd.kind === "guest") { guests.push(nd); continue; }
      if (this.hosts.has(nd.id)) continue;
      const d = nd.kind === "wan" || nd.kind === "rest" ? "net" : home.get(nd.id) ?? some, l = rows.get(d);
      if (l) l.push(nd.id); else rows.set(d, [nd.id]);
    }
    guests.sort((a, b) => Number(a.id.slice(1)) - Number(b.id.slice(1)));
    const who = guests.map(x => ({ id: x.id, on: seat(this.bridgesOf(x.id), this.place) }));
    // 相手の数は、減ってもしばらく覚えておく。増減のたびに、枠の高さが変わらないように
    const now = clock.now();
    for (const id of all) { const n = rows.get(id)?.length ?? 0, had = this.hold.get(id); if (!had || n >= had.n || now - had.at > 60000) this.hold.set(id, { n, at: now }); }
    const hold = new Map([...all].map(id => [id, this.hold.get(id)!.n]));
    const key = JSON.stringify([this.w, this.h, nets, who, [...hold], [...rows].filter(([d]) => d !== "net").map(([d, l]) => [d, [...l].sort()])]); // 変わったときだけ計算する
    if (!this.plan || this.planKey !== key) { this.plan = arrange(this.w, this.h, nets, who, rows, hold); this.planKey = key; }
    const plan = this.plan, spots = new Map(plan.spots);
    this.decks = plan.decks; this.router = plan.router; this.stretch(Math.max(0, plan.height - this.h));
    for (const [id, on] of this.hosts) { const l = this.decks.find(d => d.id === on)?.leg; if (l) spots.set(id, { x: l.x, y: l.y }); }
    this.signs.clear();
    for (const d of this.decks) if (d.nic) {
      const ips = exitText(exits.get(d.id)), up = model.uplinks(d.id), name = up.length ? up.join(T("、")) : T`${d.id} の出口`;
      g.font = EXIT_IP; const wide = g.measureText(ips).width;
      g.font = EXIT_NAME; this.signs.set(d.id, { x: d.nic.x, y: d.nic.y - (ips ? 18 : 10), w: Math.max(wide, g.measureText(name).width) + 24, name, ips });
    }
    const net = this.decks[0], ids = (rows.get("net") ?? []).sort(), per = Math.max(1, Math.floor((this.w - 120) / 150)), count = Math.ceil(ids.length / per);
    ids.forEach((id, i) => {
      const row = Math.floor(i / per), len = Math.min(per, ids.length - row * per);
      spots.set(id, { x: 60 + (this.w - 120) * (i % per + 0.5) / len, y: net.y + net.h * (row + 0.62) / (count + 0.25) });
    });
    // 相手が多いときは、通信量の多いものだけに名前を付ける。ほかは選ぶか重ねると出る
    const outer = [...rows.get("net") ?? []].sort((a, b) => nodes.get(b)!.bps - nodes.get(a)!.bps);
    const loops = new Set([...this.model.loops.values()].flatMap(l => [l.x, l.y]));
    this.quiet = new Set(outer.length > 14 ? outer.slice(8).filter(id => !loops.has(id)) : []);
    this.sweep();
    const k = 1 - Math.exp(-dt * 4);
    for (const nd of nodes.values()) {
      const s = spots.get(nd.id) ?? { x: this.w / 2, y: this.h / 2 }, lv = level(nd.bps);
      let b = this.bodies.get(nd.id);
      if (!b) this.bodies.set(nd.id, b = { ...s, vx: 0, vy: 0, r: 4, phase: hash(nd.id + "~") * TAU, born: this.time });
      if (this.hosts.has(nd.id)) { b.x = s.x; b.y = s.y; b.r = 10; b.vx = b.vy = 0; continue; }
      const float = this.still.matches ? 0 : 2;
      b.x += (s.x + Math.cos(this.time * 0.6 + b.phase) * float - b.x) * k;
      b.y += (s.y + Math.sin(this.time * 0.5 + b.phase) * float - b.y) * k;
      b.r += ((nd.kind === "guest" ? 16 + 9 * this.weight(nd) : 5 + 7 * lv) - b.r) * Math.min(1, dt * 3);
      b.vx = b.vy = 0;
    }
    const feet = new Set<string>();
    for (const g of who) for (const br of g.on.slice(1)) {
      const id = footId(g.id, br), p = spots.get(id); let b = this.feet.get(id);
      if (!p) continue;
      feet.add(id);
      if (!b) this.feet.set(id, b = { ...p, vx: 0, vy: 0, r: 7, phase: hash(id) * TAU, born: this.time });
      b.x += (p.x - b.x) * k; b.y += (p.y - b.y) * k;
    }
    for (const id of this.feet.keys()) if (!feet.has(id)) this.feet.delete(id);
    this.pins.clear(); for (const g of who) this.pin(g.id);
  }

  // ゲストがつながるブリッジ。NIC の番号の順
  private bridgesOf(id: string): string[] {
    return [...new Set([...this.model.ports.get(id) ?? []].sort((a, b) => a.nic.localeCompare(b.nic, "en", { numeric: true })).map(p => p.bridge || T("不明")))];
  }
  place = 0; // 本体を、何番目の NIC の側に置くか（0 から）
  places(): number { return Math.max(1, ...[...this.model.ports.keys()].map(id => this.bridgesOf(id).length)); }

  // 線の出どころ。ブリッジの図では、そのブリッジにある足か、本体に付けた NIC の丸。ほかは本体
  private end(id: string, bridge?: string, nic?: string): Body | undefined {
    if (this.mode !== "deck" || !bridge) return this.bodies.get(id);
    const l = this.buds(id).filter(b => b.bridge === bridge);
    return this.feet.get(footId(id, bridge)) ?? l.find(b => b.nic === nic) ?? l[0] ?? this.bodies.get(id);
  }
  // その線が、いま通っているブリッジ。両側のゲストがどちらもつながるブリッジが 2 つあれば、別々の線にする
  private lanes(e: Edge): { br?: string; ab: number; ba: number }[] {
    if (this.mode !== "deck") return [{ ab: e.ab, ba: e.ba }];
    const on = (id: string) => this.model.nodes.get(id)?.kind === "guest" ? (this.model.ports.get(id) ?? []).map(p => p.bridge ?? "") : undefined, a = on(e.a), b = on(e.b);
    const both = a && b ? [...e.bridges.keys()].filter(x => a.includes(x) && b.includes(x)) : [];
    if (both.length) return both.sort().map(br => ({ br, ab: e.over.get(br)?.ab ?? 0, ba: e.over.get(br)?.ba ?? 0 }));
    return [{ br: this.latest(e), ab: e.ab, ba: e.ba }];
  }
  private latest(e: Edge, on?: string[]): string {
    let br = "", at = -Infinity;
    for (const [b, t] of e.bridges) if (t > at && (!on || on.includes(b))) { br = b; at = t; }
    return br;
  }
  // 線の端。ゲストなら、その線が通るブリッジにあるほう。経路の先が別のブリッジなら、自分の側のブリッジ
  private tip(e: Edge, id: string, br?: string): Body | undefined {
    if (this.model.nodes.get(id)?.kind !== "guest") return this.bodies.get(id);
    const on = (this.model.ports.get(id) ?? []).map(p => p.bridge ?? "");
    const at = br && on.includes(br) ? br : this.latest(e, on);
    return this.end(id, at, this.model.nicOf(e, id, at));
  }

  // ゲストの丸の大きさ（0〜1）。CPU の使用率で決め、分からなければ通信量で決める
  private weight(n: GNode): number {
    const l = this.model.load(n.id, clock.now());
    return l ? grow(l.part) : Math.min(1, level(n.bps));
  }

  private drawDecks(): void {
    const { g } = this;
    g.textBaseline = "middle"; g.textAlign = "left";
    for (const d of this.decks) {
      const net = d.id === "net", c = net ? COLOR.wan : COLOR.lan;
      g.beginPath(); g.roundRect(d.x, d.y, d.w, d.h, 12);
      g.globalAlpha = 0.06; g.fillStyle = c; g.fill();
      g.globalAlpha = 0.4; g.strokeStyle = c; g.lineWidth = 1; g.stroke(); g.globalAlpha = 1;
      if (net) { g.fillStyle = c; g.font = "600 15px system-ui, sans-serif"; g.fillText(T("インターネット"), 34, d.y + 22); }
    }
    const r = this.router;
    if (r) this.drawRouter(r);
    this.tethers();
  }

  private drawRouter(r: NonNullable<Plan["router"]>): void {
    const { g } = this;
    g.beginPath(); g.roundRect(r.x, r.y, r.w, r.h, 10); g.fillStyle = "#14122b"; g.globalAlpha = this.idle() ? 0.45 : 1; g.fill(); g.strokeStyle = ROUTER; g.lineWidth = 1.2; g.stroke();
    for (const d of this.decks) if (d.leg && !d.leg.dead) { // ホストの足から、ルーターへ。中継しない足は、点線
      const off = this.model.noForward(d.id); g.setLineDash(off ? [2, 4] : []);
      g.globalAlpha = off ? 0.35 : 0.6; g.beginPath(); g.moveTo(d.leg.x, d.leg.y); g.lineTo(d.leg.x < r.x ? r.x : r.x + r.w, d.leg.y); g.stroke();
    }
    g.globalAlpha = 1; g.setLineDash([]);
  }
  // ホストが、どの網の間も中継しない設定か
  private idle(): boolean { const l = this.decks.filter(d => d.leg && !d.leg.dead); return l.length > 0 && l.every(d => this.model.noForward(d.id)); }

  // 本体にくっつける、NIC の小さな丸。NIC の数だけ、番号の順に、本体の上側に並べる。
  // つなぎ先が 2 つ以上あれば、いまいる枠の NIC を、ルーターのある側に付ける。逆だと、線が本体とほかの NIC の上を通り、そこから出ているように見える
  private pins = new Map<string, Bud[]>();
  private buds(who: string): Bud[] { return this.pins.get(who) ?? []; }
  private pin(who: string): void {
    const b = this.bodies.get(who), l = [...this.model.ports.get(who) ?? []].sort((a, b) => a.nic.localeCompare(b.nic, "en", { numeric: true }));
    if (!b) return;
    const on = this.bridgesOf(who), home = on[Math.min(this.place, on.length - 1)];
    if (on.length > 1) {
      const here = (p: Port) => Number((p.bridge || T("不明")) === home);
      l.sort((a, b) => here(b) - here(a)); // 番号の順は保たれる
      if ((this.decks.find(d => d.id === home)?.side ?? 0) < 0) l.reverse();
    }
    const from = l.length > 3 ? -200 : -152, step = l.length > 1 ? (-180 - 2 * from) / (l.length - 1) : 0;
    this.pins.set(who, l.map((p, i) => {
      const t = (l.length > 1 ? from + step * i : b.x < this.w / 2 ? -40 : -140) * Math.PI / 180, ux = Math.cos(t), uy = Math.sin(t); // 1 枚なら、真ん中のルーターの側に付ける
      return { ...b, nic: p.nic, bridge: p.bridge || T("不明"), x: b.x + ux * (b.r + BUD), y: b.y + uy * (b.r + BUD), r: BUD, ux, uy };
    }));
  }
  private drawBuds(who: string, lit: boolean): void {
    const { g } = this, l = this.buds(who);
    g.globalAlpha = lit ? 1 : 0.25;
    for (const n of l) {
      g.beginPath(); g.arc(n.x, n.y, BUD, 0, TAU); g.fillStyle = "#0c2430"; g.fill(); g.strokeStyle = COLOR.guest; g.lineWidth = 1.6; g.stroke();
      g.beginPath(); g.arc(n.x, n.y, 1.7, 0, TAU); g.fillStyle = COLOR.guest; g.fill();
      if (l.length < 2 || l.length > 5) continue; // 1 枚なら名前は要らない。多いときは、重ねると出る一覧に任せる
      const top = Math.abs(n.ux) < 0.35;
      g.textAlign = top ? "center" : n.ux < 0 ? "right" : "left"; g.textBaseline = "middle"; g.lineJoin = "round"; g.font = "600 11px system-ui, sans-serif"; g.lineWidth = 4; g.strokeStyle = "#070b14";
      const x = top ? n.x : n.x + Math.sign(n.ux) * (BUD + 4), y = top ? n.y - BUD - 8 : n.y;
      g.strokeText(n.nic, x, y); g.fillStyle = "#c9f3e8"; g.fillText(n.nic, x, y);
    }
    g.globalAlpha = 1;
  }
  // 選ぶか重ねたゲストだけ、くっつけた丸と足を点線で結ぶ。同じ NIC という印で、通信の道ではないので、ルーターの手前に描く
  private tethers(): void {
    const { g } = this, focus = this.hover ?? this.selected;
    g.setLineDash([2, 6]); g.lineDashOffset = this.still.matches ? 0 : -this.time * 8; g.strokeStyle = COLOR.guest; g.lineWidth = 1.6; g.globalAlpha = 0.7;
    for (const [id, f] of this.feet) {
      if (focus && id.startsWith(`${focus}@`)) for (const b of this.buds(focus)) if (footId(focus, b.bridge) === id) { g.beginPath(); g.moveTo(b.x, b.y); g.lineTo(f.x, f.y); g.stroke(); }
    }
    g.lineDashOffset = 0; g.setLineDash([]); g.globalAlpha = 1;
  }

  // 線の上に重ねる札と、名前の行
  private drawTags(): void {
    const { g } = this, r = this.router;
    const put = (s: string, x: number, y: number, font: string, fill: string, align: CanvasTextAlign = "center", max?: number) => {
      g.font = font; g.textAlign = align; g.textBaseline = "middle"; g.lineJoin = "round"; g.lineWidth = 4; g.strokeStyle = "#0a1020"; g.strokeText(s, x, y, max); g.fillStyle = fill; g.fillText(s, x, y, max);
    };
    if (r) {
      const off = this.idle(), x = r.x + r.w / 2;
      for (const [i, s] of [T("カーネル"), T("ルーター")].entries()) if (r.h > 60 || !i) put(s, x, r.y + 16 + 15 * i, "600 12px system-ui, sans-serif", off ? "#8d88ad" : "#cfc8ff");
      if (off && r.h > 80) put(T("転送オフ"), x, r.y + 50, "600 11.5px system-ui, sans-serif", "#ffc46b", "center", r.w - 4);
      if (off && r.h > 120) for (const [i, s] of ["net.ipv4.", "ip_forward=0"].entries()) put(s, x, r.y + 67 + 12 * i, "9.5px ui-monospace, 'SF Mono', Consolas, monospace", "#c9ad7a", "center", r.w - 4); // 帯が細いので 2 行に分ける
    }
    for (const p of this.signs.values()) {
      const h = p.ips ? 40 : 24;
      g.beginPath(); g.roundRect(p.x - p.w / 2, p.y - h / 2, p.w, h, 8);
      g.fillStyle = "#0d1526"; g.fill(); g.strokeStyle = "#7f8da6"; g.lineWidth = 1.2; g.stroke();
      g.textAlign = "center"; g.textBaseline = "middle"; g.fillStyle = "#e8eefa"; g.font = EXIT_NAME; g.fillText(p.name, p.x, p.y + (p.ips ? -9 : 0.5));
      g.font = EXIT_IP; g.fillStyle = "#ffc39a"; g.fillText(p.ips, p.x, p.y + 9);
    }
    const focus = this.hover ?? this.selected, lit = new Set([...this.hosts].filter(([id]) => id === focus).map(([, on]) => on));
    for (const d of this.decks) {
      if (d.id === "net") continue;
      const kind = this.model.kindOf(d.id), open = this.open.has(d.id), x = d.x + (d.side > 0 && d.leg ? 28 : 14), name = "600 14px system-ui, sans-serif";
      if (d.leg) { // GW は、この網のゲートウェイがホストであること。IP は、ホストが持つだけのもの
        const { x: lx, y: ly, gw, ip, dead } = d.leg;
        g.beginPath(); g.roundRect(lx - 17, ly - 10, 34, 20, 10); g.fillStyle = gw ? "#1b2a5c" : "#0d1526"; g.fill(); g.strokeStyle = dead ? LOST : COLOR.lan; g.lineWidth = lit.has(d.id) ? 2.4 : 1.2; g.stroke();
        g.textAlign = "center"; g.textBaseline = "middle"; g.fillStyle = dead ? "#ff9aa5" : "#dbe3ff"; g.font = "600 11px system-ui, sans-serif"; g.fillText(gw ? "GW" : "IP", lx, ly + 0.5);
        put(ip, d.x + d.w - 12, d.y + 17, SMALL_IP, "#aebcf0", "right"); // IP は、名前の行の右端に書く
      }
      put(`${open ? "▾" : "▸"} ${d.id}`, x, d.y + 17, name, COLOR.lan, "left");
      const at = x + g.measureText(`▸ ${d.id}`).width + 8, room = d.x + d.w - at - (d.leg ? 112 : 12);
      if (!open && kind.length && room > 50) { // 閉じているときは、種類だけ
        g.font = "11.5px system-ui, sans-serif"; const s = kind[0].replace(/ ?[（(].*/, "");
        if (g.measureText(s).width <= room) put(s, at, d.y + 17.5, "11.5px system-ui, sans-serif", "#93a1ba", "left");
      }
    }
  }

  // 開いたブリッジの詳細。丸より上に描く
  private drawDetails(): void {
    const { g } = this;
    g.font = "12px system-ui, sans-serif"; g.textAlign = "left"; g.textBaseline = "middle";
    for (const d of this.decks) {
      const kind = this.open.has(d.id) ? this.model.kindOf(d.id) : [], x = d.x + (d.side > 0 && d.leg ? 28 : 14);
      if (!kind.length) continue;
      const w = Math.max(...kind.map(s => g.measureText(s).width)) + 20;
      g.beginPath(); g.roundRect(x - 4, d.y + 30, w, 17 * kind.length + 9, 7); g.fillStyle = "rgba(15,24,48,.95)"; g.fill(); g.strokeStyle = "#4a62a0"; g.lineWidth = 1; g.stroke();
      g.fillStyle = "#d3dcf2"; kind.forEach((s, i) => g.fillText(s, x + 6, d.y + 43 + 17 * i));
    }
  }

  private outside(bridge: string, e: Edge): string {
    const n = [e.a, e.b].map(id => this.model.nodes.get(id)).find(n => n && n.kind !== "guest");
    return this.model.beyond(bridge, n?.ip ?? "");
  }
  // ルーターの中の、その足の高さの点
  private hub(d: Deck): Point | undefined {
    const r = this.router;
    return r && d.leg && !d.leg.dead ? { x: r.x + r.w / 2, y: d.leg.y } : undefined;
  }
  // ブリッジの図で、from から to までに通る所。同じ枠の中など、まっすぐ届くときは空
  private stops(e: Edge, from: string, br = this.latest(e)): Point[] {
    if (this.mode !== "deck") return [];
    const { nodes, ports } = this.model, deck = (id?: string) => this.decks.find(d => d.id === id), kind = (id: string) => nodes.get(id)?.kind;
    const cross = (a?: Deck, b?: Deck): Point[] | undefined => { const p = a && this.hub(a), q = b && this.hub(b); return p && q && a !== b ? [a!.leg!, p, q, b!.leg!] : undefined; };
    if (kind(e.a) === "guest" && kind(e.b) === "guest") {
      const on = (id: string) => (ports.get(id) ?? []).map(p => p.bridge ?? ""), l = between(on(from), on(from === e.a ? e.b : e.a), e.bridges, id => !!deck(id)?.leg);
      return l && cross(deck(l[0]), deck(l[1])) || [];
    }
    const peer = kind(e.a) === "guest" ? e.b : e.a, out = this.outside(br, e), sign = this.signs.get(out);
    if (kind(peer) === "cast") return [];
    const over = out !== br ? cross(deck(br), deck(out)) ?? [] : [], up = (kind(peer) === "wan" || kind(peer) === "rest") && sign ? sign : undefined;
    // ルーターから外へ出るものは、枠の縁に沿って出口の札へ。枠の中を横切ると、ゲストの上を通る
    if (this.hosts.has(peer)) over.pop(); // 線の終わりが、その札
    const l = [...over, ...up && over.length ? [{ x: over[3].x, y: up.y }] : [], ...up ? [{ x: up.x, y: up.y }] : []];
    return from === peer ? l.reverse() : l;
  }
  // from から出る側の道。行きと帰りが重ならないように、少しずらす
  private track(e: Edge, from: string, br?: string, shift = from === e.a ? -3 : 3): Track | undefined {
    const a = this.tip(e, from, br), b = this.tip(e, from === e.a ? e.b : e.a, br);
    if (!a || !b) return;
    const l = this.stops(e, from);
    if (!l.length) return Track.curve(a, b, bend(a, b));
    const lane = shift + (hash(e.id) - 0.5) * 7;
    return Track.through([a, ...l.map(p => ({ x: p.x + lane, y: p.y + lane })), b]);
  }

  // ゲストは中央、相手は外側。通信量の多い相手ほど大きく、中央に寄る
  private layout(dt: number): void {
    const { nodes, edges } = this.model;
    const cx = this.w / 2, cy = this.h / 2, R = Math.min(this.w, this.h) / 2;
    const sx = Math.min(1.7, Math.max(1, this.w / this.h)); // 横長の画面では横に広げる
    this.sweep();
    const guests = [...nodes.values()].filter(n => n.kind === "guest").length;
    for (const n of nodes.values()) {
      if (this.bodies.has(n.id)) continue;
      const a = hash(n.id) * TAU, d = n.kind === "guest" ? 0.25 : 0.95;
      this.bodies.set(n.id, { x: cx + Math.cos(a) * R * d * sx, y: cy + Math.sin(a) * R * d, vx: 0, vy: 0, r: 4, phase: hash(n.id + "~") * TAU, born: this.time });
    }
    const list = [...nodes.values()].map(n => ({ n, b: this.bodies.get(n.id)! }));
    for (const { n, b } of list) {
      const lv = level(n.bps), guest = n.kind === "guest";
      const size = guest ? 24 + 20 * this.weight(n) : 6 + 15 * lv;
      b.r += (size - b.r) * Math.min(1, dt * 3);
      const want = guest ? (guests > 1 ? 0.24 : 0) : 0.82 - 0.24 * lv;
      const dx = (b.x - cx) / sx, dy = b.y - cy, dist = Math.hypot(dx, dy) || 1;
      const pull = (want * R - dist) * (guest ? 9 : 4);
      b.vx += (dx / dist) * pull * dt * sx; b.vy += (dy / dist) * pull * dt;
      if (!this.still.matches) { // 常にゆっくり漂う
        b.vx += Math.cos(this.time * 0.5 + b.phase) * 9 * dt;
        b.vy += Math.sin(this.time * 0.4 + b.phase * 1.7) * 9 * dt;
      }
      for (const o of list) {
        if (o.b === b) continue;
        const ox = b.x - o.b.x, oy = b.y - o.b.y, od = Math.hypot(ox, oy) || 1;
        const room = b.r + o.b.r + (guest && o.n.kind === "guest" ? 170 : 74);
        if (od < room) { const f = (room - od) * 7 * dt; b.vx += (ox / od) * f; b.vy += (oy / od) * f; }
      }
    }
    for (const e of edges.values()) { // 相手を、話しているゲストの側に寄せる
      const a = this.bodies.get(e.a), b = this.bodies.get(e.b);
      if (!a || !b) continue;
      const k = 0.35 * dt;
      a.vx += (b.x - a.x) * k; a.vy += (b.y - a.y) * k;
      b.vx += (a.x - b.x) * k; b.vy += (a.y - b.y) * k;
    }
    for (const l of this.model.loops.values()) { // 出口と戻り口を、弧でつなぎやすい近さに寄せる
      const x = this.bodies.get(l.x), y = this.bodies.get(l.y);
      if (!x || !y) continue;
      const dx = y.x - x.x, dy = y.y - x.y, d = Math.hypot(dx, dy) || 1, f = (d - 300) * 0.9 * dt;
      x.vx += dx / d * f; x.vy += dy / d * f; y.vx -= dx / d * f; y.vy -= dy / d * f;
      const top = this.apex.get(l.id);
      if (!top) continue;
      for (const { n, b } of list) { // 弧の文字の周りは空ける
        if (n.id === l.x || n.id === l.y || n.kind === "guest") continue;
        const ox = (b.x - top.x) / 1.5, oy = b.y - top.y, od = Math.hypot(ox, oy) || 1; // 文字は横長
        if (od < 95) { const p = (95 - od) * 22 * dt; b.vx += ox / od * p * 1.5; b.vy += oy / od * p; }
      }
    }
    const damp = Math.exp(-dt * 2.6);
    for (const { b } of list) {
      b.vx *= damp; b.vy *= damp;
      b.x = Math.min(this.w - 60, Math.max(60, b.x + b.vx * dt));
      b.y = Math.min(this.h - 40, Math.max(34, b.y + b.vy * dt));
    }
  }

  private draw(dt: number): void {
    const { g } = this, focus = this.hover ?? this.selected;
    g.clearRect(0, this.top, this.w, this.h);
    if (this.mode === "deck") this.drawDecks(); else this.rings();
    for (const id of this.shown.keys()) if (!this.model.edges.has(id.split("@")[0])) this.shown.delete(id);
    g.globalCompositeOperation = "lighter";
    const rel = focus ? this.model.related(focus) : null;
    for (const e of this.model.edges.values()) this.edge(e, dt, !rel || rel.edges.has(e.id));
    this.ripples(focus);
    g.globalCompositeOperation = "source-over";
    if (!this.model.zeros.size) this.tagAt.clear();
    for (const z of this.model.zeros.values()) this.zero(z, !rel || rel.nodes.has(z.from) && rel.nodes.has(z.to));
    g.globalCompositeOperation = "source-over";
    if (this.mode === "deck") this.drawTags();
    const now = clock.now();
    for (const p of this.model.paths.values()) {
      if (this.model.lost(p) && now - p.seen < 9000) this.lost(p, !rel || rel.nodes.has(p.a) && rel.nodes.has(p.b), `${this.named(p.a)} → ${this.named(p.b)}  ${p.name}`,
        () => [T`${this.named(p.via)} に入ったあと、出ていくのが見えません。FW や経路の設定で止まっている可能性があります`]);
    }
    for (const e of this.model.edges.values()) { // ゲストの間で止まり、相手に届いていない接続
      const from = this.model.stuck(e, now) ?? [];
      for (const f of from) {
        const l = this.stops(e, f), a = this.tip(e, f), b = this.tip(e, f === e.a ? e.b : e.a), stop = this.stop(e.asks?.get(f), now), lit = !rel || rel.edges.has(e.id);
        const side = Math.sign((l[1]?.x ?? 0) - (l[0]?.x ?? 0)), part = (p: Point, q: Point, t: number) => ({ x: p.x + (q.x - p.x) * t, y: p.y + (q.y - p.y) * t });
        let way: Track | undefined, half = from.length > 1 ? 0.4 : 0.5;
        if (a && b && l.length > 1) { // ルーターを通るはずのもの。送る側の FW なら GW の手前、受ける側の FW なら相手の手前、ほかはルーターの中で止める
          way = Track.through(stop?.at === "out" ? [a, part(a, l[0], 0.62)] : stop?.at === "in" ? [a, ...l, part(l[l.length - 1], b, 0.38)] : [a, l[0], { x: l[1].x - side * (from.length > 1 ? 13 : 0), y: l[1].y }]);
        } else if (stop?.at) half = { out: 0.25, host: half, in: 0.72 }[stop.at];
        const to = f === e.a ? e.b : e.a, ask = e.asks?.get(f), a1 = this.named(f), b1 = this.named(to);
        this.lost({ id: e.id + f, from: f, via: to }, lit, `${a1} → ${b1}${ask ? `  ${ask.proto.toUpperCase()}/${ask.port}` : ""}`, () => [whyStopped(a1, b1, stop)], half, way, a && b ? [a, b] : undefined);
        const at = way?.at(1) ?? (a && b ? along(a, b, half) : undefined);
        if (at && stop?.at && lit) this.notes.push({ x: at[0], y: at[1] + 17, s: stop.at === "host" ? T("ホストの FW") : T`PVE の FW（${this.model.nodes.get(stop.at === "out" ? f : f === e.a ? e.b : e.a)?.label ?? ""}）` });
      }
    }
    this.deaf(rel);
    for (const s of this.model.stops.values()) if (now - s.at < 2300) this.lost(s, !rel || rel.nodes.has(s.from) && rel.nodes.has(s.via), `${this.named(s.from)} → ${this.named(s.via)}`, () => [T`Bridgedeck のブロックが、${this.named(s.via)} への接続を止めました`]); // ゲストの手前で止めた接続
    this.apex.clear();
    for (const l of this.model.loops.values()) this.loop(l, !rel || rel.nodes.has(l.a) && rel.nodes.has(l.b));
    const routers = new Set([...this.model.paths.values()].map(p => p.via));
    for (const n of this.model.nodes.values()) if (!this.hosts.has(n.id)) this.node(n, !rel || rel.nodes.has(n.id), routers.has(n.id));
    if (this.mode === "deck") for (const n of this.model.nodes.values()) if (n.kind === "guest") this.drawBuds(n.id, !rel || rel.nodes.has(n.id));
    if (this.mode === "deck") for (const [id, f] of this.feet) this.foot(id, f, !rel || rel.nodes.has(id.split("@")[0]));
    if (this.mode === "deck") this.drawDetails();
    this.noteTags();
    this.zeroTags();
    this.watched(now);
    this.harbor();
    for (const t of this.apex.values()) {
      g.font = "600 14px system-ui, sans-serif"; g.textAlign = "center"; g.textBaseline = "middle"; g.lineJoin = "round";
      g.globalAlpha = t.alpha; g.lineWidth = 5; g.strokeStyle = "#070b14"; g.strokeText(t.text, t.x, t.y);
      g.fillStyle = t.color; g.fillText(t.text, t.x, t.y); g.globalAlpha = 1;
    }
    const at = focus ? this.bodies.get(focus) : undefined;
    if (at) this.portLabels(at, this.model.ports.get(focus!) ?? [], this.model.load(focus!, now), this.model.wait(focus!, now), this.model.suspect(focus!, now));
  }

  private named(id: string): string { return this.model.nodes.get(id)?.label ?? id.slice(1); }
  private notes: { x: number; y: number; s: string }[] = []; // × に添える文字
  private noteTags(): void {
    const { g } = this, done: { x: number; y: number; s: string }[] = [];
    g.font = "600 11.5px system-ui, sans-serif"; g.textAlign = "center"; g.textBaseline = "middle"; g.lineJoin = "round";
    for (const { x, y, s } of this.notes) {
      if (done.some(d => d.s === s && Math.hypot(d.x - x, d.y - y) < 60)) continue; // 近くに同じ文字を重ねない
      done.push({ x, y, s }); g.lineWidth = 4; g.strokeStyle = "#070b14"; g.strokeText(s, x, y); g.fillStyle = "#ff9aa5"; g.fillText(s, x, y);
    }
    this.notes = [];
  }
  // ゲートウェイが ARP に答えないゲスト。通信は 1 つも出ないので、線の代わりに、ゲートウェイの手前で止まる赤い線を描く
  private deaf(rel: { nodes: Set<string> } | null): void {
    for (const q of this.model.silent()) {
      const id = `g${q.vmid}`, a = this.end(id, this.model.ports.get(id)?.find(p => p.nic === q.nic)?.bridge, q.nic), lit = !rel || rel.nodes.has(id);
      if (!q.gateway || !a) continue;
      const deck = this.mode === "deck" ? this.decks.find(d => d.id === this.model.ports.get(id)?.find(p => p.nic === q.nic)?.bridge) : undefined;
      const to = deck?.leg && (deck.leg.gw || deck.leg.ip === q.ip) ? deck.leg : deck && this.signs.get(deck.id) || (deck ? { x: deck.x + deck.w - 20, y: deck.y + deck.h / 2 } : { x: a.x, y: a.y - a.r - 62 });
      const d = Math.hypot(to.x - a.x, to.y - a.y) || 1, end = Math.max(a.r + 14, d - (deck?.leg ? 30 : 36)) / d;
      const way = new Track([a, { x: a.x + (to.x - a.x) * end, y: a.y + (to.y - a.y) * end }]), [x, y] = way.at(1);
      this.lost({ id: `${id}${q.nic}deaf`, from: id, via: id }, lit, T`${this.named(id)} のゲートウェイ ${q.ip} が応答しません`, () => [
        T`${this.named(id)}（${q.nic}）が ARP で聞いていますが、返事がありません。このままでは、外に何も送れません`,
        T("考えられる原因:"), ...[T("ゲートウェイの機器が止まっているか、ホストにその IP がない"), T("ゲストに設定したゲートウェイの IP が間違っている"), T("ゲストのつなぎ先のブリッジか VLAN が違う")].map(s => `– ${s}`)], 1, way);
      if (lit) this.notes.push({ x: Math.max(80, Math.min(x + (deck ? Math.sign(a.x - to.x) * 62 : 0), this.w - 80)), y: y + (deck ? 18 : -16), s: T`GW ${q.ip} が応答しません` });
    }
  }

  // 一斉送信が、同じブリッジのゲストへ広がる様子。一時停止の間は、くり返す。届くはずの範囲で、量は表さない
  private ripples(focus: string | null): void {
    const { g } = this, now = clock.now();
    for (const c of this.model.casts.values()) {
      const age = now - c.at, t = age > 1700 ? 2 : (age + clock.behind()) % 1700 / 1700, sender = this.end(c.from, c.bridge);
      if (t > 1 || !sender) continue;
      const id = castId(c.bridge), o = this.bodies.get(id) ?? sender;
      const a = focus && focus !== id && focus !== c.from ? 0.15 : 1;
      g.strokeStyle = g.fillStyle = "#b9c6dd"; g.lineCap = "round";
      if (!this.still.matches) { // 送り出す波紋
        g.globalAlpha = a * 0.5 * (1 - t); g.lineWidth = 1.4;
        for (const lag of [0, 0.18]) if (t > lag) { g.beginPath(); g.arc(o.x, o.y, o.r + 60 * (t - lag), 0, TAU); g.stroke(); }
      }
      for (const id of this.model.reach(c.from, c.bridge)) {
        const b = this.end(id, c.bridge);
        if (!b) continue;
        g.globalAlpha = a * 0.32 * (1 - t); g.lineWidth = 1; g.setLineDash([2, 6]);
        g.beginPath(); g.moveTo(o.x, o.y); g.lineTo(b.x, b.y); g.stroke(); g.setLineDash([]);
        if (this.still.matches) continue;
        if (t < 0.6) { // 粒が 1 つずつ届き、着いたら輪になる
          const k = t / 0.6; g.globalAlpha = a * 0.9;
          g.beginPath(); g.arc(o.x + (b.x - o.x) * k, o.y + (b.y - o.y) * k, 2.4, 0, TAU); g.fill();
        } else {
          const k = (t - 0.6) / 0.4; g.globalAlpha = a * 0.7 * (1 - k); g.lineWidth = 1.6;
          g.beginPath(); g.arc(b.x, b.y, b.r + 3 + 14 * k, 0, TAU); g.stroke();
        }
      }
    }
    g.globalAlpha = 1;
  }

  private rings(): void {
    const { g } = this, R = Math.min(this.w, this.h) / 2, sx = Math.min(1.7, Math.max(1, this.w / this.h));
    g.lineWidth = 1; g.strokeStyle = "rgba(132,160,210,.09)";
    for (const k of [0.24, 0.55, 0.86]) {
      g.beginPath(); g.ellipse(this.w / 2, this.h / 2, R * k * sx, R * k, 0, 0, TAU); g.stroke();
    }
  }

  private edge(e: Edge, dt: number, lit: boolean): void {
    const a = this.bodies.get(e.a), b = this.bodies.get(e.b);
    if (!a || !b || this.model.stuck(e, clock.now())?.length !== 0) return; // 届いたと分かるまで、つないで描かない
    for (const lane of this.lanes(e)) this.lane(e, lane, dt, lit);
  }
  private lane(e: Edge, { br, ab, ba }: { br?: string; ab: number; ba: number }, dt: number, lit: boolean): void {
    const key = br ? `${e.id}@${br}` : e.id, s = this.shown.get(key) ?? (clock.paused ? [level(ab), level(ba)] : [0, 0]), ease = (now: number, to: number) => now + (to - now) * Math.min(1, dt * (to > now ? 4 : 0.9)); // 消えるときはゆっくり
    s[0] = ease(s[0], level(ab)); s[1] = ease(s[1], level(ba));
    this.shown.set(key, s);
    const { g } = this;
    // 行きと帰りを、少し離した 2 本に分ける
    for (const [lv, rev] of [[s[0], false], [s[1], true]] as [number, boolean][]) {
      const way = this.track(e, rev ? e.b : e.a, br)!, color = COLOR[this.model.nodes.get(rev ? e.b : e.a)!.kind];
      g.strokeStyle = color; g.lineCap = "round"; g.lineJoin = "round";
      g.globalAlpha = (lit ? 1 : 0.18) * (0.2 + 0.3 * lv);
      g.lineWidth = 0.8 + 10 * lv * lv * (this.mode === "deck" ? 0.7 : 1);
      g.beginPath(); way.draw(g); g.stroke();
      if (lv < 0.03 || this.still.matches) continue;
      const n = Math.ceil(1 + lv * way.len / 34), speed = 0.1 + 0.38 * lv, r = 1.3 + 2 * lv;
      g.fillStyle = color; g.globalAlpha = lit ? 0.95 : 0.15;
      for (let i = 0; i < n; i++) {
        const [x, y] = way.at((this.time * speed + i / n + hash(e.id)) % 1);
        g.beginPath(); g.arc(x, y, r, 0, TAU); g.fill();
      }
    }
    g.globalAlpha = 1;
  }

  // ZeroWindow。送った側から相手へ、いつもの線の上に別の色で重ねる
  private zero(z: Zero, lit: boolean): void {
    const e = this.model.edges.get(z.from < z.to ? `${z.from}|${z.to}` : `${z.to}|${z.from}`), a = this.bodies.get(z.from), b = this.bodies.get(z.to);
    const age = clock.now() - z.at;
    if (!e || !a || !b || age > ZERO_TTL) return;
    const { g } = this, way = this.track(e, z.from)!, bent = this.stops(e, z.from).length > 0, fade = Math.min(1, (ZERO_TTL - age) / 1500) * (lit ? 1 : 0.18);
    g.strokeStyle = g.fillStyle = ZERO; g.lineCap = "butt"; g.lineWidth = 2.6; g.globalAlpha = 0.85 * fade;
    g.setLineDash([10, 6]); g.lineDashOffset = this.still.matches ? 0 : -this.time * 26;
    g.beginPath(); way.draw(g); g.stroke(); g.setLineDash([]); g.lineDashOffset = 0;
    g.globalAlpha = 1;
    // 札は、出口の札を避けて送った側に寄せる。丸の間に入らないときは、丸の上に出す
    const id = `${z.from}|${z.to}`, t = clearest(way.at.bind(way), 100, 24, this.solid(), bent ? 0.2 : 0.5, this.tagAt.get(id));
    this.tagAt.set(id, t);
    let [x, y] = way.at(t);
    if (Math.hypot(b.x - a.x, b.y - a.y) - a.r - b.r < 100) y = Math.min(a.y - a.r, b.y - b.r) - 16;
    this.tags.push({ x, y, fade });
  }
  private tagAt = new Map<string, number>(); // 札を置いた、線の上の場所
  // 丸とその下の名前、枠の見出し、先に置いた札がある所
  private solid(): Box[] {
    const l: Box[] = [], { nodes } = this.model, deck = this.mode === "deck";
    for (const [id, b] of [...this.bodies, ...deck ? this.feet : []]) {
      const guest = nodes.get(id)?.kind === "guest", pad = guest && deck ? BUD * 2 : 3;
      l.push({ x: b.x - b.r - pad, y: b.y - b.r - pad, w: (b.r + pad) * 2, h: (b.r + pad) * 2 });
      if (!this.quiet.has(id)) l.push({ x: b.x - 55, y: b.y + b.r + 3, w: 110, h: guest ? 50 : 34 });
    }
    if (deck) for (const n of this.pins.values()) for (const b of n) l.push({ x: b.x - 14, y: b.y - 9, w: 28, h: 18 });
    if (deck) for (const d of this.decks) l.push({ x: d.x, y: d.y, w: Math.min(d.w, 210), h: 34 });
    for (const t of this.tags) l.push({ x: t.x - 50, y: t.y - 12, w: 100, h: 24 });
    return l;
  }
  private tags: { x: number; y: number; fade: number }[] = [];
  private zeroTags(): void {
    const { g } = this;
    g.font = "600 13px system-ui, sans-serif"; g.textAlign = "center"; g.textBaseline = "middle";
    const w = g.measureText("ZeroWindow").width + 14;
    for (const { x, y, fade } of this.tags) {
      g.globalAlpha = fade; g.strokeStyle = ZERO; g.lineWidth = 1.2;
      g.beginPath(); g.roundRect(x - w / 2, y - 11, w, 22, 5); g.fillStyle = "#1d1230"; g.fill(); g.stroke();
      g.fillStyle = ZERO; g.fillText("ZeroWindow", x, y + 0.5);
    }
    this.tags = []; g.globalAlpha = 1;
  }

  // AI が見ているゲスト、止まった場所、直った道
  private watched(now: number): void {
    const m = this.ai(now), { g } = this;
    if (!m) return;
    const tag = (s: string, x: number, y: number, c: string, a = 1) => {
      g.globalAlpha = a; g.font = "600 13px system-ui, sans-serif"; g.textAlign = "center"; g.textBaseline = "middle"; g.lineJoin = "round"; g.lineWidth = 5; g.strokeStyle = "#070b14";
      g.strokeText(s, x, y); g.fillStyle = c; g.fillText(s, x, y); g.globalAlpha = 1;
    };
    for (const f of m.fixes) {
      const ids = f.path.map(v => `g${v}`), from = this.model.owner(f.to.client), to = this.model.owner(f.to.dst);
      if (!ids.length && from !== undefined) ids.push(`g${from}`);
      const last = to !== undefined ? `g${to}` : [...this.model.nodes.values()].find(n => n.ip === f.to.dst)?.id;
      if (last && !ids.includes(last)) ids.push(last);
      const on = ids.flatMap(id => this.bodies.get(id) ?? []), age = now - f.at, a = Math.min(1, (FIX_FOR - age) / 1500);
      if (!on.length || a <= 0) continue;
      g.strokeStyle = g.fillStyle = COLOR.guest; g.lineCap = "round";
      for (let i = 1; i < on.length; i++) {
        const p = on[i - 1], q = on[i], [mx, my] = bend(p, q);
        g.globalAlpha = 0.9 * a; g.lineWidth = 4; g.beginPath(); g.moveTo(p.x, p.y); g.quadraticCurveTo(mx, my, q.x, q.y); g.stroke();
        if (!this.still.matches) for (let k = 0; k < 4; k++) { const [x, y] = along(p, q, (this.time * 0.7 + k / 4) % 1); g.globalAlpha = a; g.beginPath(); g.arc(x, y, 5, 0, TAU); g.fill(); }
      }
      for (const b of on) if (!m.stops.some(v => this.bodies.get(`g${v}`) === b)) { g.globalAlpha = a; g.lineWidth = 3; g.beginPath(); g.arc(b.x, b.y, b.r + 7, 0, TAU); g.stroke(); }
      const b = on[on.length - 1];
      tag(T`直りました :${f.to.port}`, b.x, b.y - b.r - 32, "#a8f5e2", a);
    }
    if (m.scan) { // 見ている間は、点線の輪が回る。まだ何も分かっていなければ、全部のゲスト
      const ids = m.look.length ? m.look.map(v => `g${v}`) : [...this.model.nodes.values()].filter(n => n.kind === "guest").map(n => n.id);
      g.strokeStyle = AI; g.lineWidth = 2; g.globalAlpha = 0.9; g.setLineDash([10, 8]); g.lineDashOffset = this.still.matches ? 0 : -this.time * 40;
      for (const id of ids) { const b = this.bodies.get(id); if (b) { g.beginPath(); g.arc(b.x, b.y, b.r + 11, 0, TAU); g.stroke(); } }
      g.setLineDash([]); g.lineDashOffset = 0;
    }
    for (const v of m.stops) {
      const b = this.bodies.get(`g${v}`);
      if (!b) continue;
      g.strokeStyle = LOST; g.lineWidth = 2.4; g.globalAlpha = this.still.matches ? 0.9 : 0.55 + 0.4 * Math.sin(this.time * 4);
      g.beginPath(); g.arc(b.x, b.y, b.r + 6, 0, TAU); g.stroke();
      tag(T("ここで止まっています"), b.x, b.y - b.r - 32 - (m.fixes.length ? 18 : 0), "#ff9aa5");
    }
    g.globalAlpha = 1;
  }

  // ルーターに入って出てこない通信。赤い粒が届いて、そこで消える
  private lost(p: { id: string; from: string; via: string }, lit: boolean, title: string, say: () => string[], half?: number, way?: Track, ends?: [Body, Body]): void {
    const from = ends?.[0] ?? this.bodies.get(p.from), to = ends?.[1] ?? this.bodies.get(p.via);
    if (!from || !to) return;
    const { g } = this, len = Math.hypot(to.x - from.x, to.y - from.y) || 1;
    const end = half ?? 1 - (to.r + 9) / len; // ルーターの輪の手前。half なら、途中まで。way があれば、その終わりまで
    const c = bend(from, to), at = (t: number) => way ? way.at(t) : along(from, to, end * t, c), [x, y] = at(1);
    this.crosses.push({ x, y, title, say });
    g.strokeStyle = g.fillStyle = LOST; g.lineCap = "round";
    g.globalAlpha = lit ? 0.55 : 0.12; g.lineWidth = 1.6; g.setLineDash([3, 7]);
    g.beginPath(); (way ?? new Track(Array.from({ length: 11 }, (_, i) => { const [x, y] = at(i / 10); return { x, y }; }))).draw(g); g.stroke(); g.setLineDash([]);
    const t = (this.time * 0.45 + hash(p.id)) % 1;
    g.globalAlpha = lit ? 1 : 0.15;
    if (!this.still.matches) {
      if (t < 0.7) {
        const [px, py] = at(t / 0.7);
        g.beginPath(); g.arc(px, py, 3.6, 0, TAU); g.fill();
      } else { // 砕けて消える
        const k = (t - 0.7) / 0.3;
        g.globalAlpha *= 1 - k;
        for (let i = 0; i < 7; i++) {
          const a = i / 7 * TAU + hash(p.id) * TAU, d = 4 + 20 * k;
          g.beginPath(); g.arc(x + Math.cos(a) * d, y + Math.sin(a) * d, 2.4 * (1 - k) + 0.4, 0, TAU); g.fill();
        }
        g.globalAlpha = lit ? 1 : 0.15;
      }
    }
    g.lineWidth = 2.4; g.beginPath();
    g.moveTo(x - 5, y - 5); g.lineTo(x + 5, y + 5); g.moveTo(x + 5, y - 5); g.lineTo(x - 5, y + 5); g.stroke();
    g.globalAlpha = 1;
  }

  // 外に出て戻ってきた通信。出口から戻り口へ、外側にふくらむ弧でつなぐ
  private loop(l: Loop, lit: boolean): void {
    const x = this.bodies.get(l.x), y = this.bodies.get(l.y) ?? this.bodies.get(l.b);
    if (!x || !y || x === y) return;
    const { g } = this, cx = this.w / 2, cy = this.h / 2, lost = this.model.lost(l);
    const mx = (x.x + y.x) / 2, my = (x.y + y.y) / 2, d = Math.hypot(mx - cx, my - cy) || 1;
    const push = 70 + Math.hypot(y.x - x.x, y.y - x.y) * 0.32;
    const px = Math.min(this.w + 40, Math.max(-40, mx + (mx - cx) / d * push));
    const deck = this.mode === "deck", top = this.decks[0]?.y ?? 0;
    // ブリッジの図では、弧をインターネットの段の中に収める
    const py = deck ? 2 * (top + 22) - my : Math.min(this.h + 40, Math.max(-20, my + (my - cy) / d * push));
    const at = (t: number): [number, number] => { const u = 1 - t; return [u * u * x.x + 2 * u * t * px + t * t * y.x, u * u * x.y + 2 * u * t * py + t * t * y.y]; };
    const color = lost ? LOST : COLOR.wan, a = lit ? 1 : 0.18, [ax, ay] = at(0.5);
    g.strokeStyle = g.fillStyle = color; g.lineCap = "round"; g.globalAlpha = a * 0.6;
    g.lineWidth = 1.8; g.setLineDash(lost ? [3, 7] : [9, 7]);
    g.beginPath(); g.moveTo(x.x, x.y); g.quadraticCurveTo(px, py, y.x, y.y); g.stroke(); g.setLineDash([]);
    if (!this.still.matches && clock.now() - l.seen < 9000) {
      g.globalAlpha = a;
      const n = lost ? 2 : 5, run = (t: number, r: number) => { const [qx, qy] = at(t); g.beginPath(); g.arc(qx, qy, r, 0, TAU); g.fill(); };
      for (let i = 0; i < n; i++) {
        const t = (this.time * 0.3 + i / n) % 1;
        if (lost) { g.globalAlpha = a * (1 - t * 0.6); run(t * 0.44, 3.4); }
        else { run(t, 2.8); if (l.ba > 0 && i % 2) run(1 - t, 1.8); }
      }
    }
    g.globalAlpha = a;
    if (lost) {
      const [qx, qy] = at(0.46);
      this.crosses.push({ x: qx, y: qy, title: `${this.named(l.a)} → ${this.named(l.b)}  ${l.name}`, say: () => [T("インターネットに出たあと、戻ってくるのが見えません。回線、ルーターの転送、FW のどこかで止まっている可能性があります")] });
      g.lineWidth = 2.4; g.beginPath(); g.moveTo(qx - 6, qy - 6); g.lineTo(qx + 6, qy + 6); g.moveTo(qx + 6, qy - 6); g.lineTo(qx - 6, qy + 6); g.stroke();
    }
    this.apex.set(l.id, {
      x: Math.min(this.w - 60, Math.max(60, ax)), y: ay + (deck ? 18 : my < cy ? -16 : 18),
      text: lost ? T("戻りが見えない") : T("インターネット"), color, alpha: a,
    });
    g.globalAlpha = 1;
  }

  // 選んだ（重ねた）ゲストの CPU、NIC とつなぎ先。普段は出さない
  private portLabels(b: Body, ports: Port[], load?: { part: number; cpus: number }, wait?: { cpu: number; io: number; mem: number; max: number }, why?: Suspect): void {
    if (!ports.length) return;
    const { g } = this, h = 24;
    g.font = "12.5px ui-monospace, 'SF Mono', Consolas, monospace"; g.textBaseline = "middle"; g.textAlign = "left";
    const text = ports.slice(0, 6).flatMap(p => {
      const ips = this.model.ipsOf(p.vmid, p.nic), v4 = ips.filter(ip => !ip.includes(":")), show = v4.length ? v4 : ips; // IPv6 は右の欄に出す
      return [`${p.nic} → ${p.bridge || T("不明")}${p.firewall ? T("（FW）") : ""}`, `  ${show.slice(0, 3).join(", ") + (show.length > 3 ? " …" : "") || T("IP はまだ分かりません")}`,
        ...this.model.silent().filter(q => q.vmid === p.vmid && q.nic === p.nic).slice(0, 3).map(q => T`  ARP に返事なし: ${q.ip}`)];
    });
    if (why) text.unshift(why.kind === "disk" ? T`→ ほかの ${why.others} 台もディスクを待っています。ホストのディスクの混雑かもしれません`
      : why.kind === "full" ? T("→ ホスト全体の CPU が埋まっています") : T("→ ホストの CPU には空きがあります。コア数か上限の不足かもしれません"));
    if (wait && wait.max >= 1) text.unshift(T`待ち: CPU ${Math.round(wait.cpu)}%、ディスク ${Math.round(wait.io)}%、メモリ ${Math.round(wait.mem)}%`);
    if (load) text.unshift(T`CPU ${percent(load.part)}（${load.cpus} コア）`);
    const w = Math.max(...text.map(t => g.measureText(t).width)) + 20;
    const right = b.x + b.r + 16 + w < this.w;
    const x = right ? b.x + b.r + 16 : b.x - b.r - 16 - w, y = Math.max(this.top + 66, Math.min(b.y - text.length * h / 2, this.top + this.h - 48 - text.length * h)); // 画面からはみ出さない
    g.fillStyle = "rgba(9,15,28,.92)"; g.strokeStyle = "#2f4a5e"; g.lineWidth = 1;
    g.beginPath(); g.rect(x, y, w, text.length * h); g.fill(); g.stroke();
    g.fillStyle = "#d6e2f5";
    text.forEach((t, i) => g.fillText(t, x + 10, y + h * (i + 0.5)));
  }

  // 2 つ目からのブリッジにある NIC の足。番号と NIC、IP を添える
  private foot(id: string, f: Body, lit: boolean): void {
    const { g } = this, cut = id.indexOf("@"), who = id.slice(0, cut), br = id.slice(cut + 1), ports = (this.model.ports.get(who) ?? []).filter(p => (p.bridge || T("不明")) === br);
    const ips = ports.flatMap(p => this.model.ipsOf(p.vmid, p.nic)).filter(ip => !ip.includes(":"));
    g.globalAlpha = lit ? 1 : 0.25;
    g.beginPath(); g.arc(f.x, f.y, f.r, 0, TAU); g.fillStyle = "#0c2430"; g.fill(); g.strokeStyle = COLOR.guest; g.lineWidth = 2; g.stroke();
    g.beginPath(); g.arc(f.x, f.y, 2.2, 0, TAU); g.fillStyle = COLOR.guest; g.fill();
    g.textAlign = "center"; g.textBaseline = "middle"; g.lineJoin = "round"; g.lineWidth = 4; g.strokeStyle = "#070b14";
    const text = (s: string, y: number, font: string, fill: string) => { g.font = font; g.strokeText(s, f.x, y); g.fillStyle = fill; g.fillText(s, f.x, y); };
    const name = ports.map(p => p.nic).join(", ");
    text(`${this.model.nodes.get(who)?.label ?? ""} ${name}`, f.y + f.r + 11, "600 11.5px system-ui, sans-serif", "#c9f3e8");
    if (ips.length) text(ips[0] + (ips.length > 1 ? " …" : ""), f.y + f.r + 24, "10.5px ui-monospace, 'SF Mono', Consolas, monospace", "#93a2ba");
    g.globalAlpha = 1;
  }

  private node(n: GNode, lit: boolean, router: boolean): void {
    const b = this.bodies.get(n.id);
    if (!b) return;
    const { g } = this, guest = n.kind === "guest", c = guest ? heat(this.model.wait(n.id, clock.now())?.max ?? 0) : COLOR[n.kind];
    const alpha = Math.min(1, (this.time - b.born) * 1.5) * (lit ? 1 : 0.25);
    g.globalAlpha = alpha;
    g.beginPath(); g.arc(b.x, b.y, b.r, 0, TAU);
    g.fillStyle = guest ? "#0c2430" : "#0b1220"; g.fill();
    g.lineWidth = guest ? 2.5 : 1.6; g.strokeStyle = c; g.stroke();
    if (router) { g.beginPath(); g.arc(b.x, b.y, Math.max(1, b.r - 7), 0, TAU); g.lineWidth = 1.2; g.stroke(); } // 通り抜けのあるゲストは二重の輪
    if (n.id === this.selected) {
      g.beginPath(); g.arc(b.x, b.y, b.r + 6, 0, TAU); g.lineWidth = 1.2; g.setLineDash([4, 5]); g.stroke(); g.setLineDash([]);
    }
    const focus = this.hover ?? this.selected;
    if (this.quiet.has(n.id) && !(focus && lit)) { g.globalAlpha = 1; return; }
    g.textAlign = "center"; g.textBaseline = "middle"; g.lineJoin = "round";
    const text = (s: string, y: number, font: string, fill: string) => {
      g.font = font; g.lineWidth = 4; g.strokeStyle = "#070b14"; g.strokeText(s, b.x, y); g.fillStyle = fill; g.fillText(s, b.x, y);
    };
    const mono = "ui-monospace, 'SF Mono', Consolas, monospace";
    const deck = this.mode === "deck", k = deck ? 0.86 : 1, below = (d: number) => b.y + b.r + d * k; // ブリッジの図では、一回り小さくする
    const px = (size: number) => `${(size * k).toFixed(1)}px`;
    const long = deck && n.kind === "lan" && n.label.includes(":"); // 長い IPv6 は隣の名前に重なるので、選ぶか重ねたときだけ全部出す
    text(short(n.label, long ? focus === n.id ? 45 : 15 : 30), below(14), guest ? `600 ${px(15)} system-ui, sans-serif` : `${px(12)} ${mono}`, guest ? "#f0f6ff" : "#c3cee0");
    const name = guest && !demo ? this.model.guestName(n.id) : "", load = guest ? this.model.load(n.id, clock.now()) : undefined, base = below(name ? 48 : 31);
    if (load) { g.font = `600 ${px(13)} system-ui, sans-serif`; g.fillStyle = "#d9fff5"; g.fillText(percent(load.part), b.x, b.y + 0.5); }
    if (name) text(short(name, deck ? 17 : 24, true), below(31), `${px(13)} system-ui, sans-serif`, "#b9d3ea");
    const stopping = guest ? this.model.blockCount(Number(n.id.slice(1))) : 0;
    if (stopping) text(T`${stopping} 件を止めています`, b.y - b.r - (deck && (this.model.ports.get(n.id)?.length ?? 0) > 2 ? 32 : 13), "600 12px system-ui, sans-serif", "#ff9aa5");
    if (n.sub && !(n.kind === "cast" && deck)) text(deck && focus !== n.id ? n.sub.replace(/, .*/, " …") : n.sub, guest ? base : below(29), `${px(12)} ${mono}`, "#93a2ba");
    const geo = [org(n.org), n.geo].filter(Boolean).join(" ");
    if (geo) text(short(geo, 26, true), below(n.sub ? 44 : 29), "11.5px system-ui, sans-serif", "#b39a86");
    g.globalAlpha = 1;
  }
}
