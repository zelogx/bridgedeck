// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

// Canvas 2D での描画と、丸の配置。
import { T } from "./i18n";
import { hide, on as demo } from "./demo";
import { WorldMap } from "./map";
import { Edge, Exit, GNode, Kind, Loop, Model, Port, Suspect, Zero, ZERO_TTL } from "./model";

const TAU = Math.PI * 2;
export const COLOR: Record<Kind, string> = { guest: "#4de1c1", lan: "#8fa8ff", wan: "#ff9d5c", cast: "#8793a8", rest: "#8793a8" };
export const LOST = "#ff5d6e";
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

const EXIT_NAME = "600 12.5px system-ui, sans-serif", EXIT_IP = "12px ui-monospace, 'SF Mono', Consolas, monospace";
// 「渡す先 → 外から見える IP」
const exitText = (e?: Exit) => [e?.gateway, e?.public].filter(Boolean).join(" → ");

interface Point { x: number; y: number }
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
interface Deck { id: string; y: number; h: number; exit?: Point & { w: number; ips: string } } // id は "net" かブリッジ名

export class View {
  mode: Mode = "float";
  private world: WorldMap;
  private decks: Deck[] = [];
  private ghosts: Ghost[] = []; // 止まって、出ていくゲスト
  private moored = new Map<string, Point>(); // 入港の途中の、本来の位置
  private quiet = new Set<string>(); // 名前を省く丸（相手が多いとき）
  selected: string | null = null;
  private hover: string | null = null;
  private bodies = new Map<string, Body>();
  private shown = new Map<string, [number, number]>(); // なめらかにした線の太さ
  private apex = new Map<string, { x: number; y: number; text: string; color: string; alpha: number }>(); // 弧の文字
  private g: CanvasRenderingContext2D;
  private w = 0; private h = 0; private last = 0; private time = 0;
  private still = matchMedia("(prefers-reduced-motion: reduce)");

  constructor(private canvas: HTMLCanvasElement, private model: Model, onSelect: (id: string | null) => void) {
    this.g = canvas.getContext("2d")!;
    this.world = new WorldMap(model);
    new ResizeObserver(() => this.resize()).observe(canvas);
    this.resize();
    canvas.addEventListener("pointermove", e => {
      this.hover = this.hit(e.offsetX, e.offsetY);
      canvas.style.cursor = this.hover ? "pointer" : "";
    });
    canvas.addEventListener("pointerleave", () => { this.hover = null; });
    canvas.addEventListener("click", e => {
      const id = this.hit(e.offsetX, e.offsetY);
      this.selected = id === this.selected ? null : id;
      onSelect(this.selected);
    });
    requestAnimationFrame(t => this.frame(t));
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
    return best;
  }

  private frame(t: number): void {
    requestAnimationFrame(t => this.frame(t)); // 先に予約する。1 コマの失敗で画面が止まらないように
    const dt = Math.min(0.05, (t - this.last) / 1000 || 0);
    this.last = t; this.time += dt;
    if (this.mode === "map") {
      this.g.clearRect(0, 0, this.w, this.h);
      this.world.draw(this.g, this.w, this.h, this.time, this.still.matches, this.hover ?? this.selected);
      return;
    }
    for (const [id, p] of this.moored) { const b = this.bodies.get(id); if (b) { b.x = p.x; b.y = p.y; } }
    this.moored.clear();
    if (this.mode === "deck") this.deckLayout(dt); else { this.quiet.clear(); this.layout(dt); }
    this.sail();
    this.draw(dt);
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

  // 一番上がインターネット、その下にブリッジごとの段。丸はそれぞれの段に置く
  private deckLayout(dt: number): void {
    const { nodes, edges, ports } = this.model, top = 62, bottom = this.h - 48, gap = 58;
    const names = [...new Set([...ports.values()].flat().map(p => p.bridge || T("不明")))].sort((a, b) => a.localeCompare(b, "en", { numeric: true }));
    const exits = new Map(this.model.exits().map(e => [e.bridge, e]));
    const n = names.length, netH = (bottom - top) * (n > 1 ? 0.32 : 0.42), h = n ? (bottom - top - netH - gap * n) / n : 0;
    this.decks = [{ id: "net", y: top, h: netH }, ...names.map((id, i) => {
      const y = top + netH + gap + i * (h + gap);
      // 出口は段の上の縁。下の段の出口は、上の段の丸と重ならないように右へ寄せる
      const ips = exitText(exits.get(id)), g = this.g;
      g.font = EXIT_IP; const wide = g.measureText(ips).width;
      g.font = EXIT_NAME; const w = Math.max(wide, g.measureText(T`${id} の出口`).width) + 24;
      const x = i === 0 ? this.w * 0.4 : this.w - 80 - 150 * (n - 1 - i);
      return { id, y, h, exit: { x: Math.max(16 + w / 2, Math.min(x, this.w - 16 - w / 2)), y: y - gap / 2, w, ips } };
    })];
    const deck = new Map(this.decks.map(d => [d.id, d]));
    const spots = new Map<string, Point>(), rows = new Map<string, string[]>();
    const put = (d: string, id: string) => { const l = rows.get(d); if (l) l.push(id); else rows.set(d, [id]); };
    const guests: GNode[] = [];
    for (const nd of nodes.values()) {
      if (nd.kind === "guest") { guests.push(nd); continue; }
      if (nd.kind === "wan" || nd.kind === "rest") { put("net", nd.id); continue; }
      let br = "", at = -Infinity; // LAN の相手は、最後に通信したブリッジの段に置く
      for (const e of edges.values()) if (e.a === nd.id || e.b === nd.id) for (const [b, t] of e.bridges) if (t > at) { br = b; at = t; }
      put(deck.has(br) ? br : names[0] ?? "net", nd.id);
    }
    guests.sort((a, b) => Number(a.id.slice(1)) - Number(b.id.slice(1)));
    guests.forEach((g, i) => {
      const on = [...new Set((ports.get(g.id) ?? []).map(p => p.bridge || T("不明")))].map(b => deck.get(b)!);
      const y = on.reduce((t, d) => t + d.y + d.h * 0.33, 0) / (on.length || 1);
      spots.set(g.id, { x: 190 + (this.w - 330) * (i + 0.5) / guests.length, y: on.length ? y : this.h / 2 });
    });
    for (const [id, ids] of rows) {
      const d = deck.get(id)!, net = id === "net", left = net ? 60 : 190, right = this.w - 60;
      const per = Math.max(1, Math.floor((right - left) / 150)), count = Math.ceil(ids.length / per);
      ids.sort().forEach((nid, i) => {
        const row = Math.floor(i / per), len = Math.min(per, ids.length - row * per);
        const y = net ? d.y + d.h * (row + 0.62) / (count + 0.25) : d.y + d.h - 48 - (count - 1 - row) * 44;
        spots.set(nid, { x: left + (right - left) * (i % per + 0.5) / len, y });
      });
    }
    // 相手が多いときは、通信量の多いものだけに名前を付ける。ほかは選ぶか重ねると出る
    const outer = [...rows.get("net") ?? []].sort((a, b) => nodes.get(b)!.bps - nodes.get(a)!.bps);
    const loops = new Set([...this.model.loops.values()].flatMap(l => [l.x, l.y]));
    this.quiet = new Set(outer.length > 14 ? outer.slice(8).filter(id => !loops.has(id)) : []);
    this.sweep();
    const k = 1 - Math.exp(-dt * 4);
    for (const nd of nodes.values()) {
      const s = spots.get(nd.id)!, lv = level(nd.bps);
      let b = this.bodies.get(nd.id);
      if (!b) this.bodies.set(nd.id, b = { ...s, vx: 0, vy: 0, r: 4, phase: hash(nd.id + "~") * TAU, born: this.time });
      const float = this.still.matches ? 0 : 3;
      b.x += (s.x + Math.cos(this.time * 0.6 + b.phase) * float - b.x) * k;
      b.y += (s.y + Math.sin(this.time * 0.5 + b.phase) * float - b.y) * k;
      b.r += ((nd.kind === "guest" ? 22 + 14 * this.weight(nd) : 6 + 9 * lv) - b.r) * Math.min(1, dt * 3);
      b.vx = b.vy = 0;
    }
  }

  // ゲストの丸の大きさ（0〜1）。CPU の使用率で決め、分からなければ通信量で決める
  private weight(n: GNode): number {
    const l = this.model.load(n.id, performance.now());
    return l ? grow(l.part) : Math.min(1, level(n.bps));
  }

  private drawDecks(): void {
    const { g } = this;
    g.textBaseline = "middle"; g.textAlign = "left";
    for (const d of this.decks) {
      const net = d.id === "net", c = net ? COLOR.wan : COLOR.lan;
      g.beginPath(); g.roundRect(16, d.y, this.w - 32, d.h, 14);
      g.globalAlpha = 0.06; g.fillStyle = c; g.fill();
      g.globalAlpha = 0.4; g.strokeStyle = c; g.lineWidth = 1; g.stroke();
      g.globalAlpha = 1; g.font = "600 15px system-ui, sans-serif"; g.fillText(net ? T("インターネット") : d.id, 34, d.y + 22);
    }
    // 複数のブリッジにつながるゲストから、それぞれの段へ
    g.setLineDash([2, 5]); g.strokeStyle = COLOR.lan; g.lineWidth = 1.4; g.globalAlpha = 0.7;
    for (const [id, ports] of this.model.ports) {
      const b = this.bodies.get(id), on = new Set(ports.map(p => p.bridge || T("不明")));
      if (!b || on.size < 2) continue;
      for (const d of this.decks) if (on.has(d.id)) {
        const y = b.y < d.y ? d.y : b.y > d.y + d.h ? d.y + d.h : b.y;
        g.beginPath(); g.moveTo(b.x, b.y); g.lineTo(b.x, y); g.stroke();
        g.beginPath(); g.arc(b.x, y, 3, 0, TAU); g.fillStyle = COLOR.lan; g.fill();
      }
    }
    g.setLineDash([]); g.globalAlpha = 1;
  }

  // 外との通信がある段の出口
  private drawExits(): void {
    const { g } = this, used = new Set<string>();
    for (const e of this.model.edges.values()) if (this.exit(e)) for (const b of e.bridges.keys()) used.add(b);
    g.textAlign = "center"; g.textBaseline = "middle";
    for (const d of this.decks) if (d.exit && (used.has(d.id) || d.exit.ips)) {
      const { w, ips } = d.exit, h = ips ? 42 : 26;
      g.beginPath(); g.roundRect(d.exit.x - w / 2, d.exit.y - h / 2, w, h, 8);
      g.fillStyle = "#0d1526"; g.fill(); g.strokeStyle = "#7f8da6"; g.lineWidth = 1.2; g.stroke();
      g.fillStyle = "#e8eefa"; g.font = EXIT_NAME; g.fillText(T`${d.id} の出口`, d.exit.x, d.exit.y + (ips ? -9 : 0.5));
      g.font = EXIT_IP; g.fillStyle = "#ffc39a"; g.fillText(ips, d.exit.x, d.exit.y + 10);
    }
  }

  private exit(e: Edge): Point | undefined {
    if (this.mode !== "deck") return;
    const kind = (id: string) => this.model.nodes.get(id)?.kind;
    if (![kind(e.a), kind(e.b)].some(k => k === "wan" || k === "rest")) return;
    let br = "", at = -Infinity;
    for (const [b, t] of e.bridges) if (t > at) { br = b; at = t; }
    return this.decks.find(d => d.id === br)?.exit;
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
    g.clearRect(0, 0, this.w, this.h);
    if (this.mode === "deck") this.drawDecks(); else this.rings();
    for (const id of this.shown.keys()) if (!this.model.edges.has(id)) this.shown.delete(id);
    g.globalCompositeOperation = "lighter";
    const rel = focus ? this.model.related(focus) : null;
    for (const e of this.model.edges.values()) this.edge(e, dt, !rel || rel.edges.has(e.id));
    this.ripples(focus);
    g.globalCompositeOperation = "source-over";
    for (const z of this.model.zeros.values()) this.zero(z, !rel || rel.nodes.has(z.from) && rel.nodes.has(z.to));
    g.globalCompositeOperation = "source-over";
    if (this.mode === "deck") this.drawExits();
    const now = performance.now();
    for (const p of this.model.paths.values()) {
      if (this.model.lost(p) && now - p.seen < 9000) this.lost(p, !rel || rel.nodes.has(p.a) && rel.nodes.has(p.b));
    }
    for (const s of this.model.stops.values()) if (now - s.at < 2300) this.lost(s, !rel || rel.nodes.has(s.from) && rel.nodes.has(s.via)); // ゲストの手前で止めた接続
    this.apex.clear();
    for (const l of this.model.loops.values()) this.loop(l, !rel || rel.nodes.has(l.a) && rel.nodes.has(l.b));
    const routers = new Set([...this.model.paths.values()].map(p => p.via));
    for (const n of this.model.nodes.values()) this.node(n, !rel || rel.nodes.has(n.id), routers.has(n.id));
    this.zeroTags();
    this.harbor();
    for (const t of this.apex.values()) {
      g.font = "600 14px system-ui, sans-serif"; g.textAlign = "center"; g.textBaseline = "middle"; g.lineJoin = "round";
      g.globalAlpha = t.alpha; g.lineWidth = 5; g.strokeStyle = "#070b14"; g.strokeText(t.text, t.x, t.y);
      g.fillStyle = t.color; g.fillText(t.text, t.x, t.y); g.globalAlpha = 1;
    }
    const at = focus ? this.bodies.get(focus) : undefined;
    if (at) this.portLabels(at, this.model.ports.get(focus!) ?? [], this.model.load(focus!, now), this.model.wait(focus!, now), this.model.suspect(focus!, now));
  }

  // 一斉送信が、同じブリッジのゲストへ広がる様子。届くはずの範囲で、量は表さない
  private ripples(focus: string | null): void {
    const { g } = this, now = performance.now(), cast = this.bodies.get("cast");
    for (const c of this.model.casts.values()) {
      const t = (now - c.at) / 1700, sender = this.bodies.get(c.from);
      if (t > 1 || !sender) continue;
      // ブリッジの図で、一斉送信の丸が別の段にあるときは、送ったゲストから広げる
      const deck = this.mode === "deck" ? this.decks.find(d => d.id === c.bridge) : undefined;
      const o = cast && (!deck || cast.y >= deck.y && cast.y <= deck.y + deck.h) ? cast : sender;
      const a = focus && focus !== "cast" && focus !== c.from ? 0.15 : 1;
      g.strokeStyle = g.fillStyle = "#b9c6dd"; g.lineCap = "round";
      if (!this.still.matches) { // 送り出す波紋
        g.globalAlpha = a * 0.5 * (1 - t); g.lineWidth = 1.4;
        for (const lag of [0, 0.18]) if (t > lag) { g.beginPath(); g.arc(o.x, o.y, o.r + 60 * (t - lag), 0, TAU); g.stroke(); }
      }
      for (const id of this.model.reach(c.from, c.bridge)) {
        const b = this.bodies.get(id);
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
    if (!a || !b) return;
    const s = this.shown.get(e.id) ?? [0, 0], ease = (now: number, to: number) => now + (to - now) * Math.min(1, dt * (to > now ? 4 : 0.9)); // 消えるときはゆっくり
    s[0] = ease(s[0], level(e.ab)); s[1] = ease(s[1], level(e.ba));
    this.shown.set(e.id, s);
    const { g } = this, len = Math.hypot(b.x - a.x, b.y - a.y), via = this.exit(e);
    // 行きと帰りを、少しふくらませた 2 本に分ける
    for (const [lv, rev] of [[s[0], false], [s[1], true]] as [number, boolean][]) {
      const from = rev ? b : a, to = rev ? a : b, [mx, my] = bend(from, to, via && { x: via.x + (rev ? 4 : -4), y: via.y });
      const color = COLOR[this.model.nodes.get(rev ? e.b : e.a)!.kind];
      g.strokeStyle = color; g.lineCap = "round";
      g.globalAlpha = (lit ? 1 : 0.18) * (0.2 + 0.3 * lv);
      g.lineWidth = 0.8 + 10 * lv * lv;
      g.beginPath(); g.moveTo(from.x, from.y); g.quadraticCurveTo(mx, my, to.x, to.y); g.stroke();
      if (lv < 0.03 || this.still.matches) continue;
      const n = Math.ceil(1 + lv * len / 34), speed = 0.1 + 0.38 * lv, r = 1.3 + 2 * lv;
      g.fillStyle = color; g.globalAlpha = lit ? 0.95 : 0.15;
      for (let i = 0; i < n; i++) {
        const [x, y] = along(from, to, (this.time * speed + i / n + hash(e.id)) % 1, [mx, my]);
        g.beginPath(); g.arc(x, y, r, 0, TAU); g.fill();
      }
    }
    g.globalAlpha = 1;
  }

  // ZeroWindow。送った側から相手へ、いつもの線の上に別の色で重ねる
  private zero(z: Zero, lit: boolean): void {
    const e = this.model.edges.get(z.from < z.to ? `${z.from}|${z.to}` : `${z.to}|${z.from}`), a = this.bodies.get(z.from), b = this.bodies.get(z.to);
    const age = performance.now() - z.at;
    if (!e || !a || !b || age > ZERO_TTL) return;
    const { g } = this, via = this.exit(e), c = bend(a, b, via && { x: via.x + (z.from === e.b ? 4 : -4), y: via.y }), fade = Math.min(1, (ZERO_TTL - age) / 1500) * (lit ? 1 : 0.18);
    g.strokeStyle = g.fillStyle = ZERO; g.lineCap = "butt"; g.lineWidth = 2.6; g.globalAlpha = 0.85 * fade;
    g.setLineDash([10, 6]); g.lineDashOffset = this.still.matches ? 0 : -this.time * 26;
    g.beginPath(); g.moveTo(a.x, a.y); g.quadraticCurveTo(c[0], c[1], b.x, b.y); g.stroke(); g.setLineDash([]); g.lineDashOffset = 0;
    g.globalAlpha = 1;
    // 札は、出口の箱を避けて送った側に寄せる。丸の間に入らないときは、丸の上に出す
    let [x, y] = along(a, b, via ? 0.2 : 0.5, c);
    if (Math.hypot(b.x - a.x, b.y - a.y) - a.r - b.r < 100) y = Math.min(a.y - a.r, b.y - b.r) - 16;
    this.tags.push({ x, y, fade });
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

  // ルーターに入って出てこない通信。赤い粒が届いて、そこで消える
  private lost(p: { id: string; from: string; via: string }, lit: boolean): void {
    const from = this.bodies.get(p.from), to = this.bodies.get(p.via);
    if (!from || !to) return;
    const { g } = this, [mx, my] = bend(from, to), len = Math.hypot(to.x - from.x, to.y - from.y) || 1;
    const end = 1 - (to.r + 9) / len; // ルーターの輪の手前
    g.strokeStyle = g.fillStyle = LOST; g.lineCap = "round";
    g.globalAlpha = lit ? 0.55 : 0.12; g.lineWidth = 1.6; g.setLineDash([3, 7]);
    g.beginPath(); g.moveTo(from.x, from.y); g.quadraticCurveTo(mx, my, to.x, to.y); g.stroke(); g.setLineDash([]);
    const [x, y] = along(from, to, end), t = (this.time * 0.45 + hash(p.id)) % 1;
    g.globalAlpha = lit ? 1 : 0.15;
    if (!this.still.matches) {
      if (t < 0.7) {
        const [px, py] = along(from, to, end * t / 0.7);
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
    if (!this.still.matches && performance.now() - l.seen < 9000) {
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
    const text = ports.slice(0, 6).map(p => `${p.nic} → ${p.bridge || T("不明")}${p.firewall ? T("（FW）") : ""}`);
    if (why) text.unshift(why.kind === "disk" ? T`→ ほかの ${why.others} 台もディスクを待っています。ホストのディスクの混雑かもしれません`
      : why.kind === "full" ? T("→ ホスト全体の CPU が埋まっています") : T("→ ホストの CPU には空きがあります。コア数か上限の不足かもしれません"));
    if (wait && wait.max >= 1) text.unshift(T`待ち: CPU ${Math.round(wait.cpu)}%、ディスク ${Math.round(wait.io)}%、メモリ ${Math.round(wait.mem)}%`);
    if (load) text.unshift(T`CPU ${percent(load.part)}（${load.cpus} コア）`);
    const w = Math.max(...text.map(t => g.measureText(t).width)) + 20;
    const right = b.x + b.r + 16 + w < this.w;
    const x = right ? b.x + b.r + 16 : b.x - b.r - 16 - w, y = b.y - text.length * h / 2;
    g.fillStyle = "rgba(9,15,28,.92)"; g.strokeStyle = "#2f4a5e"; g.lineWidth = 1;
    g.beginPath(); g.rect(x, y, w, text.length * h); g.fill(); g.stroke();
    g.fillStyle = "#d6e2f5";
    text.forEach((t, i) => g.fillText(t, x + 10, y + h * (i + 0.5)));
  }

  private node(n: GNode, lit: boolean, router: boolean): void {
    const b = this.bodies.get(n.id);
    if (!b) return;
    const { g } = this, guest = n.kind === "guest", c = guest ? heat(this.model.wait(n.id, performance.now())?.max ?? 0) : COLOR[n.kind];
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
    text(short(n.label), b.y + b.r + 14, guest ? "600 15px system-ui, sans-serif" : `12px ${mono}`, guest ? "#f0f6ff" : "#c3cee0");
    const name = guest && !demo ? this.model.guestName(n.id) : "", load = guest ? this.model.load(n.id, performance.now()) : undefined, base = b.y + b.r + (name ? 48 : 31);
    if (load) { g.font = "600 13px system-ui, sans-serif"; g.fillStyle = "#d9fff5"; g.fillText(percent(load.part), b.x, b.y + 0.5); }
    if (name) text(short(name, 24, true), b.y + b.r + 31, "13px system-ui, sans-serif", "#b9d3ea");
    const stopping = guest ? this.model.blockCount(Number(n.id.slice(1))) : 0;
    if (stopping) text(T`${stopping} 件を止めています`, b.y - b.r - 13, "600 12px system-ui, sans-serif", "#ff9aa5");
    if (n.sub) text(n.sub, guest ? base : b.y + b.r + 29, `12px ${mono}`, "#93a2ba");
    if (n.geo) text(short(n.geo, 26, true), b.y + b.r + (n.sub ? 44 : 29), "11.5px system-ui, sans-serif", "#b39a86");
    g.globalAlpha = 1;
  }
}
