// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

// ブリッジの図の、枠と丸の置き場所を決める。描画はしない。
// 一番上がインターネット。その下に、真ん中にホストのカーネルのルーターを置き、その両脇にブリッジを並べる。

export interface Point { x: number; y: number }
export interface Leg extends Point { ip: string; gw: boolean; dead?: boolean } // ホストの足。gw は、この網のゲートウェイがホスト自身であること。dead は、応答しないゲートウェイ
export interface Deck { id: string; x: number; y: number; w: number; h: number; side: -1 | 0 | 1; nic?: Point; leg?: Leg } // side は、左の列、右の列。0 はインターネット。id は "net" かブリッジ名
export interface Net { id: string; nic: boolean; leg?: { ip: string; gw: boolean; dead?: boolean } } // nic は、物理 NIC から直接外に出られるか
export interface Plan { decks: Deck[]; spots: Map<string, Point>; router?: { x: number; y: number; w: number; h: number }; height: number } // height は、図の全体の高さ。画面より高ければ、スクロールして見る

const EDGE = 16, TOP = 62, GAP = 14, PORCH = 54, HEAD = 34, AISLE = 104, STEP = 92, ROW = 104, LOW = 64, BARE = 24, LINE = 62, FOOT = 38, SWAY = 110, STEPS = 8; // PORCH は、物理 NIC の札を置く間。STEP は、横の間隔。ROW は、ゲストのいる行の最低の高さ。LOW は、相手と足だけの行。BARE は、何もいないとき。LINE と FOOT は、本体と足の中心から、文字の下まで。SWAY は、上下にずらす幅の上限

// 2 つ目からのブリッジには、本体の丸の代わりに、その NIC の「足」を置く
export const footId = (guest: string, bridge: string): string => `${guest}@${bridge}`;

// 2 本足のゲストの本体を、n 番目（0 から）の NIC のブリッジに置く。そこまで足がなければ、最後の NIC の側
// 2 つのゲストの間の線が、どのブリッジを出て、どのブリッジに入るか。a と b はそれぞれのつなぎ先、used は通ったブリッジ → 最後に見た時刻。
// 同じブリッジの中なら undefined。届いていない側など、通った所がまだ分からなければ、ホストの足（leg）のある最初のもの
export function between(a: string[], b: string[], used: Map<string, number>, leg: (id: string) => boolean): [string, string] | undefined {
  const last = (on: string[]) => on.reduce<string | undefined>((x, y) => used.has(y) && (x === undefined || used.get(y)! > used.get(x)!) ? y : x, undefined), p = last(a), q = last(b);
  if (p !== undefined && p === q || p !== undefined && q === undefined && b.includes(p) || p === undefined && a.some(x => b.includes(x))) return;
  const from = p ?? a.find(leg), to = q ?? b.find(leg);
  return from && to && from !== to ? [from, to] : undefined;
}

export function seat(on: string[], n: number): string[] {
  const i = Math.min(n, on.length - 1);
  return i > 0 ? [on[i], ...on.filter((_, k) => k !== i)] : on;
}

export function arrange(w: number, h: number, nets: Net[], guests: { id: string; on: string[] }[], others: Map<string, string[]>, hold = new Map<string, number>()): Plan { // hold は、空けておく相手の数。相手が増減するたびに、高さが変わらないように
  const feet = new Map(nets.map(n => [n.id, guests.filter(g => g.on.slice(1).includes(n.id)).map(g => footId(g.id, n.id))])), foot = new Set([...feet.values()].flat());
  const peers = new Map(nets.map(n => [n.id, [...feet.get(n.id)!, ...[...others.get(n.id) ?? []].sort()]]));
  const spots = new Map<string, Point>(), bottom = h - (w < 700 ? 60 : 40), by = (a: Net, b: Net) => a.id.localeCompare(b.id, "en", { numeric: true });
  const inside = new Map(nets.map(n => [n.id, guests.filter(g => g.on[0] === n.id).map(g => g.id)]));
  // ホストの足が 1 つだけなら、ルーターとして働く先がないので出さない
  const routing = nets.filter(n => n.leg).length > 1, out = nets.filter(n => n.nic).sort(by), rest = nets.filter(n => !n.nic).sort(by);
  const two = w >= 580 && nets.length > 1;
  const order = [...out, ...rest], aisle = routing ? AISLE : 20, half = (w - 2 * EDGE - aisle) / 2;
  const wide = two ? half : w - 2 * EDGE - (routing ? aisle : 0), per = Math.max(1, Math.floor((wide - 36) / STEP));
  // 行ごとの、最低の高さ。ゲストの次に、相手と足を並べる
  const lines = (n: Net, more: number): number[] => {
    const own = inside.get(n.id)!.length, count = Math.ceil((own + more) / per);
    return count ? Array.from({ length: count }, (_, i) => i * per < own ? ROW : LOW) : [BARE];
  };
  const add = (l: number[]) => l.reduce((a, b) => a + b, 0), tall = (n: Net, more: number) => HEAD + add(lines(n, more)), small = (n: Net) => Math.max(peers.get(n.id)!.length, feet.get(n.id)!.length + (hold.get(n.id) ?? 0));
  // 順に、低いほうの列に積む。差が小さければ左に置き、番号の順に見えるようにする。相手の増減で列が入れ替わらないように、ゲストだけで決める。外に出られるブリッジは、LAN の相手の分を 1 行見込む
  const cols: Net[][] = [[], []], load = [0, 0];
  for (const n of order) { const c = two && load[1] + ROW / 2 < load[0] || two && n === order[1] ? 1 : 0; cols[c].push(n); load[c] += tall(n, feet.get(n.id)!.length) + (n.nic ? LOW : 0) + GAP; }
  const deep = Math.max(...cols.map(c => c.length));
  const netH = (bottom - TOP) * (deep > 1 ? 0.26 : 0.42), first = TOP + netH + PORCH;
  const decks: Deck[] = [{ id: "net", x: EDGE, y: TOP, w: w - 2 * EDGE, h: netH, side: 0 }];
  cols.forEach((col, i) => {
    // 高さは、中にいる数で決める。画面に余りがあれば等しく足し、足りなければ下に伸ばす
    const above: number[] = col.map((n, r) => !r ? 0 : n.nic ? PORCH : GAP), need = col.map(n => tall(n, small(n)));
    const avail = bottom - first - add(above), more = Math.max(0, avail - add(need)) / col.length, x = i ? EDGE + half + aisle : EDGE;
    let y = first;
    col.forEach((n, r) => {
      y += above[r];
      const h = need[r] + more, d: Deck = { id: n.id, x, y, w: wide, h, side: i ? 1 : -1 };
      if (n.nic) d.nic = { x: x + wide / 2, y };
      if (n.leg && routing) d.leg = { ...n.leg, x: i ? x : x + wide, y: y + Math.min(h / 2, 150) }; // 高い枠でも、札は上のほうに置く
      decks.push(d); y += h;
    });
  });
  const end = Math.max(bottom, ...decks.map(d => d.y + d.h));
  const sides = decks.filter(d => d.leg);
  const router = routing ? (() => {
    const y0 = Math.min(...sides.map(d => d.y)), y1 = Math.max(...sides.map(d => d.y + d.h));
    return { x: two ? w / 2 - aisle / 2 + 16 : w - EDGE - aisle + 24, y: y0, w: aisle - (two ? 32 : 24), h: y1 - y0 };
  })() : undefined;
  for (const d of decks.slice(1)) {
    const mine = inside.get(d.id)!, l = [...mine, ...peers.get(d.id) ?? []];
    if (!l.length) continue;
    const pad = d.leg ? 26 : 10, x0 = d.x + (d.side > 0 ? pad : 10), cw = d.w - 10 - pad, own = new Set(mine);
    const base = lines(nets.find(n => n.id === d.id)!, small(nets.find(n => n.id === d.id)!)), used = base.slice(0, Math.ceil(l.length / per)), k = (d.h - HEAD - add(base)) / used.length;
    const high = used.map(b => b + k), tops = high.map((_, r) => d.y + HEAD + add(high.slice(0, r)));
    const items: Item[] = l.map((id, i) => {
      const r = Math.floor(i / per), len = Math.min(per, l.length - r * per), guest = own.has(id), leg = foot.has(id), top = tops[r], below = guest ? LINE : leg ? FOOT : 24;
      const low = top + (guest ? 26 : 12), deep = Math.max(low, top + high[r] - below - 4);
      return { id, guest, line: guest || leg, x: x0 + cw * (i % per + 0.5) / len, low, high: Math.min(deep, low + SWAY), below };
    });
    // 余った高さの分だけ、全体を下げる
    const spare = Math.max(0, tops[0] + high[0] - Math.max(...items.filter((_, i) => i < per).map(i => i.high + i.below + 4)));
    for (const i of items) { i.low += spare * 0.35; i.high += spare * 0.35; }
    const fixed = [...d.leg ? [d.leg] : [], ...d.nic ? [d.nic] : []], away = new Set(guests.filter(g => g.on.length > 1).map(g => g.id));
    const ys = scatter(items, fixed, new Map(items.filter(i => away.has(i.id) || foot.has(i.id)).map(i => [i.id, d.side > 0 ? d.x : d.x + d.w])));
    items.forEach((i, n) => spots.set(i.id, { x: i.x, y: ys[n] }));
  }
  return { decks, spots, router, height: end + h - bottom };
}

interface Item extends Omit<Point, "y"> { id: string; guest: boolean; line: boolean; low: number; high: number; below: number } // below は、中心から文字の下までの高さ。line は、線の出どころになるもの（ゲストの本体と足）
// 線と点の距離。端は線の内側だけを見る
function gap(p: Point, a: Point, b: Point): number {
  const dx = b.x - a.x, dy = b.y - a.y, t = ((p.x - a.x) * dx + (p.y - a.y) * dy) / (dx * dx + dy * dy || 1);
  return t <= 0.02 || t >= 0.98 ? Infinity : Math.hypot(a.x + dx * t - p.x, a.y + dy * t - p.y);
}
const STARTS = [[0, 8, 2, 7, 1], [8, 0, 6, 1, 7], [4, 0, 8, 3, 6], [0, 4, 8, 2, 5], [8, 4, 0, 6, 3], [4, 8, 0, 5, 2]]; // STEPS までの高さ
// 丸が一直線に並ぶと、線が重なって見分けられない。どの 2 つを結ぶ線も、ほかの丸の上をなるべく通らない高さを選ぶ。
// fixed は、線の行き先になる札。side は、別のブリッジへ真横に伸びる点線の行き先の x
export function scatter(items: Item[], fixed: Point[], side: Map<string, number>): number[] {
  const at = (i: Item, k: number) => i.low + (i.high - i.low) * k / STEPS;
  const many = items.length > 18, huge = items.length > 32; // 多いときは、計算を軽くする
  const p: Point[] = items.map((i, n) => ({ x: i.x, y: at(i, STARTS[0][n % 5]) }));
  const near = (d: number, r: number) => d < r ? (r - d) ** 2 : 0;
  // n をその高さに置いたときの、n が関わる重なり
  const cost = (n: number): number => {
    let sum = 0;
    for (const f of fixed) if (Math.abs(f.x - p[n].x) < 60) sum += 4 * near(Math.abs(f.y - p[n].y), items[n].guest ? 48 : 44); // 札に近すぎる
    for (let i = 0; i < p.length; i++) {
      if (i === n) continue;
      if (Math.abs(p[i].x - p[n].x) < 58) { const up = p[i].y < p[n].y ? i : n, low = up === i ? n : i; sum += 4 * near(p[low].y - p[up].y, items[up].below + (items[low].guest ? 24 : 12)); } // 上の丸の文字に重なる
      for (const f of fixed) { if (items[i].line) sum += near(gap(p[n], p[i], f), items[n].guest ? 30 : 22); if (items[n].line) sum += near(gap(p[i], p[n], f), items[i].guest ? 30 : 22); }
      const s = side.get(items[i].id), t = side.get(items[n].id);
      if (s !== undefined) sum += 3 * near(gap(p[n], p[i], { x: s, y: p[i].y }), 32);
      if (t !== undefined) sum += 3 * near(gap(p[i], p[n], { x: t, y: p[n].y }), 32);
      if (huge) continue;
      for (let j = i + 1; j < p.length; j++) if (j !== n) {
        if (items[i].line || items[j].line) sum += near(gap(p[n], p[i], p[j]), items[n].guest ? 30 : 22);
        if (items[n].line || items[j].line) sum += near(gap(p[i], p[n], p[j]), items[i].guest ? 30 : 22);
        if (items[n].line || items[i].line) sum += near(gap(p[j], p[n], p[i]), items[j].guest ? 30 : 22);
      }
    }
    return sum;
  };
  let best: number[] = [], least = Infinity;
  for (const start of items.length > 9 ? STARTS.slice(0, 1) : STARTS) { // 始め方で結果が変わるので、少ないときは何通りか試す
    items.forEach((i, n) => { p[n].y = at(i, start[n % 5]); });
    for (let round = 0, moved = true; moved && round < (many ? 1 : 6); round++) {
      moved = false;
      for (let n = 0; n < p.length; n++) {
        const had = p[n].y; let y = had, low = cost(n);
        for (let k = 0; k <= STEPS; k += many ? 2 : 1) { p[n].y = at(items[n], k); const c = cost(n); if (c < low - 1) { low = c; y = p[n].y; } }
        p[n].y = y; moved ||= y !== had;
      }
    }
    const sum = p.reduce((t, _, n) => t + cost(n), 0);
    if (sum < least - 1) { least = sum; best = p.map(q => q.y); }
  }
  return best;
}

// 点をつなぐ道。角は丸める
export class Track {
  private d: number[] = [0];
  constructor(readonly p: Point[]) { for (let i = 1; i < p.length; i++) this.d.push(this.d[i - 1] + Math.hypot(p[i].x - p[i - 1].x, p[i].y - p[i - 1].y)); }
  get len(): number { return this.d[this.d.length - 1]; }
  at(t: number): [number, number] {
    const s = Math.max(0, Math.min(1, t)) * this.len; let i = 1;
    while (i < this.p.length - 1 && this.d[i] < s) i++;
    const a = this.p[i - 1], b = this.p[i] ?? a, k = (s - this.d[i - 1]) / (this.d[i] - this.d[i - 1] || 1);
    return [a.x + (b.x - a.x) * k, a.y + (b.y - a.y) * k];
  }
  draw(g: { moveTo(x: number, y: number): void; lineTo(x: number, y: number): void }): void { this.p.forEach((p, i) => i ? g.lineTo(p.x, p.y) : g.moveTo(p.x, p.y)); }
  static through(points: Point[], r = 16): Track {
    const l = points.filter((p, i) => !i || Math.hypot(p.x - points[i - 1].x, p.y - points[i - 1].y) > 0.5), out: Point[] = [l[0]];
    for (let i = 1; i < l.length - 1; i++) {
      const [a, b, c] = [l[i - 1], l[i], l[i + 1]], u = Math.hypot(a.x - b.x, a.y - b.y), v = Math.hypot(c.x - b.x, c.y - b.y), k = Math.min(r, u / 2, v / 2);
      const p = { x: b.x + (a.x - b.x) / u * k, y: b.y + (a.y - b.y) / u * k }, q = { x: b.x + (c.x - b.x) / v * k, y: b.y + (c.y - b.y) / v * k };
      for (let n = 0; n <= 4; n++) { const t = n / 4, s = 1 - t; out.push({ x: s * s * p.x + 2 * s * t * b.x + t * t * q.x, y: s * s * p.y + 2 * s * t * b.y + t * t * q.y }); }
    }
    if (l.length > 1) out.push(l[l.length - 1]);
    return new Track(out);
  }
  static curve(from: Point, to: Point, c: [number, number]): Track {
    return new Track(Array.from({ length: 15 }, (_, i) => { const t = i / 14, u = 1 - t; return { x: u * u * from.x + 2 * u * t * c[0] + t * t * to.x, y: u * u * from.y + 2 * u * t * c[1] + t * t * to.y }; }));
  }
}

export interface Box extends Point { w: number; h: number } // x と y は左上
// 線の上で、大きさ w × h の札が、丸や名前にいちばん重ならない場所。前に選んだ場所 last が空いていれば動かさない
export function clearest(at: (t: number) => [number, number], w: number, h: number, boxes: Box[], first = 0.5, last?: number): number {
  const over = (t: number) => {
    const [x, y] = at(t);
    return boxes.reduce((n, b) => n + Math.max(0, Math.min(x + w / 2, b.x + b.w) - Math.max(x - w / 2, b.x)) * Math.max(0, Math.min(y + h / 2, b.y + b.h) - Math.max(y - h / 2, b.y)), 0);
  };
  const ts = [first, 0.5, 0.42, 0.58, 0.34, 0.66, 0.26, 0.74, 0.18, 0.82];
  if (last !== undefined) ts.unshift(last);
  let best = ts[0], least = over(best);
  for (const t of ts) { if (!least) break; const n = over(t); if (n < least * 0.8) [best, least] = [t, n]; }
  return best;
}
