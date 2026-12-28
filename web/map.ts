// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

// 地図。外から始まった接続を国ごとに見せ、こちらから出た通信は控えめに重ねる。
import { clock } from "./clock";
import { locale, T } from "./i18n";
import { Country, Model } from "./model";
import { SHAPES, SPOTS, WORLD } from "./world";

const TAU = Math.PI * 2, IN = "#ff7a5c", OUT = "#4de1c1";
const names = new Intl.DisplayNames([locale], { type: "region" });
export function countryName(code: string): string {
  if (!code) return T("国が不明");
  try { return names.of(code) ?? code; } catch { return code; }
}

export class WorldMap {
  private shapes = SHAPES.map(([code, d]) => ({ code, path: new Path2D(d) }));
  private spots: { id: string; x: number; y: number; r: number }[] = [];
  constructor(private model: Model) {}

  hit(x: number, y: number): string | null {
    let best: string | null = null, d = 10;
    for (const s of this.spots) {
      const k = Math.hypot(s.x - x, s.y - y) - s.r;
      if (k < d) { d = k; best = s.id; }
    }
    return best;
  }

  draw(g: CanvasRenderingContext2D, w: number, h: number, time: number, still: boolean, focus: string | null): void {
    const top = 66, k = Math.min((w - 40) / WORLD.w, (h - top - 64) / WORLD.h);
    const ox = (w - WORLD.w * k) / 2, oy = top + (h - top - 64 - WORLD.h * k) / 2;
    const at = (code: string): [number, number] | null => { const s = SPOTS[code]; return s ? [ox + s[0] * k, oy + s[1] * k] : null; };
    const list = this.model.countries(), by = new Map(list.map(c => [c.code, c]));
    const max = Math.max(1, ...list.map(c => c.syn));
    const heat = (c?: Country) => c && c.syn ? 0.2 + 0.5 * Math.log1p(c.syn) / Math.log1p(max) : 0;

    g.save(); g.translate(ox, oy); g.scale(k, k); g.lineWidth = 0.6 / k; g.lineJoin = "round";
    for (const s of this.shapes) {
      g.fillStyle = "#15223b"; g.fill(s.path);
      const a = heat(by.get(s.code));
      if (a) { g.globalAlpha = a; g.fillStyle = IN; g.fill(s.path); g.globalAlpha = 1; }
      g.strokeStyle = "#2c3d5e"; g.stroke(s.path);
    }
    g.restore();

    const home = at(this.model.home), now = clock.now();
    this.spots = [];
    for (const c of [...list].reverse()) {
      const p = at(c.code);
      if (!p || c.code === this.model.home) continue;
      const id = `c${c.code}`, lit = !focus || focus === id;
      const live = c.syn > 0 && now - c.seen < 20_000;
      if (home) {
        const cx = (p[0] + home[0]) / 2, cy = (p[1] + home[1]) / 2 - Math.abs(p[0] - home[0]) * 0.2 - 14;
        const run = (from: [number, number], to: [number, number], n: number, speed: number, r: number) => {
          for (let i = 0; i < n; i++) {
            const t = (time * speed + i / n) % 1, u = 1 - t;
            g.beginPath(); g.arc(u * u * from[0] + 2 * u * t * cx + t * t * to[0], u * u * from[1] + 2 * u * t * cy + t * t * to[1], r, 0, TAU); g.fill();
          }
        };
        g.lineCap = "round";
        if (c.peers) { // こちらから出た通信など。細く
          g.globalAlpha = lit ? 0.3 : 0.08; g.strokeStyle = g.fillStyle = OUT; g.lineWidth = 1;
          g.beginPath(); g.moveTo(...home); g.quadraticCurveTo(cx, cy, ...p); g.stroke();
          if (c.out > 0 && !still) run(home, p, 3, 0.12, 1.4);
        }
        if (c.syn) {
          g.globalAlpha = lit ? (live ? 0.75 : 0.3) : 0.1; g.strokeStyle = g.fillStyle = IN; g.lineWidth = 1 + 3 * Math.log1p(c.syn) / Math.log1p(max);
          g.beginPath(); g.moveTo(...p); g.quadraticCurveTo(cx, cy, ...home); g.stroke();
          g.globalAlpha = lit ? 1 : 0.15;
          if (live && !still) run(p, home, Math.min(6, 1 + Math.ceil(Math.log2(c.syn + 1))), 0.3, 2.6);
        }
      }
      const r = c.syn ? 5 + 8 * Math.log1p(c.ips) / Math.log1p(Math.max(60, ...list.map(x => x.ips))) : 3.5;
      g.globalAlpha = lit ? 1 : 0.25;
      g.beginPath(); g.arc(p[0], p[1], r, 0, TAU);
      g.fillStyle = c.syn ? "#3a1a1c" : "#0c2430"; g.fill();
      g.strokeStyle = c.syn ? IN : OUT; g.lineWidth = 2; g.stroke();
      this.spots.push({ id, x: p[0], y: p[1], r });
    }
    // 同じ国の中からの接続は、このホストの右に出て戻る輪で見せる
    const own = by.get(this.model.home);
    if (home && own) {
      const id = `c${own.code}`, lit = !focus || focus === id, live = own.syn > 0 && now - own.seen < 20_000, [x, y] = home;
      const ring = (size: number, color: string, alpha: number, width: number, n: number, speed: number, r: number) => {
        const at = (t: number): [number, number] => { const u = 1 - t, k = 3 * u * t; return [x + k * size, y + k * (u - t) * -size * 0.75]; };
        g.strokeStyle = g.fillStyle = color; g.globalAlpha = alpha; g.lineWidth = width; g.lineCap = "round";
        g.beginPath(); g.moveTo(x, y); g.bezierCurveTo(x + size, y - size * 0.75, x + size, y + size * 0.75, x, y); g.stroke();
        g.globalAlpha = lit ? 1 : 0.15;
        for (let i = 0; i < n; i++) { g.beginPath(); g.arc(...at((time * speed + i / n) % 1), r, 0, TAU); g.fill(); }
      };
      if (own.peers) ring(46, OUT, lit ? 0.3 : 0.08, 1, own.out > 0 && !still ? 2 : 0, 0.2, 1.4);
      if (own.syn) ring(84, IN, lit ? (live ? 0.75 : 0.3) : 0.1, 1 + 3 * Math.log1p(own.syn) / Math.log1p(max), live && !still ? 4 : 0, 0.35, 2.6);
      if (focus === id) { g.globalAlpha = 1; g.strokeStyle = "#f0f6ff"; g.lineWidth = 1.5; g.beginPath(); g.arc(x, y, 12, 0, TAU); g.stroke(); }
      this.spots.push({ id, x, y, r: 9 });
    }
    g.globalAlpha = 1; g.textBaseline = "middle"; g.lineJoin = "round";
    const text = (s: string, x: number, y: number, font: string, fill: string, align: CanvasTextAlign = "center") => {
      g.font = font; g.textAlign = align; g.lineWidth = 4; g.strokeStyle = "#070b14"; g.strokeText(s, x, y); g.fillStyle = fill; g.fillText(s, x, y);
    };
    if (home) {
      g.beginPath(); g.arc(home[0], home[1], 7, 0, TAU); g.fillStyle = "#f0f6ff"; g.fill();
      text(T("このホスト"), home[0], home[1] - 18, "600 13px system-ui, sans-serif", "#f0f6ff");
    }
    // 名前は、来た回数の多い 8 か国と、選んだ国。重なるものは省く
    const used: [number, number, number][] = [];
    const show = list.filter(c => at(c.code));
    const order = [...show.filter(c => c.code === this.model.home), ...show.filter(c => focus === `c${c.code}`), ...show.filter(c => c.syn).slice(0, 8), ...show.filter(c => !c.syn).slice(0, 4)];
    for (const c of new Set(order)) {
      const [x, y] = at(c.code)!, label = c.syn ? T`${countryName(c.code)}  ${c.syn.toLocaleString(locale)} 回` : countryName(c.code);
      g.font = "600 13px system-ui, sans-serif";
      const half = g.measureText(label).width / 2, ly = y + 24;
      if (used.some(([a, b, n]) => Math.abs(a - x) < n + half + 6 && Math.abs(b - ly) < 18)) continue;
      used.push([x, ly, half]);
      text(label, x, ly, "600 13px system-ui, sans-serif", c.syn ? "#ffb3a1" : "#a9d9cf");
    }
    if (!this.model.located) text(T("国のデータがありません"), w / 2, h / 2, "600 16px system-ui, sans-serif", "#e8eefa");
    else if (!list.some(c => c.syn)) text(T("外から始まった接続は、まだありません"), w / 2, h - 62, "14px system-ui, sans-serif", "#a7b5cc");
  }
}
