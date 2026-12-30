// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx
// VPN の利用者をたどる、日本語の動く画面を作る。使い方: AT=x,y node vpn-ja.mjs 出力先（AT なしは、位置を見るための 1 枚だけ）
// 動く画面は、画面の時計を少しずつ進めて 1 枚ずつ撮り、ffmpeg で animated WebP にする
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { dirname, extname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright";
import { cpu, diagnosis, flows, hello, host, sources } from "./vpn-scene.mjs";

const OUT = process.argv[2] ?? "assets", ROOT = join(dirname(fileURLToPath(import.meta.url)), "../../cmd/bridgedeck-web/static"), FPS = 12;
const TYPES = { ".html": "text/html", ".css": "text/css", ".js": "text/javascript", ".svg": "image/svg+xml" };
mkdirSync(OUT, { recursive: true });
// 配るのは、始めるときに見つけた static の中のファイルだけ。要求の文字列でファイルを開かない
const FILES = new Map(readdirSync(ROOT, { recursive: true, withFileTypes: true }).filter(e => e.isFile()).map(e => join(e.parentPath, e.name)).map(f => [f.slice(ROOT.length).replaceAll("\\", "/"), f]));
const server = createServer((q, r) => {
  const f = FILES.get(q.url === "/" ? "/index.html" : q.url);
  if (!f) { r.statusCode = 404; r.end(); return; }
  r.setHeader("Content-Type", TYPES[extname(f)] ?? "text/plain"); r.end(readFileSync(f));
}).listen(0, "127.0.0.1");
await new Promise(f => server.once("listening", f));
const browser = await chromium.launch({ executablePath: process.env.CHROMIUM });

// 画面を開き、時計を warm 秒進めて落ち着かせる。step(ms) で先へ進める
async function open(lang, mode, width, height, warm) {
  const page = await browser.newPage({ viewport: { width, height }, locale: lang === "ja" ? "ja-JP" : "en-US" });
  let ws, n = 0, t = 0;
  const T0 = Date.now();
  page.on("pageerror", e => { throw e; });
  await page.clock.install({ time: T0 }); await page.clock.pauseAt(T0 + 1000);
  await page.addInitScript(m => localStorage.setItem("bridgedeck.view", m), mode);
  await page.route("**/api/session", r => r.fulfill({ json: { user: "admin@pve", capture: true, block: true, login: true } }));
  await page.route("**/api/inbound*", r => r.fulfill({ json: sources() }));
  await page.route("**/api/stop*", r => r.fulfill({ json: { at: "host" } }));
  await page.route("**/api/consoles", r => r.fulfill({ json: [{ vmid: 103, ip: "10.0.1.1", direct: false }] }));
  await page.route("**/api/connections", r => r.fulfill({ json: [] }));
  await page.route("**/api/diagnose*", r => r.request().url().includes("text=ask") ? r.fulfill({ body: "" }) : r.fulfill({ json: r.request().url().includes("brief") ? { collector: true, problems: 0, gateways: 0 } : diagnosis(lang) }));
  const send = (type, data) => ws.send(JSON.stringify({ schema: "v1", type, node: "pve", ts: T0 + t, data }));
  await page.routeWebSocket(/\/ws$/, s => { ws = s; for (const m of hello()) send(...m); });
  await page.goto(`http://127.0.0.1:${server.address().port}/`);
  while (!ws) await new Promise(f => setTimeout(f, 20));
  const step = async ms => {
    if (Math.floor(t / 2000) !== Math.floor((t - ms) / 2000) || !t) { send("flows.delta", flows(n++)); send("guests.cpu", cpu()); send("host.load", host()); await new Promise(f => setTimeout(f, 15)); }
    t += ms; await page.clock.runFor(ms);
  };
  for (let i = 0; i < warm * 10; i++) await step(100);
  return { page, step };
}

const { page, step } = await open("ja", "deck", 1500, 900, 24);
if (!process.env.AT) { await page.screenshot({ path: join(OUT, "vpn-still.png") }); await browser.close(); server.close(); process.exit(); }
const dir = mkdtempSync(join(tmpdir(), "shoot-")), at = process.env.AT.split(",").map(Number);
await page.evaluate(() => { const c = document.createElement("div"); c.id = "vcur"; c.style = "position:fixed;left:0;top:0;z-index:100;pointer-events:none"; c.innerHTML = '<svg width="30" height="30" viewBox="0 0 24 24"><path d="M4 2l15 11.5-7 .8 4 7.4-2.9 1.4-3.9-7.5L4 20z" fill="#fff" stroke="#0a0f1e" stroke-width="1.3"/></svg>'; document.body.append(c); });
const ease = x => x <= 0 ? 0 : x >= 1 ? 1 : x * x * (3 - 2 * x), away = [500, 830];
for (let i = 0; i < 9 * FPS; i++) {
  const t = i / FPS, k = t < 3 ? ease((t - 0.7) / 1) : 1 - ease((t - 3) / 0.8);
  await page.evaluate(([x, y]) => { document.getElementById("vcur").style.transform = `translate(${x - 4}px,${y - 2}px)`; }, away.map((v, j) => v + (at[j] - v) * k));
  if (i === 2 * FPS) await page.mouse.click(...at); if (i === 3 * FPS) await page.mouse.move(...away);
  await step(1000 / FPS); await page.screenshot({ path: join(dir, `${String(i).padStart(3, "0")}.jpg`), type: "jpeg", quality: 95, clip: { x: 0, y: 0, width: 1160, height: 900 } });
}
const ff = a => execFileSync("ffmpeg", ["-loglevel", "error", "-y", "-framerate", String(FPS), "-i", join(dir, "%03d.jpg"), ...a]);
ff(["-vf", "scale=1000:-1:flags=lanczos", "-c:v", "libwebp_anim", "-quality", "72", "-compression_level", "5", "-loop", "0", join(OUT, "vpn-ja.webp")]);
ff(["-vf", "fps=10,scale=1000:-1:flags=lanczos,split[a][b];[a]palettegen=max_colors=160:stats_mode=diff[p];[b][p]paletteuse=dither=none:diff_mode=rectangle", join(OUT, "vpn-ja.gif")]);
rmSync(dir, { recursive: true });
await browser.close(); server.close();
