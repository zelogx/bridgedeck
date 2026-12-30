// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx
// Qiita の記事に載せる日本語の画面を作る。使い方: node tools/screens/qiita.mjs 出力先
// 動く画面は、画面の時計を少しずつ進めて 1 枚ずつ撮り、ffmpeg で animated WebP にする
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { dirname, extname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright";
import { cpu, diagnosis, flows, hello, host, sources } from "./scene.mjs";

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
  await page.route("**/api/diagnose*", r => r.request().url().includes("text=ask") ? r.fulfill({ body: "" }) : r.fulfill({ json: r.request().url().includes("brief") ? { collector: true, problems: 1, gateways: 0 } : diagnosis(lang) }));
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

{ // 画面の操作も任せる
  const { page, step } = await open("ja", "deck", 1500, 1500, 24);
  await page.click("#diagopen"); for (let i = 0; i < 5; i++) { await step(100); await new Promise(f => setTimeout(f, 60)); }
  await page.click("#askgo"); await page.check('input[name="askmode"][value="fix"]');
  await page.fill("#asktext", "CT 201 から、社内アプリの 8080 番に届きません");
  for (let i = 0; i < 5; i++) { await step(100); await new Promise(f => setTimeout(f, 60)); }
  await page.locator("#askcopy").scrollIntoViewIfNeeded();
  await page.evaluate(() => document.activeElement?.blur());
  await page.locator("#ask").screenshot({ path: join(OUT, "qiita-ask-ja.png") }); await page.close();
}
const dir = mkdtempSync(join(tmpdir(), "shoot-")), { page, step } = await open("ja", "deck", 1500, 900, 24);
for (let i = 0; i < 6 * FPS; i++) { await step(1000 / FPS); await page.screenshot({ path: join(dir, `${String(i).padStart(3, "0")}.jpg`), type: "jpeg", quality: 95, clip: { x: 0, y: 0, width: 1160, height: 900 } }); }
const ff = a => execFileSync("ffmpeg", ["-loglevel", "error", "-y", "-framerate", String(FPS), "-i", join(dir, "%03d.jpg"), ...a]);
ff(["-vf", "scale=1000:-1:flags=lanczos", "-c:v", "libwebp_anim", "-quality", "72", "-compression_level", "5", "-loop", "0", join(OUT, "bridges-ja.webp")]);
ff(["-vf", "fps=10,scale=1000:-1:flags=lanczos,split[a][b];[a]palettegen=max_colors=160:stats_mode=diff[p];[b][p]paletteuse=dither=none:diff_mode=rectangle", join(OUT, "bridges-ja.gif")]);
rmSync(dir, { recursive: true });
await browser.close(); server.close();
