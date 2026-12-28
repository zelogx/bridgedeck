// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

// Claude のアプリ（標準入出力の MCP）と、Bridgedeck（HTTPS）の間の中継。1 行を受け取り、そのまま送り、答えを 1 行で返す。
// ファイルもコマンドも使わない。つなぐ相手は、connection.json にある 1 つだけ。
"use strict";
const fs = require("fs"), https = require("https"), path = require("path"), readline = require("readline");

const c = JSON.parse(fs.readFileSync(path.join(__dirname, "connection.json"), "utf8"));
const agent = new https.Agent({ keepAlive: true, maxSockets: 8, ca: c.ca, servername: c.name, minVersion: "TLSv1.2" });
const LIMIT = 8 << 20;

function send(line) {
  return new Promise((ok, ng) => {
    const r = https.request({
      agent, host: c.host, port: c.port, path: "/mcp", method: "POST", timeout: 45000,
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${c.token}`, "Content-Length": Buffer.byteLength(line) },
    }, w => {
      const l = []; let n = 0;
      w.on("data", d => { n += d.length; if (n > LIMIT) r.destroy(new Error("too large")); else l.push(d); });
      w.on("error", ng);
      w.on("end", () => ok({ code: w.statusCode, body: Buffer.concat(l).toString("utf8").trim() }));
    });
    r.on("timeout", () => r.destroy(new Error("timeout")));
    r.on("error", ng);
    r.end(line);
  });
}

const where = `https://${c.host}:${c.port}/`;
function why(e) {
  if (e.code === "ENOTFOUND" || e.code === "EAI_AGAIN") return `This computer cannot find the name ${c.host}. Open ${where} in a browser on this computer to check. The name must be in DNS or in the hosts file.`;
  if (/CERT|SELF_SIGNED|ISSUER|ALTNAME/.test(e.code || "")) return `The certificate of ${where} is not the expected one. Log in to Bridgedeck, make a new connection file and install it again.`;
  return `Bridgedeck does not answer at ${where}. Check that this computer is on the same network (or VPN), and that "bridgedeck status" on the Proxmox VE host is fine.`;
}
const REVOKED = "This connection was removed or has expired. Log in to Bridgedeck, make a new connection file and install it again.";

// つながらないときも、アプリの起動は止めない。道具の一覧は作ったときの写しで答え、使ったときに理由を伝える
function offline(q, text) {
  const out = { jsonrpc: "2.0", id: q.id };
  if (q.method === "tools/call") return { ...out, result: { content: [{ type: "text", text }], isError: true } };
  if (q.method === "ping") return { ...out, result: {} };
  const s = c.offline[q.method];
  if (!s) return { ...out, error: { code: -32000, message: text } };
  const want = q.params && q.params.protocolVersion;
  return { ...out, result: q.method === "initialize" && c.versions.includes(want) ? { ...s, protocolVersion: want } : s };
}

let open = 0, ended = false;
const finish = () => { if (ended && !open) process.exit(0); };
readline.createInterface({ input: process.stdin, crlfDelay: Infinity }).on("line", async line => {
  if (!line.trim()) return;
  let q;
  try { q = JSON.parse(line); } catch { return; }
  open++;
  let text = "";
  try {
    const w = await send(line);
    if (w.code === 200 && w.body) process.stdout.write(`${w.body}\n`);
    else if (w.code === 401) text = REVOKED;
    else if (w.code === 503) text = "Bridgedeck cannot confirm your permission with Proxmox VE right now. Check that the Proxmox VE host is fine, and try again in a minute.";
    else if (w.code !== 200 && w.code !== 202) text = `Bridgedeck answered with an error (HTTP ${w.code}). Try again in a moment.`;
  } catch (e) { text = why(e); process.stderr.write(`${e.code || e.message}\n`); }
  if (text && q.id !== undefined && q.id !== null) process.stdout.write(`${JSON.stringify(offline(q, text))}\n`);
  open--; finish();
}).on("close", () => { ended = true; finish(); });
