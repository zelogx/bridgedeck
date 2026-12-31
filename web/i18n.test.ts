// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

// 訳し忘れと、使われていない訳を見つける。リポジトリの一番上で動かす。
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import test from "node:test";
import { EN } from "./en";
import { hms, locale, serverText, tr } from "./i18n";
import { JA, JA_PATTERNS } from "./ja-server";

const JP = /[\u3000-\u30ff\u4e00-\u9fff\uff00-\uffef]/;
// 引用符の中身の \\ を戻す
const unquote = (s: string) => s.replace(/\\(u[0-9a-fA-F]{4}|.)/gs, (_, c: string) => c.length > 1 ? String.fromCharCode(parseInt(c.slice(1), 16)) : ({ n: "\n", t: "\t" } as Record<string, string>)[c] ?? c);
interface Found { key: string; wrapped: boolean }
// ソースの文字列を順に取り出す。テンプレートは、入れる値を {0} にした形で返す
function strings(s: string, go = false): Found[] {
  const out: Found[] = [];
  const code = (i: number, end: string): number => {
    let prev = "", depth = 0;
    while (i < s.length) {
      const c = s[i];
      if (end && !depth && c === end) return i;
      if (s.startsWith("//", i)) { i = s.indexOf("\n", i); if (i < 0) return s.length; continue; }
      if (s.startsWith("/*", i)) { i = s.indexOf("*/", i) + 2; continue; }
      if (!go && c === "/" && /[(,=:?&|!]\s*$/.test(prev)) { let cl = false; i++; while (s[i] !== "/" || cl) { if (s[i] === "\\") i++; else if (s[i] === "[") cl = true; else if (s[i] === "]") cl = false; i++; } i++; prev += "/"; continue; }
      if (go && c === "'") { i++; while (s[i] !== "'") i += s[i] === "\\" ? 2 : 1; i++; continue; }
      if (go && c === "`") { i = s.indexOf("`", i + 1) + 1; continue; }
      if (c === '"' || c === "'") {
        let j = i + 1; while (s[j] !== c) j += s[j] === "\\" ? 2 : 1;
        out.push({ key: unquote(s.slice(i + 1, j)), wrapped: /(^|[^\w$.])T\($/.test(prev) });
        prev += '""'; i = j + 1; continue;
      }
      if (c === "`") {
        const f: Found = { key: "", wrapped: /(^|[^\w$.])T$/.test(prev) }; out.push(f);
        let n = 0; i++;
        while (s[i] !== "`") {
          if (s[i] === "\\") { f.key += s[i + 1]; i += 2; } else if (s.startsWith("${", i)) { f.key += `{${n++}}`; i = code(i + 2, "}") + 1; } else f.key += s[i++];
        }
        i++; prev += "``"; continue;
      }
      if (c === "{") depth++; else if (c === "}") depth--;
      prev = (prev + c).slice(-12); i++;
    }
    return i;
  };
  code(0, "");
  return out;
}

const sources = readdirSync("web").filter(f => f.endsWith(".ts") && !f.endsWith(".test.ts") && !["en.ts", "ja-server.ts", "i18n.ts", "world.ts"].includes(f));
const html = readFileSync("cmd/bridgedeck-web/static/index.html", "utf8").split("<!--").map((p, i) => i ? p.slice(p.indexOf("-->") + 3) : p).join("").replace(/<select class="lang".*?<\/select>/g, "");
const inHTML = [...html.matchAll(/>([^<]+)</g), ...html.matchAll(/(?:aria-label|title|placeholder)="([^"]+)"/g)].map(m => m[1].trim()).filter(x => JP.test(x));

test("画面の日本語は、すべて T で包まれ、英訳がある。使われていない訳はない", () => {
  const used = new Set(inHTML);
  for (const f of sources) for (const x of strings(readFileSync(`web/${f}`, "utf8"))) {
    if (!JP.test(x.key)) continue;
    assert.ok(x.wrapped, `${f}: T で包まれていない「${x.key}」`);
    used.add(x.key);
  }
  assert.deepEqual([...used].filter(k => EN[k] === undefined), [], "英訳がない");
  assert.deepEqual(Object.keys(EN).filter(k => !used.has(k)), [], "使われていない訳");
});

test("英訳には日本語が残らず、入れる値がそろっている", () => {
  for (const [k, v] of Object.entries(EN)) {
    const n = new Set(k.match(/\{\d+\}/g)), args = [...n].map((_, i) => `<${i}>`), out = tr("en", k, args);
    assert.ok(!JP.test(out), `${k} → ${out}`);
    if (typeof v === "string") for (const p of v.match(/\{\d+\}/g) ?? []) assert.ok(n.has(p), k);
    // 日本語でだけ要るすき間（{0}{1}から の {1}）のほかは、値を落とさない
    if (!["{0}{1}から", "{0}{1}へ"].includes(k)) for (const a of args) assert.ok(out.includes(a) || out.includes(a.toLowerCase()), `${k} の ${a}`);
  }
});

test("サーバーの文は英語で、日本語の表はその文と一致している", () => {
  const walk = (d: string): string[] => readdirSync(d, { withFileTypes: true }).flatMap(e => e.isDirectory() ? walk(`${d}/${e.name}`) : e.name.endsWith(".go") && !e.name.endsWith("_test.go") ? [`${d}/${e.name}`] : []);
  // diagnose/text.go は端末に出す文で、画面を通らない。日英を並べて書き、Go のテストで両方を確かめる
  const all = [...walk("cmd"), ...walk("internal")].filter(f => f !== "internal/diagnose/text.go").flatMap(f => strings(readFileSync(f, "utf8"), true).map(x => ({ f, s: x.key })));
  const jp = all.filter(x => JP.test(x.s) && !/IP アドレスでは|この PC の hosts|」を足して/.test(x.s)); // IP で開いた人には、両方の言葉で出す
  assert.deepEqual(jp, []);
  const set = new Set(all.map(x => x.s));
  assert.deepEqual(Object.keys(JA).filter(k => !set.has(k)), [], "サーバーにない文");
  assert.ok(JA_PATTERNS.length > 0);
});

test("値の入ったサーバーの文を、日本語にする", () => {
  const ja = (s: string) => serverText("ja", s);
  assert.equal(ja("You share one IP with other homes and can use only 240 ports. Inbound connections have not been tested yet."), "1 つの IP をほかの家と分け合い、使えるのは 240 ポートだけです。着信が届くかは、まだ確かめていません。");
  assert.equal(ja("192.0.2.0/24 guest 104 (0 = all) RST=true 86400 s"), "192.0.2.0/24 対象 104（0 は全ゲスト） RST=true 86400 秒");
  assert.equal(ja("192.0.2.0/24 guest 0 (0 = all) RST=false no expiry (failed: the blocking service is not running)"), "192.0.2.0/24 対象 0（0 は全ゲスト） RST=false 期限なし（失敗: ブロックの機能が動いていません）");
  assert.equal(ja("something new"), "something new");
  assert.equal(serverText("en", "login failed"), "login failed");
  assert.equal(tr("en", "{0} 日前", ["1"]) + tr("en", "{0} 日前", ["3"]), "1 day ago3 days ago");
});

test("使い回す時刻の書式は、toLocaleTimeString と同じ文字を出す", () => {
  for (const h of [0, 9, 12, 23]) { const d = new Date(2026, 11, 31, h, 5, 7); assert.equal(hms(d.getTime()), d.toLocaleTimeString(locale, { hour12: false })); }
});
