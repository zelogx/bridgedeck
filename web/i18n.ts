// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

// 画面の言葉。日本語の文をそのまま書いて T で包み、英語は en.ts に集める。
// サーバーから来る文（英語）は srv で包み、日本語は ja-server.ts に集める。
import { EN } from "./en";
import { JA, JA_PATTERNS } from "./ja-server";

export type Lang = "ja" | "en";
export type Entry = string | ((...a: string[]) => string);
const KEY = "bridgedeck.lang";

function pick(): Lang {
  if (typeof document === "undefined") return "ja"; // テスト
  try { const s = localStorage.getItem(KEY); if (s === "ja" || s === "en") return s; } catch { /* ブラウザの言語で決める */ }
  return navigator.language.toLowerCase().startsWith("ja") ? "ja" : "en";
}
export const lang: Lang = pick();
export const locale = lang === "ja" ? "ja-JP" : "en-US";
// 時刻（時:分:秒）。toLocaleTimeString は呼ぶたびに書式を作り直して遅いので、1 つを使い回す
const HMS = new Intl.DateTimeFormat(locale, { hour: "numeric", minute: "numeric", second: "numeric", hour12: false });
export const hms = (ms: number): string => HMS.format(ms);

const fill = (s: string, a: string[]) => s.replace(/\{(\d+)\}/g, (_, i) => a[Number(i)] ?? "");
export function tr(l: Lang, key: string, a: string[]): string {
  if (l === "ja") return fill(key, a);
  const e = EN[key];
  return e === undefined ? fill(key, a) : typeof e === "string" ? fill(e, a) : e(...a);
}
// T("文") か T`${x} を含む文`。鍵は、入れる値を {0}・{1} にしたもの
export function T(s: string | TemplateStringsArray, ...a: unknown[]): string {
  const key = typeof s === "string" ? s : s.reduce((k, x, i) => k + (i ? `{${i - 1}}` : "") + x, "");
  return tr(lang, key, a.map(String));
}

export function serverText(l: Lang, s: string): string {
  if (l === "en" || !s) return s;
  if (JA[s]) return JA[s];
  for (const [re, out] of JA_PATTERNS) { const m = re.exec(s); if (m) return fill(out, m.slice(1).map(x => serverText(l, x ?? ""))); }
  return s;
}
export const srv = (s: string): string => serverText(lang, s);

// index.html の文を置き換え、言語の選択を動かす。ほかの処理より先に呼ぶ
export function start(): void {
  document.documentElement.lang = lang;
  if (lang !== "ja") {
    const w = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
    for (let n = w.nextNode(); n; n = w.nextNode()) {
      const s = n.nodeValue!.trim();
      if (EN[s] !== undefined) n.nodeValue = tr(lang, s, []);
    }
    for (const k of ["aria-label", "title", "placeholder"]) for (const e of document.querySelectorAll(`[${k}]`)) e.setAttribute(k, tr(lang, e.getAttribute(k)!, []));
  }
  for (const s of document.querySelectorAll<HTMLSelectElement>("select.lang")) {
    s.value = lang;
    s.addEventListener("change", () => {
      try { localStorage.setItem(KEY, s.value); } catch { /* 保存できなければ、変わらない */ }
      location.reload();
    });
  }
}
