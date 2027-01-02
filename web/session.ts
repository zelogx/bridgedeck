// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

// ログインと、だれとして使っているか。権限の判定はすべてサーバー側で行い、ここは見せ方だけ。
import { locale, srv, T } from "./i18n";

export interface Session { user: string; capture: boolean; block: boolean; login: boolean; stay?: boolean }
const $ = (id: string) => document.getElementById(id)!;
const input = (id: string) => $(id) as HTMLInputElement;
export let session: Session | null = null;
let onLogin: () => void = () => {};

const post = (path: string, body: object = {}) => fetch(path, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });

export function setSession(s: Session): void {
  session = s;
  $("me").hidden = !s.login;
  $("mename").textContent = T`${srv(s.user)}（${[s.capture && T("キャプチャ"), s.block && T("ブロック")].filter(Boolean).join(T("と")) ? T`${[s.capture && T("キャプチャ"), s.block && T("ブロック")].filter(Boolean).join(T("と"))}ができます` : T("見るだけ")}）`;
  // 名前は root のシェルに貼られるので、普通の文字だけのときに限って入れる
  $("capguide").hidden = !s.login || s.capture || !!s.stay;
  $("staybox").hidden = !s.login;
  ($("stay") as HTMLButtonElement).disabled = !!s.stay; $("stay").textContent = s.stay ? T("出しっぱなし中") : T("始める");
  $("capguide").querySelector("code")!.textContent = `pveum user modify ${/^\w[\w.+-]*@\w[\w.-]*$/.test(s.user) ? s.user : T("<ユーザー>")} --append --groups bridgedeck-capture`;
  $("audit").hidden = !(s.capture || s.block) || !s.login;
  $("dnsbox").hidden = !s.capture;
  if (!s.capture && !s.block) ($("audit") as HTMLDetailsElement).open = false;
}

async function showLogin(why = ""): Promise<void> {
  session = null;
  if (!$("login").hidden) return;
  $("login").hidden = false; $("loginerr").textContent = why;
  input("password").value = input("code").value = ""; $("coderow").hidden = true;
  $("user").focus();
  let told = "";
  try {
    const r = await fetch("/api/realms");
    if (!r.ok) { told = srv((await r.json() as { error?: string }).error ?? ""); throw new Error("realms"); }
    const l = await r.json() as { realm: string; comment: string; default: number }[];
    const box = $("realm") as HTMLSelectElement;
    box.replaceChildren(...l.map(r => new Option(r.comment || r.realm, r.realm, false, !!r.default)));
    let last: string | null = null;
    try { last = localStorage.getItem("bridgedeck.realm"); } catch { /* 初期値を使う */ }
    const first = l.find(r => r.realm === last) ?? l.find(r => r.default) ?? l.find(r => r.realm === "pam");
    if (first) box.value = first.realm;
  } catch {
    const more = document.createElement("small");
    more.textContent = T("くわしい理由は、PVE のホストで journalctl -u bridgedeck-web を実行すると出ます");
    $("loginerr").replaceChildren(told || T("PVE の API につながりません"), document.createElement("br"), more);
  }
}

// つなぐ前に呼ぶ。ログインが要るなら画面を出して false を返す
export async function ready(why = ""): Promise<boolean> {
  try {
    const r = await fetch("/api/session");
    if (r.status === 401) { void showLogin(why); return false; }
    if (r.ok) {
      const s = await r.json() as Session;
      if (session && session.user !== s.user) { location.reload(); return false; } // 別のタブで、ほかの人がログインした。前の人の分は消す
      setSession(s); $("login").hidden = true;
    }
  } catch { /* web が止まっている。呼んだ側がつなぎ直す */ }
  return true;
}

$("loginform").addEventListener("submit", async e => {
  e.preventDefault();
  const btn = $("loginbtn") as HTMLButtonElement, realm = ($("realm") as HTMLSelectElement).value;
  btn.disabled = true; $("loginerr").textContent = "";
  try {
    const r = await post("/api/login", { username: input("user").value.trim(), realm, password: input("password").value, code: input("code").value.trim() });
    const d = await r.json() as Session & { error?: string; need_code?: boolean };
    if (r.ok) {
      input("password").value = input("code").value = "";
      try { localStorage.setItem("bridgedeck.realm", realm); } catch { /* 保存できなくても動く */ }
      setSession(d); $("login").hidden = true; onLogin();
    } else {
      $("loginerr").textContent = (d.error && srv(d.error)) || T("ログインできませんでした");
      if (d.need_code) { $("coderow").hidden = false; $("code").focus(); }
    }
  } catch { $("loginerr").textContent = T("Bridgedeck につながりません"); }
  btn.disabled = false;
});
$("stay").addEventListener("click", async () => {
  $("stayerr").textContent = "";
  try {
    const r = await post("/api/session/stay");
    if (r.ok) setSession(await r.json() as Session); else $("stayerr").textContent = srv((await r.text()).trim());
  } catch { $("stayerr").textContent = T("Bridgedeck につながりません"); }
});
$("logout").addEventListener("click", async () => { await post("/api/logout").catch(() => {}); location.reload(); }); // 覚えたデータも消す

export function start(f: () => void): void { onLogin = f; }

// 人が操作したことを、多くても 5 分に 1 回知らせる。1 時間操作がなければサーバーがログアウトさせる
let touched = 0;
for (const t of ["pointerdown", "pointermove", "keydown", "wheel"]) document.addEventListener(t, () => {
  const now = Date.now();
  if (!session?.login || now - touched < 300_000) return;
  touched = now; void post("/api/session/touch").catch(() => {});
}, { passive: true });

$("audit").addEventListener("toggle", async () => {
  if (!($("audit") as HTMLDetailsElement).open) return;
  try {
    const l = await (await fetch("/api/audit")).json() as { at: number; user: string; ip: string; op: string; target: string }[];
    $("auditlist").replaceChildren(...l.map(x => {
      const li = document.createElement("li"), s = document.createElement("small");
      li.textContent = `${srv(x.op)}${x.target ? `: ${srv(x.target)}` : ""}`;
      s.textContent = T`${new Date(x.at * 1000).toLocaleString(locale)}　${srv(x.user)}　${x.ip}`;
      li.append(s); return li;
    }));
  } catch { $("auditlist").replaceChildren(T("読み込めませんでした")); }
});
