// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

// 記録の絞り込み。tail -f に grep をつなぐのと同じ考え方
// 空白で区切った言葉をすべて含む行を残す。- を付けると除く。"..." は丸ごと一致
// TCP/443 のようなプロトコルは丸ごと一致で、2 つ以上並べると、どれか 1 つに合えば残す
interface Term { not: boolean; text: string; exact: boolean; svc: boolean }
export type State = "only" | "hide" | "";
const SERVICE = /^(tcp|udp|sctp)\/\d+$/;

const split = (q: string): string[] => q.normalize("NFKC").match(/-?"[^"]*"?|\S+/g) ?? [];
function term(raw: string, services: Set<string>): Term {
  const not = raw.length > 1 && raw[0] === "-", body = not ? raw.slice(1) : raw, closed = /^".*"$/.test(body);
  const text = body.replace(/"/g, "").toLowerCase();
  return { not, text, exact: closed || SERVICE.test(text), svc: SERVICE.test(text) || closed && services.has(text) };
}

// fields は、行に出ている文字と、マウスを乗せると出る名前や IP。service は「TCP/443」の形
export function filter(q: string, known: string[] = []): (service: string, fields: string[]) => boolean {
  const services = new Set(known.map(s => s.toLowerCase())), terms = split(q).map(r => term(r, services)).filter(t => t.text && t.text !== "-");
  const only = terms.filter(t => t.svc && !t.not), rest = terms.filter(t => !t.svc || t.not);
  return (service, fields) => {
    const all = [service, ...fields].map(f => f.toLowerCase());
    const hit = (t: Term) => t.exact ? all.includes(t.text) : all.some(f => f.includes(t.text));
    return (!only.length || only.some(hit)) && rest.every(t => hit(t) !== t.not);
  };
}

const quote = (s: string) => SERVICE.test(s.toLowerCase()) ? s : `"${s.replace(/"/g, "")}"`;
const same = (raw: string, s: string) => raw.replace(/"/g, "").toLowerCase() === s.normalize("NFKC").replace(/"/g, "").toLowerCase();

export const state = (q: string, s: string): State => {
  const all = split(q);
  return all.some(r => same(r, s)) ? "only" : all.some(r => r[0] === "-" && same(r.slice(1), s)) ? "hide" : "";
};
// 言葉を足す・除く側にする・外す
export function put(q: string, s: string, to: State): string {
  const rest = split(q).filter(r => !same(r, s) && !(r[0] === "-" && same(r.slice(1), s)));
  return (to ? [...rest, (to === "hide" ? "-" : "") + quote(s)] : rest).join(" ");
}
