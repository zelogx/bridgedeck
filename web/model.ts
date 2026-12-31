// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

// 受け取った flows.delta から、丸（ノード）と線（エッジ）を作る。描画には依存しない。

import { T } from "./i18n";

export interface Flow {
  vmid: number; nic: string; dir: "out" | "in"; proto: number;
  src: string; dst: string; sport: number; dport: number;
  bytes: number; pkts: number;
  tcp_flags: { syn: number; synack: number; rst: number; zwin?: number };
  conn?: string; // TCP の接続の印。NAT の前後で同じ
}
export interface FlowsDelta {
  interval_ms: number; flows: Flow[];
  others: { bytes: number; pkts: number }; truncated: boolean;
}
export interface Neighbor { vmid: number; nic: string; ip: string }
export interface Nic { vmid: number; nic: string; name: string; kind: string; bridge?: string; firewall?: boolean }
export interface Port extends Nic { out: number; in: number } // out・in はゲストから見た向き（bps）

// from はそこから、to はそこへ（bps）
export interface Amount { from: number; to: number }

const CPU_TTL = 10_000; // CPU の値が届かなくなって、消すまで（ミリ秒）

export type Kind = "guest" | "lan" | "wan" | "cast" | "rest";
export interface GNode {
  id: string; kind: Kind; label: string; sub: string; org?: string; // org は、IP の運営元
  bps: number; seen: number;
  ip: string; // 相手の IP（まとめた丸では空）
  geo: string; // 運営元と国
}
// ゲストが SYN に SYN-ACK を返したことのあるポート。時刻は UNIX 秒、wan は外部の相手に最後に返した時刻（なければ 0）
export interface ListenPort { port: number; first: number; last: number; wan: number; n: number }
export interface ListenGuest { vmid: number; ports: ListenPort[] }
// VM・CT の名前とコアの数、直前の間に使ったコアの数
export interface Guest { vmid: number; name: string; cpus: number }
// wait_* は PSI: 直近 10 秒のうち、待たされた時間の割合（%）
export interface GuestCpu { vmid: number; used: number; wait_cpu?: number; wait_io?: number; wait_mem?: number }
// ホスト全体の負荷。PSI には、中の VM・CT の待ちも入る
export interface HostLoad { cpus: number; used: number; mem_total: number; mem_used: number; wait_cpu: number; wait_io: number; wait_mem: number }
// 待たされているゲストについて、疑うところ。full = ホストの CPU が埋まっている、limit = ホストには空きがある、disk = ほかのゲストもディスクを待っている
export type Suspect = { kind: "full" | "limit" } | { kind: "disk"; others: number };
// from が to に ZeroWindow を送った（受信バッファーに空きがないので、送るのを止めてほしい）
export interface Zero { from: string; to: string; name: string; at: number }
export const ZERO_TTL = 8_000;
export interface Name { ip: string; name: string; verified: boolean; source: string }
// 向きは a → b と b → a。a と b は id の順で決める。
// Edge の量は NIC の間を流れた分すべて。Service は、ルーターを通り抜けた分（Path）を除いたもの
// キャプチャで絞るときの指定。どのゲストのどの NIC で、どの相手の、何を取るか
export interface Target { vmid: number; nic: string; peer: string; proto: number; port: number }
// fresh は、いまの集計ではじめて見えた接続の数。init は、それを始めた側の丸
// 止まった接続を、FW のどこが止めるかを聞くときの指定
export interface Ask { from: string; to: string; port: number; proto: string }
export interface Silent { vmid: number; nic: string; ip: string; gateway: boolean }
export interface Service { name: string; ab: number; ba: number; seen: number; target: Target; fresh: number; init: string;
  wait?: Map<string, { to: number; key: string; at: number; ask: Ask } | null>; // 送り出した丸 → 相手のゲストに入るのを、まだ見ていない分。届いていれば null
}
export interface Edge {
  id: string; a: string; b: string; ab: number; ba: number; seen: number;
  services: Map<string, Service>;
  bridges: Map<string, number>; // 通ったブリッジ → 最後に見た時刻
  over: Map<string, { ab: number; ba: number }>; // 通ったブリッジ → いまの量。2 台が 2 つのブリッジで話していることがある
  nics: Map<string, Map<string, number>>; // 「ゲスト|ブリッジ」 → NIC ごとの、最近の量。線をどの NIC から出すかを決める
  asks?: Map<string, Ask>; // 送り出した側 → 止まっている接続
  stuck?: string[]; // 分かった結果。空なら相手に届いた。あれば、止まっていて、送り出した側。まだ分からなければ undefined
}
// つなぎ先の種類。routed は、ホストがこの網のゲートウェイになれること
export interface BridgeKind { name: string; type: string; vlan_aware?: boolean; vxlan?: boolean; uplinks: string[]; zone?: string; zone_type?: string; routed?: boolean; ips?: string[] }
export interface Geo { ip: string; country: string; asn: number; org: string }
// 国ごとのまとめ。from は外から始まった接続、out は今の通信量（両方向、bps）
export interface Country { code: string; ips: number; syn: number; seen: number; out: number; peers: number }
// 外から始まった TCP の接続。web が数え続けているものを受け取る。時刻は UNIX 秒
export interface KeyCount { key: string; syn: number }
export interface InSource { ip: string; country: string; org: string; syn: number; answered: number; first: number; last: number; ports: number[]; vmid: number; scan?: boolean; packet?: Packet }
// 止めている相手。vmid が 0 ならすべてのゲスト
export interface BlockRule { net: string; vmid: number; rst: boolean; since: number; until: number; by: string; hits: number }
const ip4 = (s: string) => s.split(".").reduce((t, x) => t * 256 + Number(x), 0);
export function inNet(ip: string, net: string): boolean {
  if (ip.includes(":") || net.includes(":")) return false;
  const [base, bits] = net.split("/"), size = 2 ** (32 - Number(bits));
  return Math.floor(ip4(ip) / size) === Math.floor(ip4(base) / size);
}

// 相手ごとに記録した最初の SYN のヘッダー
export interface Packet { at: number; sport: number; dport: number; v6?: boolean; ttl: number; tos: number; len: number; id: number; df: boolean; win: number; opts: string; tool?: string }
export interface InSources { total: number; sources: InSource[] }
export interface Window {
  syn: number; sources: number; more: boolean; truncated: boolean; hours?: number[];
  countries: { code: string; syn: number; sources: number; last: number }[] | null;
  ports: KeyCount[]; port_kinds: number; orgs: KeyCount[]; pve: number;
  scan_nets?: number; scans?: Scan[] | null;
}
// 多くの種類のポートを試したまとまり（IPv4 は /24）
export interface Scan { net: string; country: string; org: string; vmid: number; kinds: number; sources: number; first: number; last: number; ports: number[]; fast: boolean; slow: boolean; split: boolean; known?: number; same?: number; tool?: string }
// ブリッジの出口。public は外から見える IP。source: host = ホストで調べた、set = 起動時に指定した、file = 確かめ続けている、old = 最近は確かめられていない
export interface Exit { bridge: string; ip?: string; gateway?: string; public?: string; source?: string; line_text?: string; line_name?: string; line?: { kind: string; ports: number; inbound: string; ranges?: string[]; at: number } }
export interface Inbound { since: number; windows: Record<string, Window> }
export type Span = "day" | "week" | "all";

// ゲスト via を通り抜けた、a と b の間の通信。
// how: same = 同じ通信が入って出た、conn = NAT の前後が同じ接続、guess = ポートからの推定、none = 出ていく側が見えない
export type How = "none" | "guess" | "conn" | "same";
export interface Path { id: string; a: string; via: string; b: string; name: string; ab: number; ba: number; seen: number; how: How; target: Target; fresh: number; init: string;
  first: number;  // 見え始めた時刻
  passed: number; // 出ていくのを最後に見た時刻
  from: string;   // ルーターに最後に送り込んだ側
}

// 外に出て、別のゲストに戻ってきた通信。a が始めた側、b が受けた側。
// x は a から見た宛先、y は b から見た送信元（途中の NAT で書き換わった後）
export interface Loop {
  id: string; a: string; x: string; y: string; b: string; name: string;
  ab: number; ba: number; seen: number; first: number; passed: number; target?: Target;
}
type LoopRole = "go" | "arrive" | "back" | "return"; // a が出す、b に届く、b が返す、a に届く
interface End { guest: string; peer: string; f: Flow; at: number }

// ある 5 タプルを、どのゲストの NIC で見たか
type Seen = Map<number, number>; // vmid → 最後に見た時刻
interface Sight { born?: number; outs: Seen; ins: Seen; seen: number; conn?: string; inner?: { router: string; f: Flow; path: string }; loop?: { id: string; role: LoopRole } }
interface Hop { f: Flow; from: string; to: string; src: string; dst: string; bps: number }

export const MAX_PEERS = 40;       // これを超えた相手は「ほかの相手」にまとめる
export const NODE_TTL = 45_000;    // 通信のない相手を消すまで
const SERVICE_TTL = 20_000;
const SIGHT_TTL = 60_000;
const PASS_WINDOW = 4_500; // 出ていく側がこれだけ見えなければ、いま通っていないとみなす（2 回分）
const LOOP_GAP = 6_000;    // 出た時刻と戻った時刻の差がこれ以内なら、同じ接続とみなす
const MAX_SIGHTS = 20_000;
const RANK: Record<How, number> = { none: 0, guess: 1, conn: 2, same: 3 };

const PROTO: Record<number, string> = { 1: "ICMP", 2: "IGMP", 6: "TCP", 17: "UDP", 47: "GRE", 50: "ESP", 58: "ICMPv6", 88: "EIGRP", 89: "OSPF", 103: "PIM", 112: "VRRP", 132: "SCTP" };

// 一斉送信の丸。ブリッジの中だけに届くので、ブリッジごとに分ける
export const castId = (bridge?: string): string => bridge ? `cast:${bridge}` : "cast";
// インターネットへの出口と言えるか。ゲートウェイがホスト自身のもの（テナントの網など）は、ほかのブリッジから出ていく
export const isExit = (e: Exit): boolean => !!e.public || e.source === "set" || !!e.gateway && e.gateway !== e.ip;
export function isCast(ip: string): boolean {
  if (ip.includes(":")) return ip.startsWith("ff");
  const first = Number(ip.split(".")[0]);
  return first >= 224 || (ip.endsWith(".255") && isPrivate(ip));
}

export function isPrivate(ip: string): boolean {
  if (ip.includes(":")) return ip === "::1" || /^f[cd]/.test(ip) || /^fe[89ab]/.test(ip);
  const [a, b] = ip.split(".").map(Number);
  return a === 10 || a === 127 || (a === 172 && b >= 16 && b < 32) || (a === 192 && b === 168) ||
    (a === 169 && b === 254) || (a === 100 && b >= 64 && b < 128);
}

// IPv6 の先頭 64 ビット
export function prefix64(ip: string): string {
  const [head, tail] = ip.split("::");
  const h = head ? head.split(":") : [];
  const t = tail ? tail.split(":") : [];
  const zeros = ip.includes("::") ? Array(Math.max(0, 8 - h.length - t.length)).fill("0") : [];
  return [...h, ...zeros, ...t].slice(0, 4).join(":");
}

// どちらがサービス側のポートか。SYN が見えればその宛先、見えなければ小さい方とみなす
export function serviceName(f: Flow): string {
  const proto = PROTO[f.proto] ?? `proto ${f.proto}`;
  if (f.proto !== 6 && f.proto !== 17) return proto;
  if (!f.sport && !f.dport) return T`${proto} 断片`;
  return `${proto} ${servicePort(f)}`;
}
const servicePort = (f: Flow) => f.tcp_flags.syn ? f.dport : f.tcp_flags.synack ? f.sport : Math.min(f.sport, f.dport);
function targetOf(f: Flow): Target {
  const l4 = f.proto === 6 || f.proto === 17;
  return { vmid: f.vmid, nic: f.nic, peer: f.dir === "out" ? f.dst : f.src, proto: f.proto, port: l4 ? servicePort(f) : 0 };
}

const family = (ip: string) => ip.includes(":") ? 6 : 4;
const tuple = (f: Flow) => `${f.proto}|${f.src}|${f.sport}|${f.dst}|${f.dport}`;
const flip = (f: Flow): Flow => ({ ...f, src: f.dst, sport: f.dport, dst: f.src, dport: f.sport });
const reverse = (f: Flow) => `${f.proto}|${f.dst}|${f.dport}|${f.src}|${f.sport}`;

export interface IcmpError { vmid: number; nic: string; dir: string; from: string; type: number; code: number; v6: boolean; dst: string; proto: number; dport: number; n: number }
// 知らせの意味。だれが何をしたかの文の、後ろの部分になる
export function icmpMeaning(e: { type: number; code: number; v6: boolean }): string {
  if (e.v6) return e.type === 2 ? T("大きすぎて通せないと知らせました") : e.type === 3 ? T("通れるルーターの数（TTL）を使い切ったため捨てました")
    : ({ 0: T("経路がないため届けられませんでした"), 1: T("管理上の理由で拒否しました（ICMP admin prohibited）"), 4: T("そのポートでは待ち受けていないと断りました（ICMP port unreachable）") } as Record<number, string>)[e.code] ?? T("届けられませんでした");
  if (e.type === 11) return T("通れるルーターの数（TTL）を使い切ったため捨てました");
  return ({ 0: T("経路がないため届けられませんでした"), 1: T("宛先の機器が見つからず、届けられませんでした（ICMP host unreachable）"), 2: T("そのプロトコルは使えないと断りました（ICMP protocol unreachable）"), 3: T("そのポートでは待ち受けていないと断りました（ICMP port unreachable）"),
    4: T("大きすぎて通せないと知らせました"), 9: T("管理上の理由で拒否しました（ICMP admin prohibited）"), 10: T("管理上の理由で拒否しました（ICMP admin prohibited）"), 13: T("管理上の理由で拒否しました（ICMP admin prohibited）") } as Record<number, string>)[e.code] ?? T("届けられませんでした");
}

// 送信元が使った TTL の初期値は、ふつう 64・128・255 のどれか。そこから途中のルーターの数を見積もる
export function hops(ttl: number): { start: number; n: number } {
  const start = [64, 128, 255].find(v => ttl <= v)!;
  return { start, n: start - ttl };
}
// TCP オプション（16 進）を読む。中身は送信元が自由に決められるので、壊れていたらそこで止める
export function tcpOptions(hex: string): string[] {
  const b = (hex.match(/../g) ?? []).map(x => parseInt(x, 16)), out: string[] = [];
  const num = (at: number, n: number) => b.slice(at, at + n).reduce((t, x) => t * 256 + x, 0);
  for (let i = 0; i < b.length;) {
    const k = b[i];
    if (k === 0) break;
    if (k === 1) { out.push("NOP"); i++; continue; }
    const len = b[i + 1];
    if (!(len >= 2) || i + len > b.length) { out.push(T("壊れている")); break; }
    out.push(k === 2 && len === 4 ? `MSS ${num(i + 2, 2)}` : k === 3 && len === 3 ? T`ウィンドウ倍率 ${2 ** Math.min(14, b[i + 2])}` : k === 4 ? T("SACK 可") : k === 8 ? T("タイムスタンプ") : T`種類 ${k}`);
    i += len;
  }
  return out;
}

export class Model {
  nodes = new Map<string, GNode>();
  edges = new Map<string, Edge>();
  paths = new Map<string, Path>();
  loops = new Map<string, Loop>();
  inbound: Inbound = { since: 0, windows: {} };
  span: Span = "day";
  private rules: BlockRule[] = [];
  private blockable: number[] = [];
  stops = new Map<string, { id: string; from: string; via: string; at: number }>(); // いま止めた接続
  casts = new Map<string, { from: string; bridge: string; at: number }>(); // 最近の一斉送信。"送ったゲスト|ブリッジ" ごと
  private icmp = new Map<string, { e: IcmpError; at: number }>(); // 最近の ICMP のエラー
  private hostExits: Exit[] = [];
  private publics: Exit[] = [];
  private skew = 0; // サーバーの時刻（秒）− 画面の時刻（ミリ秒 / 1000）
  ports = new Map<string, Port[]>(); // 丸の id → NIC
  net = new Map<string, Amount>(); // 国 → インターネットとの通信量。国が分からないものは空文字
  others = 0; // フローにしていない分（bps）
  truncated = false;
  geo = new Map<string, Geo>();
  home = "";  // このホストのある国
  located = false; // 国のデータがあるか
  private ptr = new Map<string, Name>(); // 逆引き
  private dns = new Map<string, Name>(); // ゲストが受け取った DNS の応答。こちらを優先する
  private addr = new Map<string, number>(); // ゲストの IP → vmid
  private claimed = new Set<string>();       // ARP・ND で名乗られた IP
  private sure = new Set<string>();          // 名乗った IP が分かっているゲスト（"vmid|4" など）
  private sights = new Map<string, Sight>();
  private outs = new Map<string, End>();     // 接続の印 → 外へ出たところ
  private ins = new Map<string, End>();      // 接続の印 → 外から入ったところ
  private entries = new Map<string, Loop>(); // 戻ってきたことのある宛先（"プロトコル|IP|ポート"）
  private routers = new Set<string>();       // 中継したのを実際に見たゲスト
  private lan64 = new Set<string>();

  // 画面を開いた後に起動したゲスト → 気づいた時刻
  readonly arrived = new Map<string, number>();
  private docked = false; // 最初の一覧は、起動ではなく「もともといたもの」

  setNics(nics: Nic[], now: number): void {
    const live = new Set<string>();
    this.ports.clear();
    for (const n of nics) {
      const id = `g${n.vmid}`;
      live.add(id);
      this.ports.set(id, [...this.ports.get(id) ?? [], { ...n, out: 0, in: 0 }]);
      const label = `${n.kind === "veth" ? "CT" : "VM"} ${n.vmid}`;
      const old = this.nodes.get(id);
      if (old) old.label = label;
      else {
        this.nodes.set(id, { id, kind: "guest", label, sub: "", bps: 0, seen: now, ip: "", geo: "" });
        if (this.docked) this.arrived.set(id, now);
      }
    }
    if (nics.length) this.docked = true;
    for (const [id, at] of this.arrived) if (!live.has(id) || now - at > 60_000) this.arrived.delete(id);
    for (const n of [...this.nodes.values()]) {
      if (n.kind === "guest" && !live.has(n.id)) this.remove(n.id);
    }
    for (const [ip, vmid] of this.addr) if (!live.has(`g${vmid}`)) this.addr.delete(ip);
    this.ownTold();
    this.subs();
  }

  // 名前とコアの数は guests.snapshot、使用量は guests.cpu で届く。NIC より先に届くことも、止まった VM の分が届くこともある
  private listen: ListenGuest[] = [];
  setListening(l: ListenGuest[]): void { this.listen = l; }
  // いま動いているゲストの分だけを、外部に返したものがあるゲストから並べる
  listening(only: string | null = null): ListenGuest[] {
    const out = this.listen.filter(g => only ? only === `g${g.vmid}` : this.nodes.has(`g${g.vmid}`)), wan = (g: ListenGuest) => Number(g.ports.some(p => p.wan));
    return out.sort((a, b) => wan(b) - wan(a) || a.vmid - b.vmid);
  }

  private guestInfo = new Map<number, Guest>();
  private cpu = new Map<number, GuestCpu>();
  private cpuAt = -Infinity;
  setGuests(l: Guest[]): void { this.guestInfo = new Map(l.map(g => [g.vmid, g])); }
  setCpu(l: GuestCpu[], now: number): void { this.cpu = new Map(l.map(c => [c.vmid, c])); this.cpuAt = now; }
  guestName(id: string): string { return id[0] === "g" ? this.guestInfo.get(Number(id.slice(1)))?.name ?? "" : ""; }
  // 使えるコアに対する割合（0〜1）。コアの数か使用量が分からないときと、値が古いときは undefined
  load(id: string, now: number): { part: number; cpus: number } | undefined {
    if (id[0] !== "g" || now - this.cpuAt > CPU_TTL) return;
    const v = Number(id.slice(1)), cpus = this.guestInfo.get(v)?.cpus ?? 0, used = this.cpu.get(v)?.used;
    // ホスト側で VM のために働いた分も入るので、100% を少し超えることがある
    return cpus > 0 && used !== undefined ? { part: Math.min(1, used / cpus), cpus } : undefined;
  }

  // CPU・ディスク・メモリを待たされている割合（%）。値が古いときは undefined
  wait(id: string, now: number): { cpu: number; io: number; mem: number; max: number } | undefined {
    const c = id[0] === "g" && now - this.cpuAt <= CPU_TTL ? this.cpu.get(Number(id.slice(1))) : undefined;
    if (!c) return;
    const cpu = c.wait_cpu ?? 0, io = c.wait_io ?? 0, mem = c.wait_mem ?? 0;
    return { cpu, io, mem, max: Math.max(cpu, io, mem) };
  }

  private hostLoad?: HostLoad;
  private hostAt = -Infinity;
  setHost(l: HostLoad, now: number): void { this.hostLoad = l; this.hostAt = now; }
  host(now: number): HostLoad | undefined { return now - this.hostAt <= CPU_TTL ? this.hostLoad : undefined; }
  // ホストの PSI は、ゲストが自分の枠の中で奪い合っているときも上がる。見分けには、ホストの CPU の空きを使う
  suspect(id: string, now: number): Suspect | undefined {
    const w = this.wait(id, now), h = this.host(now);
    if (!w || w.max < 10) return;
    if (w.cpu === w.max) return h && h.cpus ? { kind: h.used / h.cpus >= 0.9 ? "full" : "limit" } : undefined;
    if (w.io !== w.max) return;
    const others = [...this.cpu.values()].filter(c => `g${c.vmid}` !== id && (c.wait_io ?? 0) >= 10).length;
    return others ? { kind: "disk", others } : undefined;
  }

  readonly zeros = new Map<string, Zero>();
  // 並ぶ丸のどこかの間で、いま ZeroWindow が出ているか
  zero(ids: string[], name: string, now: number): Zero | undefined {
    for (const z of this.zeros.values()) if (now - z.at <= ZERO_TTL && z.name === name) {
      const i = ids.indexOf(z.from), j = ids.indexOf(z.to);
      if (i >= 0 && j >= 0 && Math.abs(i - j) === 1) return z;
    }
  }

  setNames(names: Name[]): void {
    for (const n of names) {
      (n.source === "dns" ? this.dns : this.ptr).set(n.ip, n);
      const node = this.nodes.get(`p${n.ip}`);
      if (node) this.rename(node);
    }
  }

  setGeo(items: Geo[]): void {
    for (const g of items) {
      this.geo.delete(g.ip);
      this.geo.set(g.ip, g);
      const node = this.nodes.get(`p${g.ip}`);
      if (node) this.rename(node);
    }
    while (this.geo.size > 4096) this.geo.delete(this.geo.keys().next().value!);
  }

  // 海外から来たものを先に見せるため、国ごとにまとめる。国が分からないものは code が空
  countries(): Country[] {
    const m = new Map<string, Country>();
    const at = (code: string) => {
      let c = m.get(code);
      if (!c) m.set(code, c = { code, ips: 0, syn: 0, seen: -Infinity, out: 0, peers: 0 });
      return c;
    };
    for (const e of this.window().countries ?? []) {
      const c = at(e.code);
      c.ips = e.sources; c.syn = e.syn; c.seen = (e.last - this.skew) * 1000;
    }
    for (const n of this.nodes.values()) if (n.kind === "wan") { const c = at(this.geo.get(n.ip)?.country ?? ""); c.peers++; c.out += n.bps; }
    return [...m.values()].sort((a, b) => b.syn - a.syn || b.out - a.out);
  }

  // DNS の応答から覚えた名前だけを忘れる
  forgetDns(): void {
    this.dns.clear();
    for (const node of this.nodes.values()) if (node.ip) this.rename(node);
  }

  // 正引きで確かめられなかった名前には ? を付ける
  private rename(node: GNode): void {
    if (!node.ip) return;
    const n = this.dns.get(node.ip) ?? this.ptr.get(node.ip);
    node.label = !n ? node.ip : n.verified ? n.name : `${n.name} ?`;
    node.sub = n ? n.ip : "";
    const g = this.geo.get(node.ip);
    node.org = g?.org ?? ""; node.geo = g?.country ? `(${g.country})` : "";
    if (!g?.org && [...this.icmp.values()].some(x => x.e.from === node.ip && x.e.dst !== node.ip)) node.geo = T("途中のルーター");
    if (this.hostIps.has(node.ip)) { node.org = ""; node.geo = T("このホスト"); }
    const mine = this.exits().find(e => e.public === node.ip);
    if (mine) { node.org = ""; node.geo = T`自分のパブリック IP${mine.bridge ? T`（${mine.bridge}）` : ""}`; }
  }

  private kinds = new Map<string, BridgeKind>();
  private routes: { to: string; dev: string }[] = [];
  setBridges(l: BridgeKind[], routes: { to: string; dev: string }[]): void {
    this.kinds = new Map(l.map(b => [b.name, b]));
    const bits = (r: { to: string }) => Number(r.to.split("/")[1]);
    this.routes = [...routes].sort((a, b) => bits(b) - bits(a)); // 細かい経路が先
    this.hostIps = new Map(l.flatMap(b => (b.ips ?? []).map(ip => [ip, b.name] as [string, string])));
    this.renameAll();
  }
  private hostIps = new Map<string, string>();
  // その IP をホスト自身が持っていれば、持っているブリッジ
  hostOn(ip: string): string | undefined { return this.hostIps.get(ip); }
  hostIp(bridge: string): string { return this.kinds.get(bridge)?.ips?.[0] ?? ""; }
  // 「VXLAN ゾーン（devpj01）」「このホストがルーティング」など。分からなければ空
  kindOf(bridge: string): string[] {
    const b = this.kinds.get(bridge);
    if (!b || b.type === "unknown") return [];
    const zone = { vxlan: "VXLAN", vlan: "VLAN", qinq: "QinQ", evpn: "EVPN", simple: "Simple" }[b.zone_type ?? ""] ?? b.zone_type ?? "SDN";
    const out = [b.zone ? T`${zone} ゾーン（${b.zone}）` : b.type === "open-vswitch" ? "Open vSwitch" : b.vxlan ? T("VXLAN につながるブリッジ") : T("Linux ブリッジ")];
    if (b.vlan_aware) out.push("VLAN aware");
    if (b.uplinks.length) out.push(T`物理側: ${b.uplinks.join(T("、"))}`);
    else if (b.type === "linux-bridge" && !b.zone && !b.vxlan) out.push(T("物理 NIC なし"));
    if (b.routed && !b.uplinks.length) out.push(T("このホストがルーティング"));
    if (this.noForward(bridge)) out.push(T`転送オフ（${`net.ipv4.conf.${bridge}.forwarding=0`}）`);
    return out;
  }
  // ホストがここに IP を持っているのに、ここから入ったものを中継しない設定か。網への経路がなければ（リンクが切れているなど）、言わない
  noForward(bridge: string): boolean {
    const b = this.kinds.get(bridge);
    return !!b?.ips?.length && !b.routed && this.routes.some(r => r.dev === bridge && !r.to.endsWith("/0"));
  }
  uplinks(bridge: string): string[] { return this.kinds.get(bridge)?.uplinks ?? []; }
  // 物理 NIC から、直接外に出られるブリッジか。種類が分からないものと Open vSwitch は、出られるものとして扱う
  outlet(bridge: string): boolean {
    const b = this.kinds.get(bridge);
    return this.beyond(bridge, "") === bridge && (!b || b.type !== "linux-bridge" || b.uplinks.length > 0);
  }
  routed(bridge: string): boolean { return !!this.kinds.get(bridge)?.routed; }
  // ゲストの NIC では bridge で見えた相手が、実際にいる側のブリッジ。間でホストがルーティングしていれば、経路の先になる。
  // ホストの経路で決められないとき（ゲストのルーターの先、IPv6 など）は、見えたブリッジのまま。
  // ip が空なら、インターネットの側
  beyond(bridge: string, ip: string): string {
    const b = this.kinds.get(bridge);
    if (!b || ip.includes(":")) return bridge;
    const r = this.routes.find(r => inNet(ip || "0.0.0.0", r.to));
    if (!r || r.dev === bridge) return bridge;
    return b.routed || (b.vxlan && !r.to.endsWith("/0")) ? r.dev : bridge; // VXLAN では、ほかのノードがゲートウェイのこともある
  }

  setExits(l: Exit[]): void { this.hostExits = l; this.renameAll(); }
  setPublics(l: Exit[]): void { this.publics = l; this.renameAll(); }
  private renameAll(): void { for (const n of this.nodes.values()) this.rename(n); }

  setIcmp(l: IcmpError[], now: number): void {
    for (const e of l) {
      const k = `${e.from}|${e.dst}|${e.proto}|${e.dport}|${e.type}|${e.code}`;
      this.icmp.delete(k); this.icmp.set(k, { e, at: now });
    }
    for (const [k, x] of this.icmp) if (now - x.at > SERVICE_TTL || this.icmp.size > 256) this.icmp.delete(k);
    for (const e of l) { const n = this.nodes.get(`p${e.from}`); if (n) this.rename(n); }
  }
  // ある丸が最近知らせてきたこと。「9.9.9.9 の TCP 4444 宛てを、管理上の理由で拒否しました」
  icmpNotes(id: string, now: number): string[] {
    const out = new Set<string>();
    for (const { e, at } of this.icmp.values()) {
      const v = this.addr.get(e.from);
      if (now - at > SERVICE_TTL || (v !== undefined ? `g${v}` : `p${e.from}`) !== id) continue;
      const kind = `${PROTO[e.proto] ?? `proto ${e.proto}`}${e.dport ? ` ${e.dport}` : ""}`;
      out.add(T`${this.labelOf(e.from)} が、${e.dst === e.from ? T("自分への") : T`${this.labelOf(e.dst)} の`} ${kind} 宛てを、${icmpMeaning(e)}`);
    }
    return [...out];
  }

  // ブリッジごとの出口。ホストで調べたパブリック IP は、デフォルトルートのあるブリッジのもの。
  // 当てはまるブリッジがなければ、bridge が空の 1 行として出す
  exits(): Exit[] {
    const out = this.hostExits.map(e => ({ ...e }));
    for (const p of this.publics) {
      const e = out.find(x => p.bridge ? x.bridge === p.bridge : !!x.gateway);
      if (!e) { out.push({ ...p }); continue; }
      e.gateway ||= p.gateway; e.public = p.public || e.public; e.source = p.source; e.line = p.line; e.line_text = p.line_text; e.line_name = p.line_name;
    }
    return out;
  }

  // ゲストが名乗った IP。これが分かったゲストについては、推測で覚えた IP を捨てる
  setNeighbors(list: Neighbor[], now: number): void {
    this.claimed.clear(); this.sure.clear();
    const owner = new Map<string, number>();
    for (const n of list) { // 古い順なので、最後に名乗ったゲストが残る
      owner.set(n.ip, n.vmid);
      this.claimed.add(n.ip);
      this.sure.add(`${n.vmid}|${family(n.ip)}`);
    }
    for (const [ip, vmid] of this.addr) {
      if (this.sure.has(`${vmid}|${family(ip)}`) || owner.has(ip)) this.addr.delete(ip);
    }
    this.seenIps = list.filter(n => owner.get(n.ip) === n.vmid);
    for (const [ip, vmid] of owner) {
      this.own(ip, vmid);
      const n = this.nodes.get(`g${vmid}`);
      if (n) n.seen = now;
    }
    this.ownTold();
    this.subs();
  }
  // まだ通信から分かっていない IP は、PVE に聞いた持ち主を使う。NIC が 2 つのゲストで、片方の IP だけが先に分かったとき、
  // もう片方の IP を別の機器として出さないため。複数のゲストに書いてある IP（VNet ごとに同じ IP を使うときなど）は決めない
  private toldOwner = new Map<string, number>();
  private ownTold(): void {
    for (const [ip, vmid] of this.toldOwner) if (!this.claimed.has(ip) && this.addr.get(ip) === vmid) this.addr.delete(ip);
    this.toldOwner.clear();
    const twice = new Set<string>();
    for (const a of this.toldIps) for (const ip of a.ips) {
      if ((this.toldOwner.get(ip) ?? a.vmid) !== a.vmid) twice.add(ip);
      this.toldOwner.set(ip, a.vmid);
    }
    for (const [ip, vmid] of this.toldOwner) {
      if (twice.has(ip) || this.claimed.has(ip) || !this.nodes.has(`g${vmid}`)) this.toldOwner.delete(ip); else this.own(ip, vmid);
    }
  }
  private seenIps: Neighbor[] = []; // 通信から分かった分
  private toldIps: { vmid: number; nic: string; ips: string[]; gateway?: string }[] = []; // PVE に聞いた分
  private quiet: { vmid: number; nic: string; ip: string }[] = [];
  setSilent(l: { vmid: number; nic: string; ip: string }[]): void { this.quiet = l; }
  // ARP で聞いているのに、返事がない相手。ゲートウェイなら、ゲストは外に何も送れず、通信としては何も見えない
  silent(): Silent[] {
    return this.quiet.map(q => {
      const bridge = this.ports.get(`g${q.vmid}`)?.find(p => p.nic === q.nic)?.bridge, e = this.exits().find(e => e.bridge === bridge);
      const told = this.toldIps.find(a => a.vmid === q.vmid && a.nic === q.nic)?.gateway;
      return { ...q, gateway: q.ip === told || !!bridge && !!e && q.ip === (e.gateway || e.ip) };
    });
  }
  setAddrs(l: { vmid: number; nic: string; ips: string[]; gateway?: string }[]): void {
    this.toldIps = l;
    for (const a of l) for (const ip of a.ips) if (ip.includes(":") && !isPrivate(ip)) this.lan64.add(prefix64(ip));
    this.ownTold();
    this.subs();
  }
  // その NIC の IP。IPv4 が先。通信でほかのゲストのものだと分かった IP は入れない
  ipsOf(vmid: number, nic: string): string[] {
    const told = this.toldIps.find(a => a.vmid === vmid && a.nic === nic)?.ips.filter(ip => !this.seenIps.some(n => n.ip === ip)) ?? [];
    const seen = this.seenIps.filter(n => n.vmid === vmid && n.nic === nic).map(n => n.ip).sort((a, b) => a.includes(":") || b.includes(":") ? 0 : ip4(a) - ip4(b));
    const all = this.toldIps.find(a => a.vmid === vmid && a.nic === nic)?.ips.filter(ip => told.includes(ip) || seen.includes(ip)) ?? [], l = [...new Set([...all, ...seen])]; // PVE が返す順では、主な IP が先
    return [...l.filter(ip => !ip.includes(":")), ...l.filter(ip => ip.includes(":"))];
  }
  // 丸の下に出す IP。NIC の順
  private subs(): void {
    for (const [id, ports] of this.ports) {
      const n = this.nodes.get(id), ips = [...new Set([...ports.flatMap(p => this.ipsOf(p.vmid, p.nic)), ...this.seenIps.filter(s => `g${s.vmid}` === id).map(s => s.ip)])].filter(ip => !ip.includes(":"));
      if (n && ips.length) n.sub = ips.slice(0, 2).join(", ") + (ips.length > 2 ? " …" : "");
    }
  }

  private own(ip: string, vmid: number): void {
    this.addr.set(ip, vmid);
    this.remove(`p${ip}`); // 相手として出していたものが、ゲストだと分かった
    if (ip.includes(":") && !isPrivate(ip)) this.lan64.add(prefix64(ip));
  }

  apply(d: FlowsDelta, now: number): void {
    const toBps = 8000 / Math.max(d.interval_ms, 1);
    for (const n of this.nodes.values()) n.bps = 0;
    for (const p of this.paths.values()) p.ab = p.ba = p.fresh = 0;
    for (const l of this.loops.values()) l.ab = l.ba = 0;
    for (const e of this.edges.values()) {
      e.ab = e.ba = 0; e.over.clear();
      for (const l of e.nics.values()) for (const [nic, v] of l) l.set(nic, v * 0.7); // 少しずつ忘れる。毎回入れ替わると、線が行き来して見づらい
      for (const s of e.services.values()) s.ab = s.ba = s.fresh = 0;
    }
    this.net.clear();
    this.others = d.others.bytes * toBps;
    this.truncated = d.truncated;

    const flows = d.flows.filter(f => this.nodes.has(`g${f.vmid}`));
    for (const l of this.ports.values()) for (const p of l) p.out = p.in = 0;
    for (const f of flows) {
      this.sight(f, now);
      const port = this.ports.get(`g${f.vmid}`)?.find(p => p.nic === f.nic);
      if (port) { if (f.dir === "out") port.out += f.bytes * toBps; else port.in += f.bytes * toBps; }
    }
    for (const f of flows) if (f.dir === "out") this.guessOwner(f);
    for (const f of flows) if (f.dir === "out" && isCast(f.dst)) {
      const from = `g${f.vmid}`, bridge = this.ports.get(from)?.find(p => p.nic === f.nic)?.bridge;
      if (bridge) this.casts.set(`${from}|${bridge}`, { from, bridge, at: now });
    }
    for (const [k, c] of this.casts) if (now - c.at > SERVICE_TTL) this.casts.delete(k);

    if (this.rules.length) for (const f of flows) if (f.dir === "in" && f.proto === 6 && f.tcp_flags.syn && this.blocked(f.src, f.vmid)) {
      const from = this.peer(f.src, now), via = `g${f.vmid}`, id = `${from}|${via}`;
      this.stops.set(id, { id, from, via, at: now });
    }
    for (const [k, s] of this.stops) if (now - s.at > SERVICE_TTL) this.stops.delete(k);

    for (const [k, z] of this.zeros) if (now - z.at > ZERO_TTL) this.zeros.delete(k);

    const direct: Hop[] = [], passing: { h: Hop; p: Path }[] = [];
    for (const f of flows) {
      const h = this.hop(f, f.bytes * toBps, now);
      if (!h) { // 受けた側の NIC も覚える
        for (const v of f.dir === "in" ? this.sights.get(tuple(f))!.outs.keys() : []) {
          const [me, o] = [`g${f.vmid}`, `g${v}`], e = v !== f.vmid && this.edges.get(me < o ? `${me}|${o}` : `${o}|${me}`);
          if (e) this.touch(e, f);
        }
        continue;
      }
      this.edge(h, now);
      if (f.tcp_flags.zwin) { const name = serviceName(f); this.zeros.set(`${h.from}|${h.to}|${name}`, { from: h.from, to: h.to, name, at: now }); }
      const p = this.through(h, now);
      if (p) passing.push({ h, p }); else direct.push(h);
    }
    const inner = this.innerIndex();
    const plain = direct.filter(h => !this.natOuter(h, inner, now));
    for (const h of plain) this.pair(h, now);
    for (const h of plain) if (!this.looped(h, now)) this.service(h, now);
    // 中継した証拠がないゲストは、IP の持ち主がまだ分かっていないだけかもしれないので、普通の通信として扱う
    for (const { h, p } of passing) {
      if (this.routers.has(p.via)) continue;
      this.paths.delete(p.id);
      this.service(h, now);
    }
    this.expire(now);
  }

  private sight(f: Flow, now: number): void {
    const k = tuple(f);
    let s = this.sights.get(k);
    if (s) this.sights.delete(k); // 新しい順に並べ直す
    else s = { outs: new Map(), ins: new Map(), seen: now, born: this.sights.has(reverse(f)) ? undefined : now }; // 返事の向きは、新しい接続に数えない
    this.sights.set(k, s);
    (f.dir === "out" ? s.outs : s.ins).set(f.vmid, now);
    s.seen = now;
    if (f.conn) s.conn = f.conn;
  }

  // ARP・ND がまだ見えていないゲストの IP は、送信元から推測する。
  // ルーターが中継した他人の IP を拾わないよう、通り抜けと、外部の IPv4 は除く
  private guessOwner(f: Flow): void {
    if (f.src === "0.0.0.0" || f.src === "::" || isCast(f.src) || this.addr.has(f.src) || this.claimed.has(f.src)) return;
    if (this.sure.has(`${f.vmid}|${family(f.src)}`) || this.sights.get(tuple(f))!.ins.has(f.vmid)) return;
    if (!f.src.includes(":") && !isPrivate(f.src)) return;
    this.own(f.src, f.vmid);
    const n = this.nodes.get(`g${f.vmid}`);
    if (n && !n.sub && !f.src.includes(":")) n.sub = f.src;
  }

  // どこからどこへ渡されたか。ゲストどうしは両側の NIC で見えるので、出した側の 1 回だけを使う
  private hop(f: Flow, bps: number, now: number): Hop | null {
    const s = this.sights.get(tuple(f))!, me = `g${f.vmid}`;
    let from = me, to = me;
    if (f.dir === "out") {
      const transit = s.ins.has(f.vmid);
      const next = [...s.ins.keys()].filter(v => v !== f.vmid && this.nodes.has(`g${v}`));
      const pick = next.find(v => s.outs.has(v) !== transit) ?? next[0];
      to = pick !== undefined ? `g${pick}` : this.peer(f.dst, now, f);
    } else {
      for (const v of s.outs.keys()) if (v !== f.vmid && this.nodes.has(`g${v}`)) return null;
      from = this.peer(f.src, now);
      if (this.nodes.get(from)?.kind === "guest") return null;
    }
    if (from === to) return null;
    return { f, from, to, src: this.addr.has(f.src) ? this.peer(f.src, now) : from === me ? "" : from, dst: this.addr.has(f.dst) ? this.peer(f.dst, now, f) : to === me || this.nodes.get(to)?.kind === "guest" ? "" : to, bps };
  }

  // ルーター役のゲストに渡された、または、そこから出た他人の通信か
  private through(h: Hop, now: number): Path | null {
    const { f } = h, fam = family(f.src);
    if (isCast(f.dst)) return null;
    const knows = (id: string) => this.nodes.get(id)?.kind === "guest" && this.sure.has(`${id.slice(1)}|${fam}`);
    const s = this.sights.get(tuple(f))!;
    if (knows(h.to) && h.dst !== h.to) { // ルーターに入る側
      const dst = this.peer(f.dst, now, f);
      const src = h.src || this.peer(f.src, now);
      if (src === h.to || dst === src) return null;
      const p = this.path(src, h.to, dst, f, h.bps, now);
      s.inner = { router: h.to, f, path: p.id };
      p.from = src;
      if (now - (s.outs.get(Number(h.to.slice(1))) ?? -Infinity) <= PASS_WINDOW) this.mark(p, "same", now);
      return p;
    }
    if (knows(h.from) && h.src !== h.from) { // ルーターから出る側
      const src = this.peer(f.src, now);
      const dst = h.dst || this.peer(f.dst, now, f);
      if (src === h.from || dst === src) return null;
      const same = s.ins.has(Number(h.from.slice(1)));
      // 入る側でも数えた通信は、ここでは足さない
      const p = this.path(src, h.from, dst, f, same ? 0 : h.bps, now);
      if (same) this.mark(p, "same", now);
      return p;
    }
    return null;
  }

  // はじめて見えた接続なら 1 回だけ数え、始めた側を覚える。返事のほうが先に見えたときは、相手が始めた側
  private count(to: Service | Path, f: Flow, src: string, dst: string, now: number): void {
    const s = this.sights.get(tuple(f))!;
    if (s.born !== now) return;
    s.born = undefined;
    to.fresh++; to.init = this.answered(f, src, dst, now) ? dst : src;
  }

  // f は返事のほうか。行きと帰りが同じ集計に入ると、届いた順では分からない
  private answered(f: Flow, src: string, dst: string, now: number): boolean {
    if (f.tcp_flags.synack || f.tcp_flags.syn) return f.tcp_flags.synack > 0;
    if (this.sights.get(reverse(f))?.seen !== now) return false; // 片方しか見えていないなら、見えたほうが先
    if (f.sport !== f.dport) return f.sport < f.dport;
    return dst.startsWith("g") && !src.startsWith("g"); // NTP の 123 どうしなど。ゲストから始めたとみなす（推測）
  }

  private mark(p: Path, how: How, now: number): void {
    p.passed = now;
    this.routers.add(p.via);
    if (RANK[how] > RANK[p.how]) p.how = how;
  }

  private path(src: string, via: string, dst: string, f: Flow, bps: number, now: number): Path {
    const [a, b] = src < dst ? [src, dst] : [dst, src], name = serviceName(f), id = `${a}|${via}|${b}|${name}`;
    let p = this.paths.get(id);
    if (!p) this.paths.set(id, p = { id, a, via, b, name, ab: 0, ba: 0, seen: now, how: "none", target: targetOf(f), fresh: 0, init: src, first: now, passed: -Infinity, from: src });
    if (src === a) p.ab += bps; else p.ba += bps;
    p.seen = now;
    this.count(p, f, src, dst, now);
    return p;
  }

  private innerIndex(): Map<string, Sight[]> {
    const m = new Map<string, Sight[]>();
    for (const s of this.sights.values()) {
      if (!s.inner) continue;
      const { router, f } = s.inner, k = `${router}|${f.proto}|${f.dst}|${f.dport}`;
      const l = m.get(k);
      if (l) l.push(s); else m.set(k, [s]);
    }
    return m;
  }

  // ルーターが自分の IP で外と話している通信が、NAT で書き換えた他人の通信か
  private natOuter(h: Hop, inner: Map<string, Sight[]>, now: number): boolean {
    const { f } = h, out = f.dir === "out";
    const [router, remote, rport, lport] = out ? [h.from, f.dst, f.dport, f.sport] : [h.to, f.src, f.sport, f.dport];
    const cands = inner.get(`${router}|${f.proto}|${remote}|${rport}`);
    if (!cands) return false;
    const mine = this.sights.get(out ? tuple(f) : reverse(f))?.conn;
    let hit = mine ? cands.find(s => s.conn === mine) : undefined, how: How = "conn";
    if (!hit) {
      how = "guess"; // Linux の NAT は、空いていれば送信元ポートを変えない
      hit = cands.find(s => s.inner!.f.sport === lport && !(mine && s.conn));
    }
    // UDP などは、NAT が送信元ポートを変えた可能性を残す（「出口が見えない」と誤って出さないため）
    if (!hit && f.proto !== 6) hit = cands.find(s => (this.paths.get(s.inner!.path)?.passed ?? now) < now - PASS_WINDOW);
    if (!hit) return false;
    const p = this.paths.get(hit.inner!.path);
    if (p) this.mark(p, how, now);
    return true;
  }

  private external(ip: string): boolean {
    return !isPrivate(ip) && !isCast(ip) && !(ip.includes(":") && this.lan64.has(prefix64(ip)));
  }

  // IP の持ち主のゲスト。分からなければ undefined
  owner(ip: string): number | undefined { return this.addr.get(ip); }
  // ゲストなら「CT 104」、それ以外は名前か IP
  labelOf(ip: string): string {
    const v = this.addr.get(ip);
    return (v !== undefined && this.nodes.get(`g${v}`)?.label) || this.nameOf(ip);
  }

  // インターネットとの通信量。国を渡せば、その国だけ
  internet(country: string | null): Amount {
    const t = { from: 0, to: 0 };
    for (const [code, a] of this.net) if (country === null || code === country) { t.from += a.from; t.to += a.to; }
    return t;
  }
  // 相手の丸との通信量
  amount(id: string): Amount {
    const t = { from: 0, to: 0 };
    for (const e of this.edges.values()) {
      if (e.a === id) { t.from += e.ab; t.to += e.ba; }
      if (e.b === id) { t.from += e.ba; t.to += e.ab; }
    }
    return t;
  }

  private peer(ip: string, now: number, f?: Flow): string {
    const vmid = this.addr.get(ip);
    if (vmid !== undefined) return `g${vmid}`;
    let id = `p${ip}`, kind: Kind, label = ip;
    if (isCast(ip)) { id = castId(this.ports.get(`g${f?.vmid}`)?.find(p => p.nic === f?.nic)?.bridge); kind = "cast"; label = T("一斉送信"); }
    else kind = this.external(ip) ? "wan" : "lan";
    if (this.nodes.has(id)) return id;
    if (kind !== "cast") {
      let peers = 0;
      for (const n of this.nodes.values()) if (n.kind === "lan" || n.kind === "wan") peers++;
      if (peers >= MAX_PEERS) { id = "rest"; kind = "rest"; label = T("ほかの相手"); }
    }
    if (!this.nodes.has(id)) {
      const node: GNode = { id, kind, label, sub: id.startsWith("cast:") ? id.slice(5) : "", bps: 0, seen: now, ip: id === `p${ip}` ? ip : "", geo: "" };
      this.nodes.set(id, node);
      this.rename(node);
    }
    return id;
  }

  setInbound(d: Inbound, serverMs: number, now: number): void {
    this.inbound = d;
    this.skew = (serverMs - now) / 1000;
  }

  window(): Window {
    return this.inbound.windows[this.span] ?? { syn: 0, sources: 0, more: false, truncated: false, countries: [], ports: [], port_kinds: 0, orgs: [], pve: 0 };
  }

  // デモ用の表示で隠すもの。自分のパブリック IP、その名前、自分の IPv6 の先頭 48 ビット
  own48(): string[] { return [...this.lan64].map(p => p.split(":").slice(0, 3).join(":")); }
  mine(): { ips: string[]; names: string[]; nets: string[] } {
    const ips = this.exits().flatMap(e => [e.public ?? "", e.gateway && !isPrivate(e.gateway) ? e.gateway : ""]).filter(Boolean);
    const nets = [...new Set(this.own48())], same = (ip: string) => ip.includes(":") && nets.some(n => prefix64(ip).startsWith(`${n}:`));
    const names = [...this.dns.values(), ...this.ptr.values()].filter(n => ips.includes(n.ip) || same(n.ip)).map(n => n.name);
    return { ips, names, nets };
  }

  nameOf(ip: string): string {
    const n = this.dns.get(ip) ?? this.ptr.get(ip);
    return !n ? ip : n.verified ? n.name : `${n.name} ?`;
  }

  // 接続の印を使って、外へ出た通信と、外から別のゲストに入った通信を結びつける
  private pair(h: Hop, now: number): void {
    const s = this.sights.get(tuple(h.f))!, out = h.f.dir === "out";
    const [guest, peer] = out ? [h.from, h.to] : [h.to, h.from];
    const kind = this.nodes.get(peer)?.kind;
    if (s.loop || !s.conn || (kind !== "wan" && kind !== "lan")) return;
    const [mine, other] = out ? [this.outs, this.ins] : [this.ins, this.outs];
    const old = mine.get(s.conn);
    if (!old || old.guest !== guest) mine.set(s.conn, { guest, peer, f: h.f, at: now });
    const m = other.get(s.conn);
    if (!m || m.guest === guest || Math.abs(now - m.at) > LOOP_GAP) return;
    const [o, i] = out ? [mine.get(s.conn)!, m] : [m, mine.get(s.conn)!];
    // 印は SYN と SYN-ACK の両方に付く。返事の側で見つかったときは、始めた側から見た形に直す
    const reply = o.f.tcp_flags.synack > 0 || i.f.tcp_flags.synack > 0;
    const [go, arrive] = reply ? [flip(i.f), flip(o.f)] : [o.f, i.f];
    const [a, x, y, b] = reply ? [i.guest, i.peer, o.peer, o.guest] : [o.guest, o.peer, i.peer, i.guest];
    const l = this.loop(a, x, y, b, serviceName({ ...go, tcp_flags: { syn: 1, synack: 0, rst: 0 } }), now);
    this.entries.set(`${go.proto}|${go.dst}|${go.dport}`, l);
    this.assign(go, l, "go", "return", now);
    this.assign(arrive, l, "arrive", "back", now);
    l.passed = now;
  }

  private loop(a: string, x: string, y: string, b: string, name: string, now: number): Loop {
    const id = `${a}|${x}|${b}|${name}`;
    let l = this.loops.get(id);
    if (!l) this.loops.set(id, l = { id, a, x, y, b, name, ab: 0, ba: 0, seen: now, first: now, passed: -Infinity });
    l.y = y;
    return l;
  }

  private assign(f: Flow, l: Loop, role: LoopRole, back: LoopRole, now: number): void {
    for (const [k, r] of [[tuple(f), role], [reverse(f), back]] as [string, LoopRole][]) {
      const s: Sight = this.sights.get(k) ?? { outs: new Map(), ins: new Map(), seen: now };
      s.loop = { id: l.id, role: r };
      this.sights.set(k, s);
    }
  }

  private looped(h: Hop, now: number): boolean {
    const { f } = h, s = this.sights.get(tuple(f))!;
    if (!s.loop && f.dir === "out") {
      // 前に戻ってきた宛先なら、まだ戻りが見えなくても同じ経路として扱う（戻らないことに気づけるように）
      const e = this.entries.get(`${f.proto}|${f.dst}|${f.dport}`);
      if (e && e.b !== h.from && this.nodes.has(e.b)) this.assign(f, this.loop(h.from, h.to, e.y, e.b, e.name, now), "go", "return", now);
    }
    if (!s.loop) return false;
    let l = this.loops.get(s.loop.id);
    if (!l) { // しばらく止まっていて、消えた後に再開した
      if (s.loop.role !== "go") return false;
      const [a, x, b, name] = s.loop.id.split("|"), e = this.entries.get(`${f.proto}|${f.dst}|${f.dport}`);
      if (!e || !this.nodes.has(b)) return false;
      l = this.loop(a, x, e.y, b, name, now);
    }
    l.seen = now;
    if (s.loop.role === "go") { l.ab += h.bps; l.target = targetOf(f); }
    if (s.loop.role === "back") l.ba += h.bps;
    if (s.loop.role === "arrive") l.passed = now;
    const y = this.nodes.get(l.y);
    if (y) y.seen = now;
    return true;
  }

  private touch(e: Edge, f: Flow): void {
    const br = this.ports.get(`g${f.vmid}`)?.find(p => p.nic === f.nic)?.bridge ?? "", k = `g${f.vmid}|${br}`;
    let l = e.nics.get(k);
    if (!l) e.nics.set(k, l = new Map());
    l.set(f.nic, (l.get(f.nic) ?? 0) + f.bytes);
  }
  // この線が、ゲストのどの NIC を通っているか。同じブリッジに 2 枚あれば、最近多く流れたほう
  nicOf(e: Edge, guest: string, bridge: string): string | undefined {
    return [...e.nics.get(`${guest}|${bridge}`) ?? []].reduce<[string, number] | undefined>((a, b) => a && a[1] >= b[1] ? a : b, undefined)?.[0];
  }

  private edge(h: Hop, now: number): void {
    // 「ほかの相手」にまとめた分も落とさないように、丸ではなく IP で判断する
    const guest = (id: string) => this.nodes.get(id)?.kind === "guest";
    const side: keyof Amount | null = !guest(h.from) ? "from" : !guest(h.to) ? "to" : null;
    const ip = side === "from" ? h.f.src : h.f.dst;
    if (side && this.external(ip)) {
      const code = this.geo.get(ip)?.country ?? "", t = this.net.get(code) ?? { from: 0, to: 0 };
      t[side] += h.bps;
      this.net.set(code, t);
    }
    const [a, b] = h.from < h.to ? [h.from, h.to] : [h.to, h.from], id = `${a}|${b}`;
    let e = this.edges.get(id);
    if (!e) this.edges.set(id, e = { id, a, b, ab: 0, ba: 0, seen: now, services: new Map(), bridges: new Map(), over: new Map(), nics: new Map() });
    if (h.from === a) e.ab += h.bps; else e.ba += h.bps;
    e.seen = now;
    this.touch(e, h.f);
    const br = this.ports.get(`g${h.f.vmid}`)?.find(p => p.nic === h.f.nic)?.bridge;
    if (br) {
      e.bridges.set(br, now);
      const o = e.over.get(br) ?? { ab: 0, ba: 0 };
      if (h.from === a) o.ab += h.bps; else o.ba += h.bps;
      e.over.set(br, o);
    }
    for (const n of [this.nodes.get(a)!, this.nodes.get(b)!]) { n.bps += h.bps; n.seen = now; }
  }

  private service(h: Hop, now: number): void {
    const [a, b] = h.from < h.to ? [h.from, h.to] : [h.to, h.from];
    const services = this.edges.get(`${a}|${b}`)!.services, name = serviceName(h.f);
    let s = services.get(name);
    if (!s) services.set(name, s = { name, ab: 0, ba: 0, seen: now, target: targetOf(h.f), fresh: 0, init: h.from });
    if (h.from === a) s.ab += h.bps; else s.ba += h.bps;
    s.seen = now;
    this.count(s, h.f, h.from, h.to, now);
    // ゲストどうしなら、相手の NIC に入るところも見えるはず。見えなければ、間で止まっている
    if (h.f.dir !== "out" || this.nodes.get(h.to)?.kind !== "guest" || this.truncated) return;
    const key = tuple(h.f), to = Number(h.to.slice(1));
    const wait = s.wait ??= new Map(), old = wait.get(h.from);
    if (this.reached(key, to, now)) wait.set(h.from, null);
    else if (!old || this.reached(old.key, old.to, old.at)) wait.set(h.from, { to, key, at: now, ask: { from: h.f.src, to: h.f.dst, port: h.f.dport, proto: h.f.proto === 6 ? "tcp" : h.f.proto === 17 ? "udp" : "" } });
  }
  private reached(key: string, to: number, at: number): boolean { return (this.sights.get(key)?.ins.get(to) ?? -Infinity) >= at - PASS_WINDOW; }

  // 送り出したのに、相手のゲストに届いていないか。集計の境目で入る側が遅れて見えることがあるので、1 回分は待つ
  halted(s: Service, now: number): boolean { return !!s.wait?.size && [...s.wait.values()].every(w => w && now - w.at > 2_500 && !this.reached(w.key, w.to, w.at)); }
  private arrives(s: Service): boolean { return !s.wait?.size || [...s.wait.values()].some(w => !w || this.reached(w.key, w.to, w.at)); }
  // その線が相手に届いているか。1 つでも届いていれば []、全部が止まっていれば送り出した側、まだ分からなければ undefined。
  // 通信の内訳は線より先に消えるので、分かった結果は、次のことが分かるまで線に覚えておく
  stuck(e: Edge, now: number): string[] | undefined {
    const l = [...e.services.values()];
    if (l.some(s => this.arrives(s))) e.stuck = [];
    else if (l.length && l.every(s => this.halted(s, now))) {
      e.stuck = [...new Set(l.flatMap(s => [...s.wait!.keys()]))];
      e.asks = new Map(l.flatMap(s => [...s.wait!].flatMap(([id, w]) => w && w.ask.proto ? [[id, w.ask] as [string, Ask]] : [])));
    }
    return e.stuck;
  }

  // ルーターに入ったのに出ていくのが見えない、または、外に出たのに戻るのが見えない通信か
  lost(p: Path | Loop): boolean { return p.seen - Math.max(p.first, p.passed) > PASS_WINDOW - 1_000; }

  // 二重に数えない合計
  total(): number {
    let t = 0;
    for (const e of this.edges.values()) for (const s of e.services.values()) t += s.ab + s.ba;
    for (const p of this.paths.values()) t += p.ab + p.ba;
    for (const l of this.loops.values()) t += l.ab + l.ba;
    return t;
  }

  setRules(l: BlockRule[], guests: number[]): void { this.rules = l; this.blockable = guests; }
  private covers(r: BlockRule, vmid: number): boolean {
    return r.vmid ? r.vmid === vmid : !this.blockable.length || this.blockable.includes(vmid);
  }
  // その相手（IP かまとまり）からそのゲストへの接続を、止めているか
  blocked(target: string, vmid: number): boolean {
    const [ip, bits] = target.split("/"), now = Date.now() / 1000;
    return this.rules.some(r => this.covers(r, vmid) && (!r.until || r.until > now) && Number(r.net.split("/")[1]) <= Number(bits ?? 32) && inNet(ip, r.net));
  }
  blockCount(vmid: number): number { return this.rules.filter(r => this.covers(r, vmid)).length; }

  // 一斉送信が届くはずのゲスト: 同じブリッジにつながる、送った側以外のもの。
  // 実際に届いたかは見ていない（受け取る側では「その他」に数えるため）ので、目安として出す
  reach(from: string, bridge: string): string[] {
    return [...this.ports].filter(([id, l]) => id !== from && l.some(p => p.bridge === bridge)).map(([id]) => id);
  }

  // ある丸に関わる丸と線。通り抜けた先も含む
  related(id: string): { nodes: Set<string>; edges: Set<string> } {
    const nodes = new Set([id]), edges = new Set<string>();
    const add = (a: string, b: string) => { nodes.add(a).add(b); edges.add(a < b ? `${a}|${b}` : `${b}|${a}`); };
    for (const e of this.edges.values()) if (e.a === id || e.b === id) add(e.a, e.b);
    for (const p of this.paths.values()) if (p.a === id || p.b === id) { add(p.a, p.via); add(p.via, p.b); }
    for (const l of this.loops.values()) if ([l.a, l.x, l.y, l.b].includes(id)) { add(l.a, l.x); add(l.y, l.b); }
    return { nodes, edges };
  }

  private expire(now: number): void {
    for (const [k, s] of this.sights) { // 古い順に並んでいる
      if (now - s.seen <= SIGHT_TTL && this.sights.size <= MAX_SIGHTS) break;
      this.sights.delete(k);
    }
    for (const p of [...this.paths.values()]) if (now - p.seen > SERVICE_TTL) this.paths.delete(p.id);
    for (const l of [...this.loops.values()]) if (now - l.seen > SERVICE_TTL) this.loops.delete(l.id);
    for (const m of [this.outs, this.ins]) for (const [k, e] of m) if (now - e.at > SIGHT_TTL) m.delete(k);
    while (this.entries.size > 256) this.entries.delete(this.entries.keys().next().value!);
    for (const n of [...this.nodes.values()]) {
      if (n.kind !== "guest" && now - n.seen > NODE_TTL) this.remove(n.id);
    }
    for (const e of [...this.edges.values()]) {
      if (now - e.seen > NODE_TTL) { this.edges.delete(e.id); continue; }
      this.stuck(e, now); // 画面が隠れていて描いていない間も、消す前に結果を覚える
      for (const s of [...e.services.values()]) if (now - s.seen > SERVICE_TTL) e.services.delete(s.name);
    }
  }

  private remove(id: string): void {
    if (!this.nodes.delete(id)) return;
    this.routers.delete(id);
    for (const e of [...this.edges.values()]) if (e.a === id || e.b === id) this.edges.delete(e.id);
    for (const p of [...this.paths.values()]) if (p.a === id || p.b === id || p.via === id) this.paths.delete(p.id);
    for (const l of [...this.loops.values()]) if (l.a === id || l.b === id) this.loops.delete(l.id);
  }
}
