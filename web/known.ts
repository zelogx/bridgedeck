// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

// ポートと運営元の目印。どちらも目安で、実際に何が動いているか、誰が使っているかは分からない。
import { T } from "./i18n";

const PORTS: Record<string, string> = {
  21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 80: "HTTP", 102: T("S7（制御機器）"), 110: "POP3", 143: "IMAP", 443: "HTTPS", 445: "SMB",
  502: T("Modbus（制御機器）"), 1080: "SOCKS", 1433: "SQL Server", 1723: "PPTP", 2375: "Docker", 3000: T("Web（開発用）"), 3128: T("プロキシ"), 3306: "MySQL", 3389: "RDP",
  5060: "SIP", 5432: "PostgreSQL", 5555: T("Android のデバッグ"), 5900: "VNC", 6379: "Redis", 7547: T("ルーターの管理"), 8006: "Proxmox VE", 8080: "HTTP", 8443: "HTTPS",
  8728: "MikroTik", 9121: T("Redis の監視"), 9200: "Elasticsearch", 10250: "Kubernetes", 11211: "memcached", 27017: "MongoDB",
};
// 仕組みを支える通信の名前。一覧の「UDP 5405」などに添える
const INFRA: Record<string, string> = {
  "UDP 5405": "corosync", "TCP 179": "BGP", "TCP 3260": "iSCSI", "UDP 3784": "BFD", "UDP 4789": "VXLAN", "UDP 6081": "Geneve", "UDP 51820": "WireGuard",
  "UDP 500": "IKE", "UDP 4500": "IPsec NAT-T", "UDP 2152": "GTP-U", "UDP 2123": "GTP-C", "UDP 8805": "PFCP",
};
export const infraName = (service: string) => INFRA[service] ?? "";
export const portName = (p: string) => PORTS[p] ?? "";

const RESEARCH = /censys|modat|shadowserver|onyphe|driftnet|rapid7|binaryedge|shodan/i;
const CLOUD = /google|amazon|microsoft|digitalocean|ovh|hetzner|alibaba|aliyun|tencent|oracle|linode|akamai|vultr|scaleway|contabo/i;
export const orgKind = (o: string) => RESEARCH.test(o) ? T("調査会社") : CLOUD.test(o) ? T("クラウド") : "";
