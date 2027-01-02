// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

// Package auth は、PVE のアカウントでのログイン、セッション、権限の確かめ直し、操作の記録を扱う。
package auth

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/zelogx/bridgedeck/internal/files"
	"github.com/zelogx/bridgedeck/internal/schema"
)

const (
	viewGroup    = "bridgedeck-view"
	captureGroup = "bridgedeck-capture"
	blockGroup   = "bridgedeck-block"
)

// Rights は、その人が今できること。
type Rights struct {
	View, Capture, Block bool
	Outside              bool // 全体を見られる権限はあるが、使う人として入れられていない
}

// allowed は、全体を見られる人の、できること。開けるのは、グループに入れた人だけにする。
// PVEAuditor は、監視など、ほかの目的でも渡すため。root@pam はホストの root で、自分を入れられるので、はじめから開ける。
func allowed(user string, groups []string) Rights {
	r := Rights{Capture: slices.Contains(groups, captureGroup), Block: slices.Contains(groups, blockGroup)}
	r.View = user == "root@pam" || r.Capture || r.Block || slices.Contains(groups, viewGroup)
	r.Outside = !r.View
	return r
}

var (
	errDenied   = errors.New("login rejected")
	errNeedCode = errors.New("two-factor code required")
)

// PVE は、同じホストの PVE API への問い合わせ。
type PVE struct {
	token string
	c     http.Client
	quiet sync.Map // VMID → ゲストエージェントが答えないので、待っている間（silence）

	logged sync.Map // outage → 最後にログに書いた時刻（fail）
}

// api は、問い合わせ先。文字列を組み立てて変えられないよう、固定にする。実際につなぐ先は、NewPVE が起動時に 1 つに決める
const api = "https://pve.invalid/api2/json"

// NewPVE は、dir の ca.pem と token を使う。base（https://アドレス:ポート）のほかには、つながない。
func NewPVE(base, dir string) (*PVE, error) {
	u, err := url.Parse(base)
	if err != nil || u.Scheme != "https" || u.Port() == "" {
		return nil, errors.New("the PVE API must be given as https://ADDRESS:PORT")
	}
	ca, err := files.Read(dir, "ca.pem")
	if err != nil {
		return nil, err
	}
	tok, err := files.Read(dir, "token")
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		return nil, errors.New("cannot read ca.pem")
	}
	return &PVE{token: strings.TrimSpace(string(tok)), c: http.Client{
		Timeout: 15 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12, ServerName: u.Hostname()},
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "tcp", u.Host)
			},
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

// do は、返事の data を v に入れる。エラーには、送った中身を含めない。
func (p *PVE) do(ctx context.Context, method, path string, form url.Values, v any) (int, error) {
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	r, err := http.NewRequestWithContext(ctx, method, api+path, body)
	if err != nil {
		return 0, errors.New("cannot build the request to PVE")
	}
	if form != nil {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	} else {
		r.Header.Set("Authorization", "PVEAPIToken="+p.token)
	}
	w, err := p.c.Do(r)
	if err != nil {
		return 0, p.fail(why(err), err)
	}
	defer w.Body.Close()
	switch {
	case w.StatusCode == http.StatusOK:
	case w.StatusCode == http.StatusUnauthorized && form == nil:
		return w.StatusCode, p.fail(errUnauthorized, errors.New(w.Status))
	case w.StatusCode > 511: // pveproxy が pvedaemon につなげないときは 595 など。標準にはない番号
		return w.StatusCode, p.fail(errDaemon, errors.New(w.Status))
	default:
		return w.StatusCode, errors.New("PVE API: " + http.StatusText(w.StatusCode))
	}
	if err := json.NewDecoder(io.LimitReader(w.Body, 4<<20)).Decode(&struct{ Data any }{v}); err != nil {
		return w.StatusCode, p.fail(errForm, err)
	}
	return w.StatusCode, nil
}

// login は、パスワードを確かめて、PVE が正規化したユーザー名を返す。
// 受け取ったチケットは、ここで捨てる。
func (p *PVE) login(ctx context.Context, user, password, code string) (string, error) {
	type reply struct {
		Username, Ticket string
		NeedTFA          json.RawMessage
	}
	ask := func(f url.Values) (reply, error) {
		var r reply
		st, err := p.do(ctx, http.MethodPost, "/access/ticket", f, &r)
		if st == http.StatusUnauthorized || st == http.StatusBadRequest {
			return r, errDenied
		}
		if err == nil && (r.Username == "" || r.Ticket == "") {
			err = errDenied
		}
		return r, err
	}
	r, err := ask(url.Values{"username": {user}, "password": {password}})
	if err != nil {
		return "", err
	}
	need := func(r reply) bool {
		n := string(r.NeedTFA)
		return n != "" && n != "0" && n != "null" && n != `"0"` && n != "false" || strings.HasPrefix(r.Ticket, "PVE:!tfa!")
	}
	if !need(r) {
		return r.Username, nil
	}
	if code == "" {
		return "", errNeedCode
	}
	kind := "recovery:"
	if len(code) == 6 && strings.Trim(code, "0123456789") == "" {
		kind = "totp:"
	}
	r2, err := ask(url.Values{"username": {r.Username}, "password": {kind + code}, "tfa-challenge": {r.Ticket}})
	if err != nil {
		return "", err
	}
	if need(r2) || r2.Username != r.Username {
		return "", errDenied
	}
	return r2.Username, nil
}

// rights は、専用トークンで、その人の今の権限を調べる。
func (p *PVE) rights(ctx context.Context, user string) (r Rights, err error) {
	var u struct {
		Enable, Expire int64
		Groups         []string
	}
	st, err := p.do(ctx, http.MethodGet, "/access/users/"+url.PathEscape(user), nil, &u)
	if err != nil {
		if st >= 500 { // 消されたユーザーは 500 で返る。PVE の不調と区別できないので、一覧で確かめる
			var all []struct{ Userid string }
			if _, e := p.do(ctx, http.MethodGet, "/access/users", nil, &all); e == nil && len(all) > 0 &&
				!slices.ContainsFunc(all, func(x struct{ Userid string }) bool { return x.Userid == user }) {
				return r, nil
			}
		}
		return r, err
	}
	if u.Enable != 1 || u.Expire != 0 && u.Expire <= time.Now().Unix() {
		return r, nil
	}
	var perms map[string]map[string]int
	if _, err := p.do(ctx, http.MethodGet, "/access/permissions?userid="+url.QueryEscape(user), nil, &perms); err != nil {
		return r, err
	}
	if !seesAll(perms) {
		return r, nil
	}
	return allowed(user, u.Groups), nil
}

// seesAll は、すべての VM を見られる人か。一部の VM だけ外されている人も断る。
func seesAll(perms map[string]map[string]int) bool {
	has := func(path, priv string) bool { _, ok := perms[path][priv]; return ok }
	if !has("/", "Sys.Audit") || !has("/vms", "VM.Audit") {
		return false
	}
	for path := range perms {
		if strings.HasPrefix(path, "/vms/") && !has(path, "VM.Audit") {
			return false
		}
	}
	return true
}

// Destroyed は、since（UNIX 秒）より後に、その番号の VM・CT が最後に消された時刻。なければ 0。
func (p *PVE) Destroyed(ctx context.Context, node string, vmid int, since int64) (at int64, err error) {
	var l []struct {
		Type, Status string
		StartTime    int64
	}
	_, err = p.do(ctx, http.MethodGet, fmt.Sprintf("/nodes/%s/tasks?vmid=%d&since=%d&limit=500", url.PathEscape(node), vmid, since), nil, &l)
	for _, x := range l {
		if (x.Type == "qmdestroy" || x.Type == "vzdestroy") && (x.Status == "OK" || strings.HasPrefix(x.Status, "WARNINGS")) && x.StartTime > since {
			at = max(at, x.StartTime)
		}
	}
	return at, err
}

// Guests は、node にある VM・CT の名前とコアの数。
func (p *PVE) Guests(ctx context.Context, node string) ([]schema.Guest, error) {
	var all []struct {
		VMID       int
		Name, Node string
		MaxCPU     float64
	}
	if _, err := p.do(ctx, http.MethodGet, "/cluster/resources?type=vm", nil, &all); err != nil {
		return nil, err
	}
	l := []schema.Guest{}
	for _, g := range all {
		if g.Node == node {
			l = append(l, schema.Guest{VMID: g.VMID, Name: g.Name, CPUs: g.MaxCPU})
		}
	}
	slices.SortFunc(l, func(a, b schema.Guest) int { return a.VMID - b.VMID })
	return l, nil
}

var netKey = regexp.MustCompile(`^net([0-9]+)$`)

// nets は、VM・CT の設定にある、NIC の番号 → 設定の文字列。kind は tap か veth。
func (p *PVE) nets(ctx context.Context, node, kind string, vmid int) (map[string]string, error) {
	typ := map[string]string{"tap": "qemu", "veth": "lxc"}[kind]
	if typ == "" {
		return nil, errors.New("unknown kind of NIC")
	}
	var conf map[string]any
	if _, err := p.do(ctx, http.MethodGet, fmt.Sprintf("/nodes/%s/%s/%d/config?current=1", url.PathEscape(node), typ, vmid), nil, &conf); err != nil {
		return nil, err
	}
	out := map[string]string{}
	for k, v := range conf {
		if m := netKey.FindStringSubmatch(k); m != nil {
			if s, ok := v.(string); ok {
				out[m[1]] = s
			}
		}
	}
	return out, nil
}

// Bridges は、NIC の番号 → つなぎ先のブリッジ。
func (p *PVE) Bridges(ctx context.Context, node, kind string, vmid int) (map[string]string, error) {
	l, err := p.nets(ctx, node, kind, vmid)
	out := map[string]string{}
	for i, s := range l {
		for _, f := range strings.Split(s, ",") {
			if b, ok := strings.CutPrefix(f, "bridge="); ok {
				out[i] = b
			}
		}
	}
	return out, err
}

// MACs は、NIC の番号 → ゲストの MAC。VM は「virtio=MAC」、CT は「hwaddr=MAC」の形で入っている。
func (p *PVE) MACs(ctx context.Context, node, kind string, vmid int) (map[string]string, error) {
	l, err := p.nets(ctx, node, kind, vmid)
	out := map[string]string{}
	for i, s := range l {
		if m := macOf(s); m != "" {
			out[i] = m
		}
	}
	return out, err
}

func macOf(conf string) string {
	for _, f := range strings.Split(conf, ",") {
		_, v, _ := strings.Cut(f, "=")
		if m, err := net.ParseMAC(v); err == nil && len(m) == 6 {
			return m.String()
		}
	}
	return ""
}

// NICAddr は、ゲストの NIC の IP と、設定に書いてあるゲートウェイ。
type NICAddr struct {
	IPs     []string
	Gateway string
}

type iface struct {
	HWAddr string // CT
	MAC    string `json:"hardware-address"` // VM（CT にもある）
	Inet   string
	IPs    []struct {
		IP string `json:"ip-address"`
	} `json:"ip-addresses"`
}

// agentOn は、PVE の設定の agent が有効か。「1」「enabled=1,fstrim_cloned_disks=1」など。
func agentOn(s string) bool {
	for i, f := range strings.Split(s, ",") {
		if i == 0 && f == "1" || f == "enabled=1" {
			return true
		}
	}
	return false
}

// 答えないエージェントに、次に聞くまで。待つのに 3 秒かかるので、続けて答えなければ倍に延ばす。
// VM の起動の直後は必ず答えないので、最初は短くする
const (
	agentSoon = 15 * time.Second
	agentRest = 10 * time.Minute
)

type silence struct {
	until time.Time
	wait  time.Duration
}

func (s silence) next(now time.Time) silence {
	w := min(max(2*s.wait, agentSoon), agentRest)
	return silence{now.Add(w), w}
}

// askAgent は、VM の中のゲストエージェントに IP を聞く。答えなくても、失敗とはしない。
func (p *PVE) askAgent(ctx context.Context, node string, vmid int, conf map[string]any, add func(i, ip string)) {
	v, _ := p.quiet.Load(vmid)
	was, _ := v.(silence)
	if time.Now().Before(was.until) {
		return
	}
	var r struct{ Result []iface }
	if _, err := p.do(ctx, http.MethodGet, fmt.Sprintf("/nodes/%s/qemu/%d/agent/network-get-interfaces", url.PathEscape(node), vmid), nil, &r); err != nil {
		p.quiet.Store(vmid, was.next(time.Now()))
		return
	}
	p.quiet.Delete(vmid)
	for k, v := range conf {
		m := netKey.FindStringSubmatch(k)
		s, ok := v.(string)
		if m == nil || !ok {
			continue
		}
		for _, n := range r.Result { // VM の中で作られた NIC（Docker など）は、MAC が合わないので入らない
			if n.MAC != "" && strings.Contains(strings.ToLower(s), "="+strings.ToLower(n.MAC)) {
				for _, x := range n.IPs {
					add(m[1], x.IP)
				}
			}
		}
	}
}

var ipconfKey = regexp.MustCompile(`^ipconfig([0-9]+)$`)

// Addrs は、NIC の番号 → ゲストの IP。CT は、動いているものがいま持つ IP。VM は、cloud-init に固定で書いた IP も使う。
// VM は、PVE の設定で QEMU ゲストエージェントが有効なら、それに聞く（読むだけ）。
// 通信していないゲストの IP も分かる。
func (p *PVE) Addrs(ctx context.Context, node, kind string, vmid int) (map[string]NICAddr, error) {
	out := map[string]NICAddr{}
	add := func(i, s string) {
		s, _, _ = strings.Cut(s, "/")
		if a, err := netip.ParseAddr(s); err == nil && a.Zone() == "" && !a.IsLoopback() && !a.IsLinkLocalUnicast() && !a.IsUnspecified() && !slices.Contains(out[i].IPs, a.String()) {
			x := out[i]
			x.IPs = append(x.IPs, a.String())
			out[i] = x
		}
	}
	gateway := func(i, s string) {
		if a, err := netip.ParseAddr(s); err == nil {
			x := out[i]
			x.Gateway = a.String()
			out[i] = x
		}
	}
	if kind == "tap" {
		var conf map[string]any
		if _, err := p.do(ctx, http.MethodGet, fmt.Sprintf("/nodes/%s/qemu/%d/config?current=1", url.PathEscape(node), vmid), nil, &conf); err != nil {
			return nil, err
		}
		if agentOn(fmt.Sprint(conf["agent"])) { // 数値の 1 で返ることもある
			p.askAgent(ctx, node, vmid, conf, add)
		}
		for k, v := range conf {
			m := ipconfKey.FindStringSubmatch(k)
			s, ok := v.(string)
			if m == nil || !ok {
				continue
			}
			for _, f := range strings.Split(s, ",") {
				if x, ok := strings.CutPrefix(f, "ip="); ok {
					add(m[1], x)
				} else if x, ok := strings.CutPrefix(f, "ip6="); ok {
					add(m[1], x)
				} else if x, ok := strings.CutPrefix(f, "gw="); ok {
					gateway(m[1], x)
				}
			}
		}
		return out, nil
	}
	nets, err := p.nets(ctx, node, kind, vmid)
	if err != nil {
		return nil, err
	}
	var l []iface
	if _, err := p.do(ctx, http.MethodGet, fmt.Sprintf("/nodes/%s/lxc/%d/interfaces", url.PathEscape(node), vmid), nil, &l); err != nil {
		return nil, err
	}
	for i, conf := range nets { // CT の中で作られた NIC（Docker など）は、MAC が合わないので入らない
		mac := macOf(conf)
		for _, f := range strings.Split(conf, ",") {
			if x, ok := strings.CutPrefix(f, "gw="); ok {
				gateway(i, x)
			}
		}
		for _, n := range l {
			if mac != "" && strings.EqualFold(n.HWAddr, mac) {
				for _, x := range n.IPs {
					add(i, x.IP)
				}
				if len(n.IPs) == 0 { // 古い PVE
					add(i, n.Inet)
				}
			}
		}
	}
	return out, nil
}

type Realm struct {
	Realm   string `json:"realm"`
	Comment string `json:"comment"`
	Default int    `json:"default"`
}

func (p *PVE) realms(ctx context.Context) (l []Realm, err error) {
	_, err = p.do(ctx, http.MethodGet, "/access/domains", nil, &l)
	var o outage
	switch {
	case err != nil && !errors.As(err, &o):
		err = p.fail(errStatus, err)
	case err == nil && len(l) == 0: // pam と pve は必ずある
		err = p.fail(errForm, errors.New("no realms"))
	}
	return l, err
}
