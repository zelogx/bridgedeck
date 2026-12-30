// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

// bridgedeck-web は、画面を配り、collector のデータを WebSocket でブラウザに送る。
// 特権は持たない。試作には認証がないので、待ち受けはループバックだけにする。
package main

import (
	"cmp"
	"context"
	"crypto/tls"
	"embed"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/coder/websocket"

	"github.com/zelogx/bridgedeck/internal/auth"
	"github.com/zelogx/bridgedeck/internal/block"
	"github.com/zelogx/bridgedeck/internal/bridge"
	"github.com/zelogx/bridgedeck/internal/diagnose"
	"github.com/zelogx/bridgedeck/internal/events"
	"github.com/zelogx/bridgedeck/internal/exits"
	"github.com/zelogx/bridgedeck/internal/feed"
	"github.com/zelogx/bridgedeck/internal/files"
	"github.com/zelogx/bridgedeck/internal/geo"
	"github.com/zelogx/bridgedeck/internal/guests"
	"github.com/zelogx/bridgedeck/internal/line"
	"github.com/zelogx/bridgedeck/internal/names"
	"github.com/zelogx/bridgedeck/internal/nft"
	"github.com/zelogx/bridgedeck/internal/record"
	"github.com/zelogx/bridgedeck/internal/schema"
	"github.com/zelogx/bridgedeck/internal/tally"
	"github.com/zelogx/bridgedeck/internal/version"
)

//go:embed static
var static embed.FS

const maxBrowsers = 16
const maxNames = 4096

type hub struct {
	mu       sync.Mutex
	browsers map[chan []byte]*auth.Session
	auth     *auth.Manager // nil なら、ログインなし（ループバックだけ）
	conns    *connections  // nil なら、AI のアプリからの接続はなし
	hosts    []string      // 開いてよいホスト名（ループバックのほかに）
	status   []byte
	storage  string            // 保存先の様子。schema.HubStatus の Storage
	nics     []byte            // 最後の nics.snapshot
	owners   []byte            // 最後の neighbors.learned
	learned  []schema.Neighbor // その中身
	exits    []byte            // 最後の exits.snapshot
	kinds    []byte            // 最後の bridges.snapshot
	addrs    []byte            // 最後の guests.addrs
	addrList []schema.NICAddrs
	silent   []byte              // 最後の arp.unanswered
	quiet    []schema.Unanswered // その中身。ゲートウェイの印は、使うときに付ける
	stops    map[string]stopped
	guests   []byte   // 最後の guests.snapshot
	publics  []byte   // 最後の public_ips.status
	mine     []string // パブリック IP
	lines    *lines   // nil なら、回線の種類は出さない

	names *names.Resolver // nil なら逆引きしない
	fresh []schema.Name   // まだブラウザに送っていない名前

	blocks    *blocks      // nil なら使えない
	captures  *captures    // nil なら使えない
	tally     *tally.Tally // 外から始まった接続
	tallied   uint64       // 送った時点の Change
	diag      *diagnose.Engine
	found     *detector                                                             // 見つけたことの記録。det() で使う
	up        bool                                                                  // collector とつながっている
	firewall  func(context.Context, string, []schema.NIC) (*schema.Firewall, error) // nil なら読まない
	nftWait   []chan schema.NFTRuleset                                              // nft.get の答えを待っている人
	fwPath    func(context.Context, string, auth.PathQuery) (*schema.FirewallPath, error)
	vnets     func(context.Context) (map[string]auth.Zone, error) // nil なら読まない
	routing   *schema.Routing                                     // ホストの経路。中身は書き換えない
	mtus      map[string]seenMTU                                  // ゲストの IP → SYN から分かった MTU
	record    *record.Record                                      // 待ち受けポートと、1 時間ごとの通信量・CPU 時間
	nicList   []schema.NIC                                        // 最後に届いた NIC。collector が止まっている間も覚えておく
	listened  listened
	geo       *geo.DB // nil なら国と運営元は出さない
	geoStatus []byte
	homeAuto  bool // このホストのある国を、パブリック IP から決める
	home      string
	geoCache  map[string]schema.Geo // 調べた IP。後から開いたブラウザに渡す
	geoFresh  []schema.Geo

	ai        aiLog
	collector *feed.Client
	dnsStatus []byte                 // 最後の dns_names.status
	dnsNames  map[string]schema.Name // オンの間に届いた名前。後から開いたブラウザに渡す
}

func envelope(typ string, data any) []byte {
	b, _ := json.Marshal(schema.Envelope{Schema: schema.Version, Type: typ, TS: time.Now().UnixMilli(), Data: data})
	return b
}

func (h *hub) named(n schema.Name) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.fresh = append(h.fresh, n)
}

// h.mu を持って呼ぶ
func (h *hub) locate(ip string) schema.Geo {
	if h.geo == nil {
		return schema.Geo{}
	}
	if g, ok := h.geoCache[ip]; ok {
		return g
	}
	if len(h.geoCache) >= maxNames {
		for k := range h.geoCache { // どれか 1 つ捨てる
			delete(h.geoCache, k)
			break
		}
	}
	g, ok := h.geo.Lookup(ip)
	h.geoCache[ip] = g // 載っていないことも覚える
	if ok {
		h.geoFresh = append(h.geoFresh, g)
	}
	return g
}

func (h *hub) inbound() []byte {
	h.tallied = h.tally.Change()
	return envelope("inbound.snapshot", h.tally.Snapshot(time.Now()))
}

func (h *hub) sessionStatus(s *auth.Session) []byte {
	return envelope("session.status", s.Info())
}

// h.mu を持って呼ぶ。見るだけの人には、キャプチャがあることも伝えない
func (h *hub) captureStatus(s *auth.Session) []byte {
	if h.captures == nil || !s.CanCapture() {
		return envelope("capture.status", schema.CaptureStatus{Captures: []schema.Capture{}})
	}
	h.captures.mu.Lock()
	defer h.captures.mu.Unlock()
	return h.captures.status()
}

func (h *hub) join(s *auth.Session) (chan []byte, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.browsers) >= maxBrowsers {
		return nil, false
	}
	ch := make(chan []byte, 32)
	ch <- h.sessionStatus(s)
	ch <- h.status
	if h.nics != nil {
		ch <- h.nics
	}
	for _, b := range [][]byte{h.guests, h.exits, h.kinds, h.addrs, h.silent, h.publics} {
		if b != nil {
			ch <- b
		}
	}
	if h.geo != nil {
		ch <- h.geoStatus
		var all []schema.Geo
		for _, g := range h.geoCache {
			if g.IP != "" && (g.Country != "" || g.ASN != 0) {
				all = append(all, g)
			}
		}
		if len(all) > 0 {
			ch <- envelope("geo.learned", schema.GeoLearned{Items: all})
		}
	}
	if h.owners != nil {
		ch <- h.owners
	}
	ch <- h.inbound()
	ch <- h.listening(time.Now())
	ch <- h.captureStatus(s)
	ch <- h.blockStatus(s)
	ch <- h.aiCalls(s)
	ch <- envelope("events.snapshot", schema.Events{Events: h.det().log.All()})
	if h.dnsStatus != nil {
		ch <- h.dnsStatus
	}
	var all []schema.Name
	if h.names != nil {
		all = h.names.All()
	}
	for _, n := range h.dnsNames {
		all = append(all, n)
	}
	if len(all) > 0 {
		ch <- envelope("names.learned", schema.NamesLearned{Names: all})
	}
	h.browsers[ch] = s
	return ch, true
}

func (h *hub) leave(ch chan []byte) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.browsers[ch] != nil {
		delete(h.browsers, ch)
		close(ch)
	}
}

// h.mu を持って呼ぶ。読むのが遅い相手は切る（ブラウザがつなぎ直す）
func (h *hub) send(b []byte) { h.sendTo(b, func(*auth.Session) bool { return true }) }

func (h *hub) sendTo(b []byte, to func(*auth.Session) bool) {
	for ch, s := range h.browsers {
		if !to(s) {
			continue
		}
		select {
		case ch <- b:
		default:
			delete(h.browsers, ch)
			close(ch)
		}
	}
}

const (
	askEvery  = 10 * time.Minute // 自分のパブリック IP を外に聞く間隔
	askRetry  = time.Minute
	exitEvery = 10 * time.Second // 出口のファイルを見直す間隔
)

// watchPublic は、パブリック IP を調べて、変わったら配る。
// ホストで調べた分は bridge を空にして送り、画面がデフォルトルートのあるブリッジに当てはめる。
// listed は、ホストからは分からないブリッジの分（起動時の指定か、ファイル）。
func (h *hub) watchPublic(ctx context.Context, listed func() []schema.Exit, find func(context.Context) (string, error)) {
	ip, next := "", time.Time{}
	var last []schema.Exit
	for first := true; ; first = false {
		if find != nil && !time.Now().Before(next) {
			next = time.Now().Add(askEvery)
			if got, err := find(ctx); err != nil { // 一時的な失敗では消さない
				log.Print("cannot look up the public IP: ", err)
				next = time.Now().Add(askRetry)
			} else {
				ip = got
			}
		}
		l := []schema.Exit{}
		if ip != "" {
			l = append(l, schema.Exit{Public: ip, Source: "host"})
		}
		l = h.withLines(append(l, listed()...))
		if first || !reflect.DeepEqual(l, last) {
			last = l
			h.setPublic(l)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(exitEvery):
		}
	}
}

const lineEvery = 24 * time.Hour

// lines は、出口の回線を調べた結果。
type lines struct {
	dir  string // ほかの道具が、ブリッジ名.json で置く
	mu   sync.Mutex
	host *line.Report // このホストの普段の出口
}

// watchHost は、このホストの出口の回線を、1 日に 1 回調べる。
func (l *lines) watchHost(ctx context.Context) {
	for {
		wait := lineEvery
		r := line.Check(ctx, line.Options{})
		if r.Kind == line.Unknown {
			wait = time.Hour
		} else {
			l.mu.Lock()
			l.host = &r
			l.mu.Unlock()
		}
		log.Print("line (default route): ", r.Text())
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

func (h *hub) withLines(l []schema.Exit) []schema.Exit {
	if h.lines == nil {
		return l
	}
	for i, e := range l {
		var r *line.Report
		if e.Bridge == "" {
			h.lines.mu.Lock()
			r = h.lines.host
			h.lines.mu.Unlock()
		} else if h.lines.dir != "" && e.Bridge == filepath.Base(e.Bridge) {
			if b, err := os.ReadFile(filepath.Join(h.lines.dir, e.Bridge+".json")); err == nil && len(b) < 64<<10 {
				r = &line.Report{}
				if json.Unmarshal(b, r) != nil {
					r = nil
				}
			}
		}
		if r != nil && r.Public == e.Public { // IP が変わったら、前の結果は出さない
			l[i].Line, l[i].LineText, l[i].LineName = r, r.Text(), r.Name()
		}
	}
	return l
}

func (h *hub) setPublic(l []schema.Exit) {
	b := envelope("public_ips.status", schema.PublicIPs{Exits: l})
	h.mu.Lock()
	defer h.mu.Unlock()
	h.publics, h.mine = b, nil
	for _, e := range l {
		if e.Public != "" {
			h.mine = append(h.mine, e.Public)
			if h.homeAuto && h.home == "" && h.geo != nil {
				if g, _ := h.geo.Lookup(e.Public); g.Country != "" {
					h.home = g.Country
					h.geoStatus = envelope("geo.status", schema.GeoStatus{Enabled: true, Built: h.geo.Built(), Home: h.home})
					h.send(h.geoStatus)
				}
			}
		}
	}
	h.tally.SetPublic(h.mine)
	h.send(b)
}

func (h *hub) setStatus(up bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	b := envelope("hub.status", schema.HubStatus{Collector: up, Version: version.V, Storage: h.storage})
	h.status, h.up = b, up
	if !up {
		h.diag.Reset(time.Now())
		h.routing, h.kinds, h.addrs, h.addrList, h.silent, h.quiet = nil, nil, nil, nil, nil, nil
		h.nics, h.owners, h.learned, h.exits, h.dnsStatus, h.dnsNames = nil, nil, nil, nil, nil, nil
	}
	h.send(b)
}

// 決めた種類のものだけをブラウザに渡す
func (h *hub) line(b []byte) {
	var e struct {
		Schema, Type string
		Data         struct {
			Flows     []schema.Flow
			Truncated bool
			Neighbors []schema.Neighbor
			Names     []schema.Name
			Enabled   bool
			SYNs      []schema.SYN
			NICs      []schema.NIC
			Drops     []schema.NICDrop
			Errors    []schema.ICMPError
		}
	}
	if json.Unmarshal(b, &e) != nil || e.Schema != schema.Version {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	switch e.Type {
	case "nics.snapshot":
		h.nics, h.nicList = b, e.Data.NICs
	case "exits.snapshot":
		h.exits = b
	case "icmp.errors": // ブラウザにも、そのまま渡す
		h.diag.AddICMP(e.Data.Errors, time.Now())
	case "routes.snapshot": // 画面では使わない
		var r struct{ Data schema.Routing }
		if json.Unmarshal(b, &r) == nil {
			h.routing = &r.Data
		}
		return
	case "nft.ruleset": // 頼んだ人にだけ渡す
		h.gotRuleset(b)
		return
	case "nics.drops": // まだ画面では使わない
		h.diag.AddDrops(e.Data.Drops, time.Now())
		return
	case "syns.seen": // ブラウザには渡さない
		h.tally.AddSYNs(e.Data.SYNs, h.mine, time.Now())
		h.learnMTUs(e.Data.SYNs, time.Now())
		h.detectTools(e.Data.SYNs, time.Now())
		h.sendEvents()
		return
	case "arp.unanswered":
		var s struct{ Data schema.Silent }
		if json.Unmarshal(b, &s) != nil {
			return
		}
		h.silent, h.quiet = b, s.Data.Items
		h.detectSilent(h.quiet, time.Now())
		h.sendEvents()
	case "neighbors.learned":
		h.owners, h.learned = b, e.Data.Neighbors
		h.setOwn()
	case "dns_names.status":
		h.dnsStatus, h.dnsNames = b, nil
		if e.Data.Enabled {
			h.dnsNames = map[string]schema.Name{}
		}
	case "names.learned":
		if h.dnsNames == nil {
			return
		}
		for _, n := range e.Data.Names {
			if len(h.dnsNames) >= maxNames {
				for k := range h.dnsNames { // どれか 1 つ捨てる
					delete(h.dnsNames, k)
					break
				}
			}
			h.dnsNames[n.IP] = n
		}
	case "flows.delta":
		h.tally.Add(e.Data.Flows, e.Data.Truncated, time.Now(), h.locate) // 画面を閉じていても数える
		h.record.Add(e.Data.Flows, time.Now(), h.tally.Outside)
		h.diag.Add(e.Data.Flows, e.Data.Truncated, time.Now())
		h.detectFlows(e.Data.Flows, time.Now())
		h.sendEvents()
		if len(h.browsers) == 0 { // 誰も見ていなければ、ここまで
			h.geoFresh = nil // 後から開いたブラウザには geoCache から渡す
			break
		}
		if h.tally.Change() != h.tallied {
			h.send(h.inbound())
		}
		if now := time.Now(); h.listened.due(h.record, now) {
			h.send(h.listening(now))
		}
		if h.geo != nil {
			for _, f := range e.Data.Flows {
				h.locate(f.Src)
				h.locate(f.Dst)
			}
			if len(h.geoFresh) > 0 {
				h.send(envelope("geo.learned", schema.GeoLearned{Items: h.geoFresh}))
				h.geoFresh = nil
			}
		}
		if h.names == nil {
			break
		}
		for _, f := range e.Data.Flows {
			h.names.Want(f.Src)
			h.names.Want(f.Dst)
		}
		if len(h.fresh) > 0 {
			h.send(envelope("names.learned", schema.NamesLearned{Names: h.fresh}))
			h.fresh = nil
		}
	default:
		return
	}
	h.send(b)
}

func (h *hub) serveWS(w http.ResponseWriter, r *http.Request) {
	s := who(r)
	c, err := websocket.Accept(w, r, nil) // Origin が Host と違えば拒否される
	if err != nil {
		return
	}
	defer c.CloseNow()
	ch, ok := h.join(s)
	if !ok {
		_ = c.Close(websocket.StatusTryAgainLater, "too many clients")
		return
	}
	defer h.leave(ch)
	ctx := c.CloseRead(r.Context()) // ブラウザからのデータは受け付けない
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.Done:
			_ = c.Close(4001, "session ended")
			return
		case b, ok := <-ch:
			if !ok {
				_ = c.Close(websocket.StatusTryAgainLater, "slow client")
				return
			}
			wctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			err := c.Write(wctx, websocket.MessageText, b)
			cancel()
			if err != nil {
				return
			}
		}
	}
}

type sessionKey struct{}

// who は、要求を出した人。operate・view を通った要求でだけ使える。
func who(r *http.Request) *auth.Session { return r.Context().Value(sessionKey{}).(*auth.Session) }

func (h *hub) audit(r *http.Request, op, target string) {
	s := who(r)
	if h.auth != nil {
		h.auth.Audit(s.User, s.IP, op, target)
		return
	}
	log.Printf("audit user=%q ip=%s op=%q target=%q", s.User, s.IP, op, target)
}

// view は、見る権限を確かめる。すべてのデータと操作は、これか operate を通す。
func (h *hub) view(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if _, ok := r.Context().Value(sessionKey{}).(*auth.Session); !ok { // root だけのソケットでは、先に入っている
			s := local
			if h.auth != nil {
				if s = h.auth.Find(r); s == nil {
					http.Error(w, "please log in", http.StatusUnauthorized)
					return
				}
			}
			r = r.WithContext(context.WithValue(r.Context(), sessionKey{}, s))
		}
		if r.Method != http.MethodGet {
			sameOrigin(next)(w, r)
			return
		}
		next(w, r)
	}
}

var local = auth.Local("no login (this host)")

// operate は、キャプチャできる人だけを通す。
func (h *hub) operate(next http.HandlerFunc) http.HandlerFunc {
	return h.only((*auth.Session).CanCapture, next)
}

// block は、ブロックできる人だけを通す。
func (h *hub) block(next http.HandlerFunc) http.HandlerFunc {
	return h.only((*auth.Session).CanBlock, next)
}

func (h *hub) only(can func(*auth.Session) bool, next http.HandlerFunc) http.HandlerFunc {
	return h.view(func(w http.ResponseWriter, r *http.Request) {
		if s := who(r); s.Staying() {
			http.Error(w, "this page is kept open for viewing only. Please log out and log in again", http.StatusForbidden)
			return
		} else if !can(s) || h.auth != nil && s.Info().Login && !h.auth.Fresh(s) {
			h.audit(r, "operation refused", r.Method+" "+r.URL.Path)
			http.Error(w, "you do not have permission for this operation", http.StatusForbidden)
			return
		}
		next(w, r)
	})
}

// sameOrigin は、別のサイトのページから送られた要求を、Origin と Content-Type で断る。
func sameOrigin(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		scheme := "http://"
		if r.TLS != nil {
			scheme = "https://"
		}
		if r.Header.Get("Origin") != scheme+r.Host || r.Header.Get("Content-Type") != "application/json" {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		next(w, r)
	}
}

// setDNS は、DNS の応答から名前を覚える機能を切り替える。結果は dns_names.status で全員に届く。
func (h *hub) setDNS(w http.ResponseWriter, r *http.Request) {
	var v struct{ Enabled *bool }
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024))
	d.DisallowUnknownFields()
	if d.Decode(&v) != nil || v.Enabled == nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	req := schema.Request{Schema: schema.Version, Type: "dns_names.set", Data: schema.RequestData{Enabled: *v.Enabled}}
	if h.collector == nil || h.collector.Request(req) != nil {
		http.Error(w, "collector unavailable", http.StatusServiceUnavailable)
		return
	}
	h.audit(r, "switched names from DNS", map[bool]string{true: "on", false: "off"}[*v.Enabled])
	w.WriteHeader(http.StatusAccepted)
}

func port(hostport string) string {
	if _, p, err := net.SplitHostPort(hostport); err == nil {
		return p
	}
	return "443"
}

// guard は、決めたホスト名とループバック以外の名前で来た要求を断り（DNS リバインディング対策）、
// 画面で動かせるものを同梱のファイルだけに絞る。
func guard(hosts []string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, err := net.SplitHostPort(r.Host)
		if err != nil {
			host = r.Host
		}
		if ip := net.ParseIP(host); host != "localhost" && !slices.Contains(hosts, strings.ToLower(host)) && (ip == nil || !ip.IsLoopback()) {
			msg := "forbidden host"
			if ip != nil && len(hosts) > 0 { // IP で開いた人にだけ、理由と正しい開き方を伝える
				u := "https://" + net.JoinHostPort(hosts[0], port(r.Host)) + "/"
				msg = "Bridgedeck cannot be opened by IP address. This keeps the login cookie of Proxmox VE itself from being sent to Bridgedeck.\n\n" +
					"Add \"" + host + " " + hosts[0] + "\" to the hosts file on this PC, then open:\n  " + u + "\n\n----\n\n" +
					"IP アドレスでは開けません。PVE 本体のログイン情報（Cookie）が Bridgedeck に届かないようにするためです。\n\n" +
					"この PC の hosts に「" + host + " " + hosts[0] + "」を足して、次を開いてください:\n  " + u + "\n"
			}
			http.Error(w, msg, http.StatusForbidden)
			return
		}
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("X-Frame-Options", "DENY") // frame-ancestors を知らない古いブラウザのため
		h.Set("Permissions-Policy", "camera=(), geolocation=(), microphone=()")
		h.Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

// listInbound は、外から来た相手の一覧を返す。country を付けなければすべての国、空なら国が不明なもの。
func (h *hub) listInbound(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	var country *string
	if q.Has("country") {
		c := q.Get("country")
		country = &c
	}
	sort := q.Get("sort")
	if sort != "count" && sort != "recent" {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	h.mu.Lock()
	l, ok := h.tally.List(time.Now(), q.Get("span"), country, sort == "count", 50)
	h.mu.Unlock()
	if !ok {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(l)
}

// diagnosis は、つながらなかった接続と、捨てられたパケットを返す。
// maxWait は、?wait= で待つ秒数の上限
const maxWait = 30

// await は、?wait=秒 の間、頼まれた後に始まった接続の結果が出るのを待つ。出たら、すぐに戻る。
func (h *hub) await(r *http.Request) (time.Duration, bool) {
	n, err := strconv.Atoi(r.URL.Query().Get("wait"))
	if err != nil || n <= 0 {
		return 0, false
	}
	start := time.Now()
	end := time.NewTimer(time.Duration(min(n, maxWait)) * time.Second)
	defer end.Stop()
	tick := time.NewTicker(200 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-r.Context().Done():
			return time.Since(start), false
		case <-end.C:
			return time.Since(start), false
		case <-tick.C:
			h.mu.Lock()
			ok, up := h.diag.Tried(start), h.up
			h.mu.Unlock()
			if ok || !up {
				return time.Since(start), ok
			}
		}
	}
}

// involved は、失敗した接続が通ったゲストの設定だけを残す。ほかのゲストの分は、読む側には長いだけになる。
func involved(f *schema.Firewall, l []schema.Problem) *schema.Firewall {
	if f == nil {
		return nil
	}
	ids := map[int]bool{}
	for _, p := range l {
		ids[p.From], ids[p.At], ids[p.To] = true, true, true
		for _, s := range p.Path {
			ids[s.VMID] = true
		}
	}
	x := *f
	x.Guests = slices.DeleteFunc(slices.Clone(f.Guests), func(g schema.GuestFirewall) bool { return !ids[g.VMID] })
	return &x
}

// brief は、データセンターの段で無効なら、ゲストごとの設定を省く。何も止めないので、読む側には長いだけになる。
func brief(f *schema.Firewall) *schema.Firewall {
	if f == nil || f.Enable {
		return f
	}
	x := *f
	x.Guests = nil
	return &x
}

func (h *hub) diagnosis(w http.ResponseWriter, r *http.Request) {
	waited, tried := h.await(r)
	now := time.Now()
	h.mu.Lock()
	d := h.diag.Snapshot(now)
	if waited > 0 {
		d.Waited, d.Tried = int(waited.Round(time.Second)/time.Second), &tried
	}
	d.Collector = h.up
	nics := h.nicList
	diagnose.Between(&d, nics, h.routing)
	h.mu.Unlock()
	{
		ctx, cancel := context.WithTimeout(r.Context(), 4*time.Second)
		var l []schema.NetworkNIC
		l, _, d.MTU = h.links(ctx, bridge.Sys)
		d.Silent = []schema.Unanswered{}
		for _, n := range l {
			d.Silent = append(d.Silent, n.Silent...)
		}
		cancel()
	}
	q := r.URL.Query()
	if q.Get("brief") != "" { // 件数だけを、画面がくり返し聞く。PVE の API は読まない
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"collector": d.Collector, "problems": len(d.Problems), "gateways": diagnose.Deaf(d.Silent)})
		return
	}
	if h.firewall != nil && d.Collector { // 頼まれたときだけ、その時の設定を読む
		ctx, cancel := context.WithTimeout(r.Context(), 4*time.Second)
		f, err := h.firewall(ctx, nodeName(), nics)
		cancel()
		if err != nil {
			log.Print("firewall settings: ", err)
		} else {
			d.Firewall = f
		}
	}
	ja := q.Get("lang") == "ja"
	if l := q.Get("text"); l != "" {
		text := ""
		if l == "ask" { // 画面から AI に渡す文
			fix := diagnose.Fix{URL: q.Get("url"), Free: q.Get("free") != ""}
			if fix.URL != "" && !diagnose.GoodURL(fix.URL) {
				http.Error(w, "bad request", http.StatusBadRequest)
				return
			}
			ctx, cancel := context.WithTimeout(r.Context(), 4*time.Second)
			text = diagnose.Ask(d, h.describe(ctx), fix, ja, now)
			cancel()
		} else {
			text = diagnose.Text(d, l == "ja", now)
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = io.WriteString(w, text)
		return
	}
	diagnose.Explain(&d, ja)
	if !q.Has("lang") { // 画面は、そのまま並べる
		diagnose.Shorten(&d)
		d.Firewall = involved(d.Firewall, d.Problems)
	}
	d.Firewall = brief(d.Firewall)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(d)
}

func (h *hub) zones(ctx context.Context) (map[string]auth.Zone, error) {
	if h.vnets == nil {
		return nil, nil
	}
	return h.vnets(ctx)
}

const maxIPs = 16 // NIC 1 枚あたり

// network は、ゲストの NIC とつなぎ先・IP の一覧。名前は、VM の設定を変えられる人が決めた文字列なので入れない。
func (h *hub) network(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 4*time.Second)
	defer cancel()
	w.Header().Set("Content-Type", "application/json")
	out := h.describe(ctx)
	if out.Firewall != nil {
		x := *out.Firewall
		x.Guests = nil // 効いているかは、NIC ごとの pve_firewall_active で分かる
		out.Firewall = &x
	}
	if id, _ := strconv.Atoi(r.URL.Query().Get("vmid")); id > 0 { // 頼まれたゲストの分だけ
		out.NICs = slices.DeleteFunc(out.NICs, func(n schema.NetworkNIC) bool { return n.VMID != id })
		out.Bridges = slices.DeleteFunc(out.Bridges, func(b schema.Bridge) bool {
			return !slices.ContainsFunc(out.NICs, func(n schema.NetworkNIC) bool { return n.Bridge == b.Name })
		})
		out.Routing = nil
		out.Answered = h.answered(id, time.Now())
	} else {
		out.Answered = h.answered(0, time.Now())
	}
	_ = json.NewEncoder(w).Encode(out)
}

// answered は、つながった実績のある TCP のポート。only が 0 なら全部のゲストで、1 台あたりは少なめにする。
// ゲストの中は見ないので、待ち受けていても、まだだれもつながっていないポートは出ない。
func (h *hub) answered(only int, now time.Time) []schema.Answered {
	h.mu.Lock()
	l := h.record.Listening(now)
	h.mu.Unlock()
	out, most := []schema.Answered{}, 10
	if only > 0 {
		most = 50
	}
	for _, g := range l.Guests {
		if only > 0 && g.VMID != only {
			continue
		}
		slices.SortStableFunc(g.Ports, func(a, b schema.ListenPort) int { return cmp.Compare(b.Last, a.Last) })
		a := schema.Answered{VMID: g.VMID, More: max(0, len(g.Ports)-most)}
		for _, p := range g.Ports[:min(most, len(g.Ports))] {
			a.Ports = append(a.Ports, schema.AnsweredPort{Port: p.Port, Ago: max(0, now.Unix()-p.Last), N: p.N, Wan: p.Wan > 0})
		}
		out = append(out, a)
	}
	return out
}

// inside は、ip が、物理 NIC のないブリッジ（VNet など）の網にあるか。そこにいるのは、ゲストのはず。
func inside(ip netip.Addr, l []schema.Bridge, r *schema.Routing) bool {
	return r != nil && slices.ContainsFunc(r.Routes, func(x schema.Route) bool {
		p, err := netip.ParsePrefix(x.To)
		return err == nil && x.Via == "" && x.Kind == "" && p.Bits() > 0 && p.Contains(ip) &&
			closed(x.Dev, l)
	})
}

// unseen は、ゲストの網の中なのに、だれの IP か分からないほう。なければ空。
func unseen(from, to netip.Addr, at func(netip.Addr) string, l []schema.Bridge, r *schema.Routing) (out string) {
	for _, e := range [][2]netip.Addr{{from, to}, {to, from}} {
		if ip, other := e[0], e[1]; at(ip) == "" && (inside(ip, l, r) || closed(at(other), l) && near(ip, other)) {
			out = ip.String()
		}
	}
	return out
}

// closed は、外に出口（物理 NIC など）のないブリッジか。そこにいるのは、このホストのゲストだけ。
func closed(name string, l []schema.Bridge) bool {
	return slices.ContainsFunc(l, func(b schema.Bridge) bool { return b.Name == name && len(b.Uplinks) == 0 && b.Type == "linux-bridge" })
}

// near は、同じ網と見てよいほど近い IP か。ホストの経路がないブリッジでは、網の広さが分からないので、よくある広さで見る。
// 広く見すぎても、「通る」が「分からない」になるだけ。
func near(a, b netip.Addr) bool {
	bits := 24
	if a.Is6() {
		bits = 64
	}
	p, err := a.Prefix(bits)
	return err == nil && p.Contains(b)
}

// firewallPath は、?from= から ?to= への新しい接続に、当てはまる FW のルールだけを返す。
func (h *hub) firewallPath(w http.ResponseWriter, r *http.Request) {
	out, code, err := h.path(r)
	if err != nil {
		http.Error(w, err.Error(), code)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(out)
}

func (h *hub) path(r *http.Request) (*schema.FirewallPath, int, error) {
	q := r.URL.Query()
	from, e1 := netip.ParseAddr(q.Get("from"))
	to, e2 := netip.ParseAddr(q.Get("to"))
	p, e3 := strconv.ParseUint(cmp.Or(q.Get("port"), "0"), 10, 16)
	proto := cmp.Or(q.Get("proto"), "tcp")
	if e1 != nil || e2 != nil || e3 != nil || proto != "tcp" && proto != "udp" {
		return nil, http.StatusBadRequest, errors.New("bad request")
	}
	if h.fwPath == nil {
		return nil, http.StatusServiceUnavailable, errors.New("the PVE API is not used")
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	x := auth.PathQuery{From: from.Unmap(), To: to.Unmap(), Port: uint16(p), Proto: proto}
	nics, bridges, _ := h.links(ctx, bridge.Sys)
	x.NICs = nics
	h.mu.Lock()
	routing := h.routing
	h.mu.Unlock()
	at := func(ip netip.Addr) string {
		for _, n := range x.NICs {
			if slices.Contains(n.IPs, ip.String()) {
				return n.Bridge
			}
		}
		return ""
	}
	x.Unseen = unseen(x.From, x.To, at, bridges, routing)
	if b := at(x.From); b != "" {
		x.Routed, x.Known = diagnose.HostRoutes(x.From, b, x.To, routing)
	} else {
		x.Routed, x.Known = diagnose.HostRoutes(x.To, at(x.To), x.From, routing)
	}
	out, err := h.fwPath(ctx, nodeName(), x)
	if err != nil {
		log.Print("firewall rules: ", err)
		return nil, http.StatusBadGateway, errors.New("cannot read the firewall settings")
	}
	if l, err := h.ruleset(ctx); err != nil || l.Cut {
		out.Note += " The rules loaded in the kernel (nftables) could not be read, so this is from the settings only."
	} else {
		compare(out, nft.Parse(l.Text), x)
	}
	return out, 0, nil
}

type stopped struct {
	at  time.Time
	ans schema.Stopped
}

const stopKeep = 20 * time.Second // 何人が見ていても、同じことを何度も調べない

// stopped は、止まった接続を、PVE の FW のどこが止めるか。図の × の場所に使う。
func (h *hub) stopped(w http.ResponseWriter, r *http.Request) {
	k := r.URL.Query().Encode()
	h.mu.Lock()
	x, ok := h.stops[k]
	h.mu.Unlock()
	if !ok || time.Since(x.at) > stopKeep {
		p, code, err := h.path(r)
		if err != nil {
			http.Error(w, err.Error(), code)
			return
		}
		x = stopped{time.Now(), stopAt(p)}
		h.mu.Lock()
		if h.stops == nil || len(h.stops) >= 256 {
			h.stops = map[string]stopped{}
		}
		h.stops[k] = x
		h.mu.Unlock()
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(x.ans)
}

// stopAt は、必ず止める最初の段。確かでないものは答えない。
func stopAt(p *schema.FirewallPath) (x schema.Stopped) {
	if p.Verdict != "DROP" && p.Verdict != "REJECT" {
		return x
	}
	for _, s := range p.Stages {
		if s.Result != "DROP" && s.Result != "REJECT" || s.Condition != "" {
			continue
		}
		switch {
		case s.Hook == "out" || strings.HasSuffix(s.Where, ", out"):
			x.At = "out"
		case s.Hook == "in" || strings.HasSuffix(s.Where, ", in"):
			x.At = "in"
		default:
			x.At = "host"
		}
		x.Reason = s.Reason
		x.MSL = len(s.Rules) > 0 && s.Rules[len(s.Rules)-1].MSL
		return x
	}
	return x
}

func (h *hub) describe(ctx context.Context) schema.Network {
	out := schema.Network{Help: "How to read this: bridgedeck explain"}
	h.mu.Lock()
	out.Collector, out.Routing = h.up, h.routing
	if h.routing != nil {
		r := *h.routing
		r.Own = nil // 画面のためのもの
		out.Routing = &r
	}
	nics := slices.Clone(h.nicList)
	h.mu.Unlock()
	if h.firewall != nil && out.Collector {
		out.Firewall, _ = h.firewall(ctx, nodeName(), nics)
	}
	out.NICs, out.Bridges, _ = h.links(ctx, bridge.Sys)
	for i, n := range out.NICs {
		if out.Firewall != nil {
			for _, g := range out.Firewall.Guests {
				out.NICs[i].Active = out.NICs[i].Active || g.VMID == n.VMID && slices.Contains(g.Active, n.NIC)
			}
		}
	}
	out.Firewall = brief(out.Firewall)
	return out
}

// localHandler は、bridgedeck diagnose のためのもの。ログインの代わりに、ソケットを開ける人を root に限る。
// 見るだけのものに限り、操作は置かない。AI もここを通る。
func (h *hub) localHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /diagnose", h.diagnosis)
	mux.HandleFunc("GET /network", h.network)
	mux.HandleFunc("GET /firewall", h.firewallPath)
	mux.HandleFunc("GET /nft", h.nftables)
	mux.HandleFunc("GET /consoles", h.listConsoles)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		log.Printf("local socket: %s %q", r.Method, r.URL.Path) // だれかが読んだことを残す
		if tool := strings.TrimPrefix(r.URL.Path, "/"); overSSH(r.UserAgent()) && (tool == "diagnose" || tool == "network" || tool == "firewall" || tool == "nft") {
			wait, _ := strconv.Atoi(r.URL.Query().Get("wait"))
			done, m := h.aiBegin("ssh", "", tool, wait), &memory{header: w.Header(), code: http.StatusOK}
			mux.ServeHTTP(m, r)
			if m.code != http.StatusOK {
				done(nil, errors.New(http.StatusText(m.code)))
			} else {
				done(m.Bytes(), nil)
			}
			w.WriteHeader(m.code)
			_, _ = w.Write(m.Bytes())
			return
		}
		mux.ServeHTTP(w, r)
	})
}

// roleChanged は、キャプチャできるかが変わった人の画面に知らせる。
// open は、その人の画面が、1 つでも開いているか。
func (h *hub) open(s *auth.Session) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, x := range h.browsers {
		if x == s {
			return true
		}
	}
	return false
}

func (h *hub) roleChanged(s *auth.Session) {
	h.mu.Lock()
	defer h.mu.Unlock()
	only := func(x *auth.Session) bool { return x == s }
	h.sendTo(h.sessionStatus(s), only)
	h.sendTo(h.captureStatus(s), only)
	h.sendTo(h.blockStatus(s), only)
	h.sendTo(h.aiCalls(s), only)
}

// tlsConfig は、TLS 1.2 では AEAD の方式だけを受け付ける（CBC を使う古い方式を断る）。TLS 1.3 は、もともと AEAD だけ。
func tlsConfig(cert tls.Certificate) *tls.Config {
	return &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12, CipherSuites: []uint16{
		tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
		tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384, tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
	}}
}

func newHandler(h *hub) http.Handler {
	files, _ := fs.Sub(static, "static")
	mux := http.NewServeMux()
	mux.HandleFunc("GET /ws", h.view(h.serveWS))
	mux.HandleFunc("GET /api/inbound", h.view(h.listInbound))
	mux.HandleFunc("GET /api/diagnose", h.view(h.diagnosis))
	mux.HandleFunc("GET /api/stopped", h.view(h.stopped))
	mux.HandleFunc("GET /api/consoles", h.view(h.listConsoles))
	mux.HandleFunc("POST /api/dns-names", h.operate(h.setDNS))
	mux.HandleFunc("GET /api/session", h.view(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(who(r).Info())
	}))
	if h.auth != nil { // ログイン前でも使えるのは、この 3 つと画面のファイルだけ
		mux.HandleFunc("GET /api/realms", h.auth.Realms)
		mux.HandleFunc("POST /api/login", sameOrigin(h.auth.Login))
		mux.HandleFunc("POST /api/logout", sameOrigin(h.auth.Logout))
		mux.HandleFunc("POST /api/session/touch", h.view(func(w http.ResponseWriter, r *http.Request) {
			h.auth.Touch(who(r))
			w.WriteHeader(http.StatusNoContent)
		}))
		mux.HandleFunc("POST /api/session/stay", h.view(func(w http.ResponseWriter, r *http.Request) {
			h.auth.Stay(who(r))
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(who(r).Info())
		}))
		mux.HandleFunc("GET /api/audit", h.only(func(s *auth.Session) bool { return s.CanCapture() || s.CanBlock() }, h.auth.Records))
	}
	if h.conns != nil {
		h.connectRoutes(mux)
	}
	if h.blocks != nil {
		h.blockRoutes(mux)
	}
	if h.captures != nil {
		h.captures.routes(mux, h)
	}
	mux.Handle("GET /", http.FileServerFS(files))
	return guard(h.hosts, mux)
}

func main() {
	version.Handle()
	listen := flag.String("listen", "127.0.0.1:8787", "addresses to listen on (comma-separated); loopback only without -auth")
	authDir := flag.String("auth", "", "require login with PVE accounts; directory with ca.pem, token, cert.pem, key.pem and name, or \"credentials\" for the ones passed by systemd")
	pveURL := flag.String("pve", "https://127.0.0.1:8006", "PVE API")
	rootSocket := flag.String("root-socket", "", "Unix socket without login, for root only (for test tools)")
	localSocket := flag.String("local-socket", "", "Unix socket for \"bridgedeck diagnose\", readable by root only")
	socket := flag.String("socket", "/run/bridgedeck/collector.sock", "collector's Unix socket")
	rdns := flag.Bool("rdns", false, "look up peer names by reverse DNS (peer IPs are sent to this host's DNS server)")
	geoDir := flag.String("geo", "", "directory with DB-IP Lite data (mmdb); no country or operator if empty")
	home := flag.String("home", "", "country of this host (e.g. JP), used as the center of the map; taken from the public IP if empty")
	stateDir := flag.String("state", "", "directory for the record of inbound connections; memory only if empty")
	capSocket := flag.String("capture", "", "bridgedeck-capture's Unix socket; captures are disabled if empty")
	myIP := flag.Bool("public-ip", false, "ask an external server (Cloudflare 1.1.1.1) for this host's public IP every 10 minutes")
	exitList := flag.String("exit", "", "exits of bridges the host cannot see (e.g. vmbr1=10.0.9.1/203.0.113.5, comma-separated)")
	blockSocket := flag.String("block", "", "bridgedeck-block's Unix socket; blocking is disabled if empty")
	blockGuests := flag.String("block-guests", "", "guests that can be blocked for (same as bridgedeck-block -guests, so the page can offer them)")
	exitFile := flag.String("exit-file", "", "file in the same format as -exit; changes by other tools apply without a restart")
	lineHost := flag.Bool("line", false, "check this host's connection type once a day (asks the STUN servers of Cloudflare and Google)")
	lineDir := flag.String("line-dir", "", "directory with results for other exits (output of bridgedeck-line -json) named <bridge>.json")
	history := flag.Bool("history", true, "keep hourly traffic and CPU time per guest (4 weeks), listening ports and detections across restarts, in -state")
	guide := flag.String("guide", "/usr/share/doc/bridgedeck/COUNTING.md", "text that AI connections get as the explanation")
	flag.Parse()
	log.SetFlags(0)
	addrs := strings.Split(*listen, ",")
	for _, a := range addrs {
		host, _, err := net.SplitHostPort(a)
		ip := net.ParseIP(host)
		if err != nil || ip == nil || ip.IsUnspecified() {
			log.Fatal("-listen needs each IP written out (0.0.0.0 is not allowed)")
		}
		if *authDir == "" && !ip.IsLoopback() {
			log.Fatal("without -auth, -listen must be 127.0.0.1 or [::1]")
		}
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()

	h := &hub{browsers: map[chan []byte]*auth.Session{}, tally: tally.New(time.Now()), record: record.New()}
	var cert tls.Certificate
	var pve *auth.PVE
	if *authDir != "" {
		dir := *authDir
		if dir == "credentials" {
			dir = os.Getenv("CREDENTIALS_DIRECTORY")
		}
		p, err := auth.NewPVE(*pveURL, dir)
		if err != nil {
			log.Fatal("preparing authentication: ", err)
		}
		if cert, err = tls.LoadX509KeyPair(filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")); err != nil {
			log.Fatal("certificate: ", err)
		}
		name, err := files.Read(dir, "name")
		if err != nil {
			log.Fatal("host name: ", err)
		}
		pve = p
		h.auth, h.hosts = auth.New(p), strings.Fields(strings.ToLower(string(name)))
		ca, err := files.Read(dir, "ca.pem")
		if err != nil {
			log.Fatal("certificate authority: ", err)
		}
		if h.conns, err = newConnections(*stateDir, string(ca), *guide); err != nil {
			log.Print("AI connections: ", err) // 接続なしで始める
		}
	}
	save := func() error { return nil }
	if *stateDir != "" {
		t, err := tally.Load(*stateDir, time.Now())
		if err != nil {
			log.Print("record of inbound connections: ", err)
		}
		h.tally = t
		if *history {
			if h.record, err = record.Load(*stateDir); err != nil {
				log.Print("record of guests: ", err)
			}
			if h.det().log, err = events.Load(*stateDir, time.Now()); err != nil {
				log.Print("record of detections: ", err)
			}
		}
		save = func() error {
			h.mu.Lock()
			b, err := h.tally.Encode()
			h.mu.Unlock()
			if err == nil && b != nil {
				if err = tally.Write(*stateDir, b); err != nil {
					h.mu.Lock()
					h.tally.Unsaved()
					h.mu.Unlock()
				}
			}
			if err != nil {
				log.Print("saving the record: ", err)
			}
			if *history {
				err = errors.Join(err, h.saveRecord(*stateDir), h.saveEvents(*stateDir))
			}
			return err
		}
		go h.keepSaving(*stateDir, save, time.Tick(time.Minute))
	}
	if *geoDir != "" {
		db, err := geo.Open(*geoDir)
		if err != nil { // なくても、ほかの機能は使える
			log.Print("no country or operator data: ", err)
		} else {
			h.geo, h.geoCache, h.homeAuto = db, map[string]schema.Geo{}, *home == ""
			h.geoStatus = envelope("geo.status", schema.GeoStatus{Enabled: true, Built: db.Built(), Home: *home})
			log.Print("DB-IP Lite ", db.Built())
		}
	}
	// tally は読み込みで入れ替わるので、その後に作る
	h.diag = diagnose.New(time.Now(), h.tally.Outside)
	h.setStatus(false)
	set, err := exits.Parse(*exitList)
	if err != nil {
		log.Fatal("-exit: ", err)
	}
	if *lineHost || *lineDir != "" {
		h.lines = &lines{dir: *lineDir}
		if *lineHost {
			go h.lines.watchHost(ctx)
		}
	}
	if *myIP || len(set) > 0 || *exitFile != "" {
		var find func(context.Context) (string, error)
		if *myIP {
			find = exits.Public
		}
		go h.watchPublic(ctx, func() []schema.Exit {
			if *exitFile == "" {
				return set
			}
			return append(slices.Clone(set), exits.File(*exitFile, time.Now())...)
		}, find)
	}
	if *capSocket != "" {
		dir := filepath.Join(os.TempDir(), "captures")
		if *stateDir != "" {
			dir = filepath.Join(*stateDir, "captures")
		}
		c, err := newCaptures(*capSocket, dir, func(b []byte) {
			h.mu.Lock()
			defer h.mu.Unlock()
			h.sendTo(b, (*auth.Session).CanCapture)
		})
		if err != nil {
			log.Fatal("capture directory: ", err)
		}
		h.captures = c
		go c.expire()
	}
	if *rdns {
		h.names = names.New(ctx, h.named)
	}
	if *history && *stateDir != "" {
		go h.countHours(ctx)
	}
	h.collector = &feed.Client{Up: h.setStatus, Line: h.line}
	go h.collector.Run(ctx, *socket)
	go h.watchKinds(ctx, bridge.Sys)
	if pve != nil {
		h.firewall, h.fwPath, h.vnets = pve.Firewall, pve.FirewallPath, pve.VNets
		go h.watchGuests(ctx, pve.Guests, guests.NewCPU(guests.Root), guests.NewHost("/proc"))
		go h.nameBridges(ctx, pve.Bridges, h.collector.Request)
		go h.tellMACs(ctx, pve.MACs, h.collector.Request)
		go h.watchAddrs(ctx, pve.Addrs)
	}

	if h.auth != nil {
		h.auth.OnRole, h.auth.Open = h.roleChanged, h.open
		h.auth.Owners, h.auth.OnGone = h.makers, h.lostRights
		if h.captures != nil {
			h.auth.Owners = func() []string {
				l := h.makers()
				if o := h.captures.owner(); strings.Contains(o, "@") {
					l = append(l, o)
				}
				return l
			}
			h.auth.OnLost = func(user string) {
				if h.captures.owner() == user {
					h.auth.Audit(user, "-", "capture stopped", "the user who started it lost permission")
					h.captures.stop()
				}
			}
		}
		go h.auth.Run(ctx)
	}
	if *blockSocket != "" {
		h.blocks = &blocks{c: block.Dial(*blockSocket), guests: map[int]bool{}, down: true}
		for _, s := range strings.Split(*blockGuests, ",") {
			if id, err := strconv.Atoi(strings.TrimSpace(s)); err == nil {
				h.blocks.guests[id] = true
			}
		}
		go h.watchBlocks()
		if pve != nil {
			go h.watchRecreated(ctx, time.Minute, pve.Destroyed)
		}
	}
	handler := bodies(newHandler(h))
	srv := &http.Server{Handler: handler, ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 2 * time.Minute, TLSConfig: tlsConfig(cert), ErrorLog: log.New(io.Discard, "", 0)}
	fail := make(chan error, len(addrs)+2)
	err = listenAll(ctx, addrs, 5*time.Second, func(a string) (net.Listener, error) { return net.Listen("tcp", a) }, func(ln net.Listener) {
		if h.auth != nil {
			fail <- srv.ServeTLS(ln, "", "")
		} else {
			fail <- srv.Serve(ln)
		}
	})
	if err != nil {
		log.Fatal(err)
	}
	private := func(path string) net.Listener {
		_ = os.Remove(path)
		old := syscall.Umask(0o177) // 自分と root だけ
		ln, err := net.Listen("unix", path)
		syscall.Umask(old)
		if err != nil {
			log.Fatal(err)
		}
		return ln
	}
	if *localSocket != "" {
		ln := private(*localSocket)
		go func() {
			fail <- (&http.Server{ReadHeaderTimeout: 5 * time.Second, Handler: bodies(h.localHandler())}).Serve(ln)
		}()
	}
	if *rootSocket != "" {
		ln := private(*rootSocket)
		root := auth.Local("root (socket)")
		go func() {
			fail <- (&http.Server{ReadHeaderTimeout: 5 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				handler.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), sessionKey{}, root)))
			})}).Serve(ln)
		}()
	}
	go func() {
		<-ctx.Done()
		_ = srv.Close()
	}()
	log.Printf("listening on %s (login: %v)", *listen, h.auth != nil)
	err = <-fail
	_ = save() // 失敗は、中で記録している
	if err != http.ErrServerClosed {
		log.Fatal(err)
	}
}
