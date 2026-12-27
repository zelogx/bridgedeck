// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

// bridgedeck-web は、画面を配り、collector のデータを WebSocket でブラウザに送る。
// 特権は持たない。試作には認証がないので、待ち受けはループバックだけにする。
package main

import (
	"context"
	"crypto/tls"
	"embed"
	"encoding/json"
	"flag"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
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
	"github.com/zelogx/bridgedeck/internal/exits"
	"github.com/zelogx/bridgedeck/internal/feed"
	"github.com/zelogx/bridgedeck/internal/geo"
	"github.com/zelogx/bridgedeck/internal/guests"
	"github.com/zelogx/bridgedeck/internal/line"
	"github.com/zelogx/bridgedeck/internal/names"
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
	hosts    []string      // 開いてよいホスト名（ループバックのほかに）
	status   []byte
	nics     []byte   // 最後の nics.snapshot
	owners   []byte   // 最後の neighbors.learned
	exits    []byte   // 最後の exits.snapshot
	guests   []byte   // 最後の guests.snapshot
	publics  []byte   // 最後の public_ips.status
	mine     []string // パブリック IP
	lines    *lines   // nil なら、回線の種類は出さない

	names *names.Resolver // nil なら逆引きしない
	fresh []schema.Name   // まだブラウザに送っていない名前

	blocks    *blocks        // nil なら使えない
	captures  *captures      // nil なら使えない
	tally     *tally.Tally   // 外から始まった接続
	tallied   uint64         // 送った時点の Change
	record    *record.Record // 待ち受けポートと、1 時間ごとの通信量・CPU 時間
	nicList   []schema.NIC   // 最後に届いた NIC。collector が止まっている間も覚えておく
	listened  listened
	geo       *geo.DB // nil なら国と運営元は出さない
	geoStatus []byte
	homeAuto  bool // このホストのある国を、パブリック IP から決める
	home      string
	geoCache  map[string]schema.Geo // 調べた IP。後から開いたブラウザに渡す
	geoFresh  []schema.Geo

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
	for _, b := range [][]byte{h.guests, h.exits, h.publics} {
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
	b := envelope("hub.status", schema.HubStatus{Collector: up, Version: version.V})
	h.mu.Lock()
	defer h.mu.Unlock()
	h.status = b
	if !up {
		h.nics, h.owners, h.exits, h.dnsStatus, h.dnsNames = nil, nil, nil, nil, nil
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
	case "icmp.errors": // そのまま渡す
	case "syns.seen": // ブラウザには渡さない
		h.tally.AddSYNs(e.Data.SYNs, h.mine, time.Now())
		return
	case "neighbors.learned":
		h.owners = b
		h.tally.SetOwn(e.Data.Neighbors)
		h.record.SetOwn(e.Data.Neighbors)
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
		c.Close(websocket.StatusTryAgainLater, "too many clients")
		return
	}
	defer h.leave(ch)
	ctx := c.CloseRead(r.Context()) // ブラウザからのデータは受け付けない
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.Done:
			c.Close(4001, "session ended")
			return
		case b, ok := <-ch:
			if !ok {
				c.Close(websocket.StatusTryAgainLater, "slow client")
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
		s, ok := r.Context().Value(sessionKey{}).(*auth.Session) // root だけのソケットでは、先に入っている
		if !ok {
			if h.auth == nil {
				s = local
			} else if s = h.auth.Find(r); s == nil {
				http.Error(w, "please log in", http.StatusUnauthorized)
				return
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
		if s := who(r); !can(s) || h.auth != nil && s.Info().Login && !h.auth.Fresh(s) {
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

// roleChanged は、キャプチャできるかが変わった人の画面に知らせる。
func (h *hub) roleChanged(s *auth.Session) {
	h.mu.Lock()
	defer h.mu.Unlock()
	only := func(x *auth.Session) bool { return x == s }
	h.sendTo(h.sessionStatus(s), only)
	h.sendTo(h.captureStatus(s), only)
	h.sendTo(h.blockStatus(s), only)
}

func newHandler(h *hub) http.Handler {
	files, _ := fs.Sub(static, "static")
	mux := http.NewServeMux()
	mux.HandleFunc("GET /ws", h.view(h.serveWS))
	mux.HandleFunc("GET /api/inbound", h.view(h.listInbound))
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
		mux.HandleFunc("GET /api/audit", h.only(func(s *auth.Session) bool { return s.CanCapture() || s.CanBlock() }, h.auth.Records))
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
	history := flag.Bool("history", true, "keep hourly traffic and CPU time per guest (4 weeks) and listening ports across restarts, in -state")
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
		name, err := os.ReadFile(filepath.Join(dir, "name"))
		if err != nil {
			log.Fatal("host name: ", err)
		}
		pve = p
		h.auth, h.hosts = auth.New(p), strings.Fields(strings.ToLower(string(name)))
	}
	save := func() {}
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
		}
		save = func() {
			h.mu.Lock()
			b, err := h.tally.Encode()
			h.mu.Unlock()
			if err == nil && b != nil {
				err = tally.Write(*stateDir, b)
			}
			if err != nil {
				log.Print("saving the record: ", err)
			}
			if *history {
				h.saveRecord(*stateDir)
			}
		}
		go func() { // 書くのは 1 時間に 1 回と、終わるときだけ
			for range time.Tick(time.Hour) {
				save()
			}
		}()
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
	if pve != nil {
		go h.watchGuests(ctx, pve.Guests, guests.NewCPU(guests.Root), guests.NewHost("/proc"))
		go h.nameBridges(ctx, pve.Bridges, h.collector.Request)
	}

	if h.auth != nil {
		h.auth.OnRole = h.roleChanged
		if h.captures != nil {
			h.auth.Owners = func() []string {
				if o := h.captures.owner(); strings.Contains(o, "@") {
					return []string{o}
				}
				return nil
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
	}
	handler := newHandler(h)
	srv := &http.Server{Handler: handler, ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 2 * time.Minute, TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}, ErrorLog: log.New(io.Discard, "", 0)}
	fail := make(chan error, len(addrs)+1)
	for _, a := range addrs {
		ln, err := net.Listen("tcp", a)
		if err != nil {
			log.Fatal(err)
		}
		go func() {
			if h.auth != nil {
				fail <- srv.ServeTLS(ln, "", "")
			} else {
				fail <- srv.Serve(ln)
			}
		}()
	}
	if *rootSocket != "" {
		_ = os.Remove(*rootSocket)
		old := syscall.Umask(0o177) // 自分と root だけ
		ln, err := net.Listen("unix", *rootSocket)
		syscall.Umask(old)
		if err != nil {
			log.Fatal(err)
		}
		root := auth.Local("root (socket)")
		go func() {
			fail <- (&http.Server{ReadHeaderTimeout: 5 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				handler.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), sessionKey{}, root)))
			})}).Serve(ln)
		}()
	}
	go func() {
		<-ctx.Done()
		srv.Close()
	}()
	log.Printf("listening on %s (login: %v)", *listen, h.auth != nil)
	err = <-fail
	save()
	if err != http.ErrServerClosed {
		log.Fatal(err)
	}
}
