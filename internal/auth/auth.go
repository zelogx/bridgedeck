// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	cookieName  = "__Host-bridgedeck"
	idleLimit   = time.Hour
	totalLimit  = 12 * time.Hour
	recheck     = 30 * time.Second
	staleAct    = 90 * time.Second // 権限をこれより長く確かめられなければ、操作を止める
	staleView   = 5 * time.Minute  // これより長ければ、見るのも止める
	maxSessions = 256
	window      = 10 * time.Minute // 失敗を数える時間
	maxPerIP    = 10
	maxPerUser  = 20
	keepAudit   = 200
)

type backend interface {
	login(ctx context.Context, user, password, code string) (string, error)
	rights(ctx context.Context, user string) (Rights, error)
	realms(ctx context.Context) ([]Realm, error)
}

// Session は、ログイン中の 1 つのブラウザ。
type Session struct {
	User string
	IP   string
	Done chan struct{} // 終わったら閉じる

	capture, block   atomic.Bool
	created          time.Time
	touched, checked time.Time   // Manager.mu で守る
	stay             atomic.Bool // 出しっぱなしの画面。時間で切れない代わりに、見ることしかできない
}

func (s *Session) CanCapture() bool { return s.capture.Load() }
func (s *Session) CanBlock() bool   { return s.block.Load() }

// Local は、ログインなしで使う場合（ループバックか、root だけが触れるソケット）の利用者。
func Local(name string) *Session {
	s := &Session{User: name, IP: "-", Done: make(chan struct{})}
	s.capture.Store(true)
	s.block.Store(true)
	return s
}

type Manager struct {
	pve     backend
	now     func() time.Time
	OnRole  func(*Session)      // キャプチャできるかが変わった
	OnLost  func(user string)   // グループから外れた・見られなくなった
	OnGone  func(user string)   // 見られなくなった（消された・無効になったも含む）
	Owners  func() []string     // セッションがなくても権限を見続ける人（キャプチャを動かしている人）
	Open    func(*Session) bool // いま画面を開いているか。出しっぱなしの画面のため
	busy    chan struct{}       // PVE に同時に確かめる数
	mu      sync.Mutex
	byToken map[[32]byte]*Session
	fails   map[string][]time.Time
	log     []Record
	seen    map[string]time.Time // 見る権限を、最後に確かめられた時刻
}

func New(p backend) *Manager {
	return &Manager{pve: p, now: time.Now, OnRole: func(*Session) {}, OnLost: func(string) {}, OnGone: func(string) {}, Owners: func() []string { return nil }, Open: func(*Session) bool { return false }, busy: make(chan struct{}, 4), byToken: map[[32]byte]*Session{}, fails: map[string][]time.Time{}, seen: map[string]time.Time{}}
}

// SetClock は、試験で時刻を進めるため。動かし始める前に呼ぶ。
func (m *Manager) SetClock(now func() time.Time) { m.now = now }

// Record は、操作の記録。正本は journal で、ここにあるのは画面で見るための直近の分。
type Record struct {
	At     int64  `json:"at"`
	User   string `json:"user"`
	IP     string `json:"ip"`
	Op     string `json:"op"`
	Target string `json:"target"`
}

func clip(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n]) + "…"
	}
	return s
}

// Audit は、操作を journal と、直近の記録に残す。利用者が決めた文字列は %q で無害化する。
func (m *Manager) Audit(user, ip, op, target string) {
	user, target = clip(user, 80), clip(target, 300)
	log.Printf("audit user=%q ip=%s op=%q target=%q", user, ip, op, target)
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.log = append(m.log, Record{m.now().Unix(), user, ip, op, target}); len(m.log) > keepAudit {
		m.log = m.log[len(m.log)-keepAudit:]
	}
}

func clientIP(r *http.Request) string {
	h, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return "-"
	}
	return h
}

// allow は、失敗が多すぎないかを確かめ、先に 1 回分を数える（同時に試されても超えないように）。
func (m *Manager) allow(ip, user string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	recent := func(k string) []time.Time {
		l := m.fails[k]
		for len(l) > 0 && now.Sub(l[0]) > window {
			l = l[1:]
		}
		if len(l) == 0 {
			delete(m.fails, k)
		} else {
			m.fails[k] = l
		}
		return l
	}
	if len(m.fails) > 10000 {
		for k := range m.fails {
			recent(k)
		}
		if len(m.fails) > 10000 {
			return false
		}
	}
	a, b := recent("ip "+ip), recent("user "+user)
	if len(a) >= maxPerIP || len(b) >= maxPerUser {
		return false
	}
	m.fails["ip "+ip], m.fails["user "+user] = append(a, now), append(b, now)
	return true
}

func (m *Manager) forgive(ip, user string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, k := range []string{"ip " + ip, "user " + user} {
		if l := m.fails[k]; len(l) > 1 {
			m.fails[k] = l[:len(l)-1]
		} else {
			delete(m.fails, k)
		}
	}
}

func answer(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

type failure struct {
	Error    string `json:"error"`
	NeedCode bool   `json:"need_code,omitempty"`
}

// Login は、POST /api/login。
func (m *Manager) Login(w http.ResponseWriter, r *http.Request) {
	var q struct{ Username, Realm, Password, Code string }
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	d.DisallowUnknownFields()
	if d.Decode(&q) != nil || q.Username == "" || q.Password == "" || q.Realm == "" || len(q.Username) > 64 || len(q.Realm) > 32 || strings.ContainsAny(q.Realm, "@!/") {
		answer(w, http.StatusBadRequest, failure{Error: "please check your input"})
		return
	}
	user, ip := q.Username+"@"+q.Realm, clientIP(r)
	if !m.allow(ip, user) {
		m.Audit(user, ip, "login refused", "too many failures")
		answer(w, http.StatusTooManyRequests, failure{Error: "too many failed logins. Please wait about 10 minutes"})
		return
	}
	select {
	case m.busy <- struct{}{}:
		defer func() { <-m.busy }()
	case <-r.Context().Done():
		return
	}
	id, err := m.pve.login(r.Context(), user, q.Password, strings.TrimSpace(q.Code))
	switch {
	case errors.Is(err, errNeedCode): // パスワードは合っている。コードの失敗は、次の 1 回で数える
		m.forgive(ip, user)
		answer(w, http.StatusUnauthorized, failure{Error: "enter your two-factor code", NeedCode: true})
		return
	case errors.Is(err, errDenied):
		m.Audit(user, ip, "login failed", "")
		answer(w, http.StatusUnauthorized, failure{Error: "login failed. Check the user name, password and code"})
		return
	case err != nil:
		m.forgive(ip, user)
		m.Audit(user, ip, "login failed", err.Error())
		answer(w, http.StatusServiceUnavailable, failure{Error: told(err, "could not verify with PVE. Check that PVE is running")})
		return
	}
	m.forgive(ip, user)
	can, err := m.pve.rights(r.Context(), id)
	if err != nil {
		m.Audit(id, ip, "login failed", err.Error())
		answer(w, http.StatusServiceUnavailable, failure{Error: told(err, "could not check permissions with PVE")})
		return
	}
	if can.Outside {
		m.Audit(id, ip, "login failed", "not in the group bridgedeck-view")
		answer(w, http.StatusForbidden, failure{Error: "this account is not allowed to use Bridgedeck. Ask your PVE administrator to add it to the group bridgedeck-view"})
		return
	}
	if !can.View {
		m.Audit(id, ip, "login failed", "no permission to view")
		answer(w, http.StatusForbidden, failure{Error: "this account may not view all VMs. Ask your PVE administrator for PVEAuditor on /"})
		return
	}
	raw := make([]byte, 32)
	_, _ = rand.Read(raw)
	now := m.now()
	s := &Session{User: id, IP: ip, Done: make(chan struct{}), created: now, touched: now, checked: now}
	s.capture.Store(can.Capture)
	s.block.Store(can.Block)
	m.mu.Lock()
	full := len(m.byToken) >= maxSessions
	if !full {
		m.byToken[sha256.Sum256(raw)] = s
		m.seen[id] = now
	}
	m.mu.Unlock()
	if full {
		answer(w, http.StatusServiceUnavailable, failure{Error: "too many people are logged in"})
		return
	}
	http.SetCookie(w, cookie(base64.RawURLEncoding.EncodeToString(raw), 0))
	m.Audit(id, ip, "login", "")
	answer(w, http.StatusOK, s.info())
	// Cookie は、同じブラウザのタブで共通。前の人のセッションを残すと、ほかのタブが前の人の名前のまま動き続ける。
	// 先に新しい Cookie を届けてから終わらせる。ほかのタブは、すぐにつなぎ直して新しい人になる
	if k, ok := key(r); ok {
		_ = http.NewResponseController(w).Flush()
		m.end(func(x [32]byte, _ *Session) string {
			if x == k {
				return "another login in the same browser"
			}
			return ""
		})
	}
}

func cookie(v string, age int) *http.Cookie {
	return &http.Cookie{Name: cookieName, Value: v, Path: "/", MaxAge: age, HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode}
}

type Info struct {
	User    string `json:"user"`
	Capture bool   `json:"capture"`
	Block   bool   `json:"block"`
	Login   bool   `json:"login"`          // ログインして使っている（ログアウトできる）
	Stay    bool   `json:"stay,omitempty"` // 出しっぱなしの画面
}

func (s *Session) info() Info {
	return Info{s.User, s.CanCapture(), s.CanBlock(), !s.created.IsZero(), s.Staying()}
}
func (s *Session) Info() Info { return s.info() }

func key(r *http.Request) ([32]byte, bool) {
	c, err := r.Cookie(cookieName)
	if err != nil {
		return [32]byte{}, false
	}
	b, err := base64.RawURLEncoding.DecodeString(c.Value)
	return sha256.Sum256(b), err == nil && len(b) == 32
}

// Find は、要求の Cookie からセッションを探す。期限切れなら nil。
func (m *Manager) Find(r *http.Request) *Session {
	k, ok := key(r)
	if !ok {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	s := m.byToken[k]
	if s == nil || m.expired(s) != "" {
		return nil
	}
	return s
}

// Fresh は、権限を最近確かめられているか。いなければ、操作は断る。
func (m *Manager) Fresh(s *Session) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.now().Sub(s.checked) <= staleAct
}

// Touch は、人が操作したことを覚える（操作がない時間の制限のため）。
func (m *Manager) Touch(s *Session) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s.touched = m.now()
}

// m.mu を持って呼ぶ
func (m *Manager) expired(s *Session) string {
	switch now := m.now(); {
	case now.Sub(s.checked) > staleView:
		return "cannot verify permissions"
	case s.stay.Load():
		if now.Sub(s.touched) > totalLimit { // 閉じた画面の分が、たまり続けないように
			return "the page kept open was closed 12 hours ago"
		}
		return ""
	case now.Sub(s.created) > totalLimit:
		return "12 hours passed"
	case now.Sub(s.touched) > idleLimit:
		return "idle for 1 hour"
	}
	return ""
}

// Stay は、この画面を出しっぱなしにする。時間で切れなくなり、見ることしかできなくなる。
// 前にだれがいるか分からない画面になるので、元には戻せない（ログインし直す）。権限を減らすだけなので、だれでも選べる。
func (m *Manager) Stay(s *Session) {
	m.mu.Lock() // Check が権限を書き直すのと、重ならないように
	s.stay.Store(true)
	s.capture.Store(false)
	s.block.Store(false)
	m.mu.Unlock()
	m.Audit(s.User, s.IP, "keeps this page open (view only)", "")
	m.OnRole(s)
}

func (s *Session) Staying() bool { return s.stay.Load() }

func (m *Manager) end(match func([32]byte, *Session) string) {
	type gone struct {
		s   *Session
		why string
	}
	var l []gone
	m.mu.Lock()
	for k, s := range m.byToken {
		if why := match(k, s); why != "" {
			delete(m.byToken, k)
			s.capture.Store(false)
			s.block.Store(false)
			close(s.Done)
			l = append(l, gone{s, why})
		}
	}
	m.mu.Unlock()
	for _, g := range l {
		m.Audit(g.s.User, g.s.IP, "logout", g.why)
	}
}

// Logout は、POST /api/logout。
func (m *Manager) Logout(w http.ResponseWriter, r *http.Request) {
	if k, ok := key(r); ok {
		m.end(func(x [32]byte, _ *Session) string {
			if x == k {
				return "by the user"
			}
			return ""
		})
	}
	http.SetCookie(w, cookie("", -1))
	w.WriteHeader(http.StatusNoContent)
}

// Realms は、GET /api/realms。ログイン画面で選ぶため、ログイン前でも返す（PVE のログイン画面と同じ）。
func (m *Manager) Realms(w http.ResponseWriter, r *http.Request) {
	l, err := m.pve.realms(r.Context())
	if err != nil {
		answer(w, http.StatusServiceUnavailable, failure{Error: told(err, string(errReach))})
		return
	}
	answer(w, http.StatusOK, l)
}

// Records は、直近の記録を新しい順に返す。
func (m *Manager) Records(w http.ResponseWriter, _ *http.Request) {
	m.mu.Lock()
	l := make([]Record, 0, len(m.log))
	for i := len(m.log) - 1; i >= 0; i-- {
		l = append(l, m.log[i])
	}
	m.mu.Unlock()
	answer(w, http.StatusOK, l)
}

func (r Rights) text() string {
	switch {
	case r.Capture && r.Block:
		return "can capture and block"
	case r.Capture:
		return "can capture"
	case r.Block:
		return "can block"
	}
	return "view only"
}

// IPs は、ログイン中の人の IP。
func (m *Manager) IPs() (l []string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, s := range m.byToken {
		l = append(l, s.IP)
	}
	return l
}

// Confirmed は、user の見る権限を、最近確かめられているか。ログインしていない人（AI の接続を作った人）にも、画面と同じ期限を当てる。
// まだ一度も確かめていなければ、通さない（起動し直した直後に、PVE も答えないときなど）。
func (m *Manager) Confirmed(user string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	at, ok := m.seen[user]
	return ok && m.now().Sub(at) <= staleView
}

// Run は、期限と権限を確かめ直し続ける。
func (m *Manager) Run(ctx context.Context) {
	t := time.NewTicker(recheck)
	defer t.Stop()
	m.Check(ctx) // 起動したらすぐに。AI の接続は、これが済むまで使えない
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			m.Check(ctx)
		}
	}
}

// Check は、期限と、ログイン中の全員の権限を 1 回確かめる。
func (m *Manager) Check(ctx context.Context) {
	var stay []*Session
	m.mu.Lock()
	for _, s := range m.byToken {
		if s.stay.Load() {
			stay = append(stay, s)
		}
	}
	m.mu.Unlock()
	for _, s := range stay {
		if m.Open(s) {
			m.Touch(s)
		}
	}
	m.end(func(_ [32]byte, s *Session) string { return m.expired(s) })
	users := map[string]bool{}
	for _, u := range m.Owners() {
		users[u] = true
	}
	m.mu.Lock()
	for _, s := range m.byToken {
		users[s.User] = true
	}
	for u := range m.seen {
		if !users[u] {
			delete(m.seen, u)
		}
	}
	m.mu.Unlock()
	for u := range users {
		at := m.now()
		can, err := m.pve.rights(ctx, u)
		if err != nil {
			log.Print("rechecking permissions: ", err)
			continue
		}
		if !can.View {
			m.end(func(_ [32]byte, s *Session) string {
				if s.User == u {
					return "lost permission to view"
				}
				return ""
			})
			m.OnGone(u)
			m.OnLost(u)
			continue
		}
		var changed []*Session
		m.mu.Lock()
		m.seen[u] = at
		for _, s := range m.byToken {
			if s.User == u {
				s.checked = at
				if s.stay.Load() { // PVE での権限に関係なく、見るだけのまま
					continue
				}
				if a, b := s.capture.Swap(can.Capture), s.block.Swap(can.Block); a != can.Capture || b != can.Block {
					changed = append(changed, s)
				}
			}
		}
		m.mu.Unlock()
		for _, s := range changed {
			m.Audit(u, s.IP, "permissions changed", can.text())
			m.OnRole(s)
		}
		if !can.Capture {
			m.OnLost(u)
		}
	}
}
