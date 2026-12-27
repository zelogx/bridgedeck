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
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/zelogx/bridgedeck/internal/schema"
)

const (
	captureGroup = "bridgedeck-capture"
	blockGroup   = "bridgedeck-block"
)

// Rights は、その人が今できること。
type Rights struct{ View, Capture, Block bool }

var (
	errDenied   = errors.New("login rejected")
	errNeedCode = errors.New("two-factor code required")
)

// PVE は、同じホストの PVE API への問い合わせ。
type PVE struct {
	base, token string
	c           http.Client
}

// NewPVE は、dir の ca.pem と token を使う。
func NewPVE(base, dir string) (*PVE, error) {
	ca, err := os.ReadFile(filepath.Join(dir, "ca.pem"))
	if err != nil {
		return nil, err
	}
	tok, err := os.ReadFile(filepath.Join(dir, "token"))
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		return nil, errors.New("cannot read ca.pem")
	}
	return &PVE{base: base, token: strings.TrimSpace(string(tok)), c: http.Client{
		Timeout:       15 * time.Second,
		Transport:     &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

// do は、返事の data を v に入れる。エラーには、送った中身を含めない。
func (p *PVE) do(ctx context.Context, method, path string, form url.Values, v any) (int, error) {
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	r, err := http.NewRequestWithContext(ctx, method, p.base+"/api2/json"+path, body)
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
		return 0, errors.New("cannot reach the PVE API")
	}
	defer w.Body.Close()
	if w.StatusCode != http.StatusOK {
		return w.StatusCode, errors.New("PVE API: " + http.StatusText(w.StatusCode))
	}
	return w.StatusCode, json.NewDecoder(io.LimitReader(w.Body, 4<<20)).Decode(&struct{ Data any }{v})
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
	return Rights{true, slices.Contains(u.Groups, captureGroup), slices.Contains(u.Groups, blockGroup)}, nil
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

// Bridges は、VM・CT の設定にある、NIC の番号 → つなぎ先のブリッジ。kind は tap か veth。
func (p *PVE) Bridges(ctx context.Context, node, kind string, vmid int) (map[string]string, error) {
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
		m := netKey.FindStringSubmatch(k)
		s, ok := v.(string)
		if m == nil || !ok {
			continue
		}
		for _, f := range strings.Split(s, ",") {
			if b, ok := strings.CutPrefix(f, "bridge="); ok {
				out[m[1]] = b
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
	return l, err
}
