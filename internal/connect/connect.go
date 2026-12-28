// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

// Package connect は、AI のアプリがログインなしで診断を読むための「接続」を管理する。
// 接続ごとに合言葉（トークン）が 1 つある。保存するのはハッシュだけで、合言葉は作ったときに 1 回だけ渡す。
package connect

import (
	"cmp"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	max    = 100                 // 接続の数の上限
	each   = 5                   // 1 人あたり
	idle   = 90 * 24 * time.Hour // 使われなければ無効にする
	prefix = "bdk_"
	file   = "connections.json"
)

// Conn の Used は、最後に使われた時刻。ディスクには 1 日 1 回だけ書く（SSD を削らないため）。
type Conn struct {
	ID      string `json:"id"`
	User    string `json:"user"`
	Created int64  `json:"created"`
	Used    int64  `json:"used"`
	Hash    string `json:"hash,omitempty"` // 画面には出さない
}

type Store struct {
	path string // 空なら、メモリだけ
	now  func() time.Time
	mu   sync.Mutex
	list []Conn
	late bool // 取り消しを、まだディスクに書けていない
}

func Load(dir string) (*Store, error) {
	s := &Store{now: time.Now}
	if dir == "" {
		return s, nil
	}
	s.path = filepath.Join(dir, file)
	b, err := os.ReadFile(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	return s, json.Unmarshal(b, &s.list)
}

func (s *Store) save() error {
	if s.path == "" {
		return nil
	}
	b, err := json.Marshal(s.list)
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

func (s *Store) alive(c Conn) bool {
	return s.now().Sub(time.Unix(cmp.Or(c.Used, c.Created), 0)) < idle
}

// ErrFull は、これ以上作れないこと。
var ErrFull = errors.New("too many connections")

// Create は、合言葉を返す。後からは分からない。
func (s *Store) Create(user string) (Conn, string, error) {
	var id [6]byte
	var secret [32]byte
	_, _ = rand.Read(id[:]) // 失敗すれば、プログラムごと止まる
	_, _ = rand.Read(secret[:])
	token := prefix + hex.EncodeToString(id[:]) + "_" + base64.RawURLEncoding.EncodeToString(secret[:])
	h := sha256.Sum256([]byte(token))
	c := Conn{ID: hex.EncodeToString(id[:]), User: user, Created: s.now().Unix(), Hash: hex.EncodeToString(h[:])}
	s.mu.Lock()
	defer s.mu.Unlock()
	old := s.list
	s.list = slices.DeleteFunc(slices.Clone(s.list), func(c Conn) bool { return !s.alive(c) })
	mine := 0
	for _, c := range s.list {
		if c.User == user {
			mine++
		}
	}
	if len(s.list) >= max || mine >= each {
		s.list = old
		return Conn{}, "", ErrFull
	}
	s.list = append(s.list, c)
	if err := s.save(); err != nil {
		s.list = old
		return Conn{}, "", err
	}
	c.Hash = ""
	return c, token, nil
}

// Find は、合言葉の持ち主を返し、使われた時刻を覚える。
func (s *Store) Find(token string) (Conn, bool) {
	id, _, ok := strings.Cut(strings.TrimPrefix(token, prefix), "_")
	if !ok || len(token) > 100 {
		return Conn{}, false
	}
	h := sha256.Sum256([]byte(token))
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.list {
		c := &s.list[i]
		if c.ID != id || !s.alive(*c) || subtle.ConstantTimeCompare([]byte(c.Hash), []byte(hex.EncodeToString(h[:]))) != 1 {
			continue
		}
		day := c.Used / 86400
		c.Used = s.now().Unix()
		if c.Used/86400 != day {
			_ = s.save() // 書けなくても使える。次の日にまた書く
		}
		out := *c
		out.Hash = ""
		return out, true
	}
	return Conn{}, false
}

// List は、いま使えるものを、新しい順に返す。
func (s *Store) List() []Conn {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []Conn{}
	for _, c := range slices.Backward(s.list) {
		if s.alive(c) {
			c.Hash = ""
			out = append(out, c)
		}
	}
	return out
}

// Remove は、match に合うものを消し、消したものを返す。消した時点で、もう使えない。
func (s *Store) Remove(match func(Conn) bool) (gone []Conn, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var keep []Conn
	for _, c := range s.list {
		if match(c) {
			c.Hash = ""
			gone = append(gone, c)
		} else {
			keep = append(keep, c)
		}
	}
	if len(gone) == 0 {
		return nil, nil
	}
	s.list = keep
	err = s.save()
	s.late = err != nil
	return gone, err
}

// Retry は、書けていない取り消しをもう一度書く。書かないまま再起動すると、取り消したものが戻ってしまう。
func (s *Store) Retry() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.late {
		return nil
	}
	err := s.save()
	s.late = err != nil
	return err
}
