// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

// Package events は、見つけたこと（ZeroWindow、つながらない、スキャンの道具など）を、時刻の順に残す。
// 同じことが続く間は 1 行にまとめて数える。メモリで持ち、Encode した中身を 1 時間に 1 回だけ書く（SSD を削らないため）。
package events

import (
	"bytes"
	"cmp"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/zelogx/bridgedeck/internal/files"
	"github.com/zelogx/bridgedeck/internal/schema"
)

const (
	version  = 1
	perGroup = 500                 // 種類のまとまりごとに残す数。スキャンが多くても、ほかを押し出さない
	keep     = 30 * 24 * time.Hour // 残す長さ
	maxFile  = 16 << 20
	fileName = "events.json.gz"
)

// 種類
const (
	ZeroWindow = "zero_window"
	Failed     = "failed"    // つながらない
	Refused    = "refused"   // RST で断られた
	Recovered  = "recovered" // つながるようになった
	Gateway    = "gateway"   // ゲートウェイが ARP に答えない
	PortScan   = "port_scan"
	// ほかに、道具の名前（masscan・zmap・mirai）がそのまま種類になる
)

type rule struct {
	group string
	quiet int64 // 最後に見てからこれだけ（秒）空いたら、次は新しい行にする
	span  int64 // 1 行にまとめる長さの上限（秒）
}

func ruleOf(kind string) rule {
	switch kind {
	case ZeroWindow:
		return rule{"window", 600, 3600}
	case Failed, Refused, Recovered, Gateway:
		return rule{"connect", 600, 3600}
	case PortScan: // 間隔を空けて来るものが多い
		return rule{"scan", 86400, 86400}
	}
	return rule{"tool", 3600, 86400}
}

type state struct {
	Version int             `json:"version"`
	ID      uint64          `json:"id"` // 最後に使った番号
	List    []*schema.Event `json:"list"`
}

// Journal は、呼ぶ側で排他する。
type Journal struct {
	st    state
	open  map[string]*schema.Event // まとめる相手
	fresh map[uint64]*schema.Event // まだ画面に送っていないもの
	dirty bool
}

func New() *Journal {
	return &Journal{st: state{Version: version}, open: map[string]*schema.Event{}, fresh: map[uint64]*schema.Event{}}
}

func key(e *schema.Event) string {
	return fmt.Sprint(e.Kind, "|", e.VMID, "|", e.NIC, "|", e.Src, "|", e.Dst, "|", e.Port)
}

// Add は、1 つ記録する。e の Count は今回の数（0 なら 1）。同じことが続いていれば、前の行に足す。
func (j *Journal) Add(e schema.Event, now time.Time) {
	at, r := now.Unix(), ruleOf(e.Kind)
	e.Count = max(1, e.Count)
	k := key(&e)
	if e.Kind != ZeroWindow && e.Kind != Failed && e.Kind != Refused && e.Kind != Recovered && e.Kind != Gateway { // スキャンは、ポートが変わっても同じ行
		k = fmt.Sprint(e.Kind, "|", e.VMID, "|", e.Src, "|", e.Dst)
	}
	if o := j.open[k]; o != nil && at-o.Last <= r.quiet && at-o.First <= r.span {
		o.Last, o.Count = at, o.Count+e.Count
		o.Ports = max(o.Ports, e.Ports)
		if e.Why != "" {
			o.Why, o.At = e.Why, e.At
		}
		j.fresh[o.ID], j.dirty = o, true
		return
	}
	j.st.ID++
	n := e
	n.ID, n.First, n.Last = j.st.ID, at, at
	j.st.List = append(j.st.List, &n)
	j.open[k], j.fresh[n.ID], j.dirty = &n, &n, true
	j.trim(r.group, at)
}

func (j *Journal) trim(group string, at int64) {
	over := -perGroup
	for _, e := range j.st.List {
		if ruleOf(e.Kind).group == group {
			over++
		}
	}
	old := at - int64(keep/time.Second)
	j.st.List = slices.DeleteFunc(j.st.List, func(e *schema.Event) bool {
		if e.Last < old {
			return true
		}
		if over > 0 && ruleOf(e.Kind).group == group {
			over--
			return true
		}
		return false
	})
	if len(j.open) > 4*perGroup { // 消えた行を指すものを片付ける
		live := map[uint64]bool{}
		for _, e := range j.st.List {
			live[e.ID] = true
		}
		for k, e := range j.open {
			if !live[e.ID] || at-e.Last > ruleOf(e.Kind).quiet {
				delete(j.open, k)
			}
		}
	}
}

// All は、残っているもの全部（古い順）。
func (j *Journal) All() []schema.Event {
	out := make([]schema.Event, 0, len(j.st.List))
	for _, e := range j.st.List {
		out = append(out, *e)
	}
	return out
}

// Fresh は、前に呼んだときから増えたか変わったもの（古い順）。
func (j *Journal) Fresh() []schema.Event {
	if len(j.fresh) == 0 {
		return nil
	}
	out := make([]schema.Event, 0, len(j.fresh))
	for _, e := range j.fresh {
		out = append(out, *e)
	}
	slices.SortFunc(out, func(a, b schema.Event) int { return cmp.Compare(a.ID, b.ID) })
	clear(j.fresh)
	return out
}

// Unsaved は、Encode したものを書けなかったときに呼ぶ。次の Encode で、もう一度作る。
func (j *Journal) Unsaved() { j.dirty = true }

// Encode は、保存する中身を作る。前回から変わっていなければ nil を返す。
func (j *Journal) Encode() ([]byte, error) {
	if !j.dirty {
		return nil, nil
	}
	b, err := json.Marshal(j.st)
	if err != nil {
		return nil, err
	}
	var z bytes.Buffer
	w := gzip.NewWriter(&z)
	if _, err := w.Write(b); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	j.dirty = false
	return z.Bytes(), nil
}

// Write は、途中で止まっても前の分が残るように、別名で書いてから置き換える。
func Write(dir string, b []byte) error {
	f, err := os.CreateTemp(dir, ".events-*") // 0600 で作られる
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(b)
	if err = errors.Join(err, f.Sync(), f.Close()); err != nil {
		return err
	}
	return os.Rename(f.Name(), filepath.Join(dir, fileName))
}

// Load は、前回の続きから始める。壊れていれば、名前を変えて残し、新しく始める（err も返す）。
func Load(dir string, now time.Time) (*Journal, error) {
	j, path := New(), filepath.Join(dir, fileName)
	b, err := files.Read(dir, fileName)
	if errors.Is(err, fs.ErrNotExist) {
		return j, nil
	}
	if err != nil {
		return j, err
	}
	st, err := decode(b)
	if err != nil {
		return j, errors.Join(fmt.Errorf("cannot read %s, starting over: %w", path, err), os.Rename(path, path+".bad"))
	}
	j.st = st
	j.trim("", now.Unix())
	return j, nil
}

func decode(b []byte) (st state, err error) {
	z, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		return st, err
	}
	if b, err = io.ReadAll(io.LimitReader(z, maxFile)); err != nil {
		return st, err
	}
	if err = json.Unmarshal(b, &st); err != nil {
		return st, err
	}
	if st.Version != version {
		return st, fmt.Errorf("cannot read version %d", st.Version)
	}
	st.List = slices.DeleteFunc(st.List, func(e *schema.Event) bool { return e == nil })
	for _, e := range st.List {
		st.ID = max(st.ID, e.ID)
	}
	return st, nil
}
