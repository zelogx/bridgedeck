// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

package block

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"

	"github.com/zelogx/bridgedeck/internal/files"
	"github.com/zelogx/bridgedeck/internal/nic"
	"github.com/zelogx/bridgedeck/internal/num"
)

//go:embed block.bpf.o
var object []byte

// bpf/block.bpf.c の構造体と同じ並び
type rawKey struct {
	Bits, Scope uint32
	IP          [4]byte
}
type rawRule struct {
	Hits, Until uint64
	RST, Pad    uint32
}

// Engine は、規則を eBPF の表に入れ、ゲストの NIC に取り付ける。
type Engine struct {
	mu    sync.Mutex
	coll  *ebpf.Collection
	links map[int]*attached
	rules map[ID]Rule
	path  string // 規則を残すファイル
	late  bool   // 外したことを、まだファイルに書けていない
	now   func() time.Time
}

type rawNIC struct{ VMID, MACs uint32 }
type rawMAC struct {
	Ifindex uint32
	MAC     [6]byte
	Pad     [2]byte
}

type attached struct {
	name string
	vmid int
	macs map[[6]byte]bool
	l    link.Link
	next time.Time     // 次に MAC を見直す時刻
	wait time.Duration // 見直しの間隔
}

// MAC の見直しは、新しいものが見つからない間、だんだん間を空ける
const learnMin, learnMax = 10 * time.Second, time.Minute

func program() (*ebpf.Collection, error) {
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(object))
	if err != nil {
		return nil, err
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		return nil, fmt.Errorf("loading eBPF: %w", err)
	}
	return coll, nil
}

// Check は、eBPF を読み込めるかだけを確かめる（取り付けない）。検査にかかった命令の数を返す。
func Check() (n uint32, err error) {
	coll, err := program()
	if err != nil {
		return 0, err
	}
	defer coll.Close()
	for _, p := range coll.Programs {
		if i, err := p.Info(); err == nil {
			n, _ = i.VerifiedInstructions()
		}
	}
	return n, nil
}

func New(dir string) (*Engine, error) {
	coll, err := program()
	if err != nil {
		return nil, err
	}
	e := &Engine{coll: coll, links: map[int]*attached{}, rules: map[ID]Rule{}, path: filepath.Join(dir, "rules.json"), now: time.Now}
	old, err := load(e.path)
	if err != nil {
		log.Print("cannot read the saved rules, starting with nothing blocked: ", err)
	}
	for _, r := range old {
		if r.Check(e.now()) != nil { // 期限切れも、ここで落ちる
			continue
		}
		if err := e.put(r); err != nil {
			log.Print("saved rule: ", err)
		}
	}
	log.Printf("restored %d rules", len(e.rules))
	return e, nil
}

func load(path string) (l []Rule, err error) {
	b, err := files.Read(filepath.Dir(path), filepath.Base(path))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return l, json.Unmarshal(b, &l)
}

// e.mu を持って呼ぶ
func (e *Engine) save() error {
	b, err := json.Marshal(e.list())
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(e.path), ".rules-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(b)
	if err = errors.Join(err, f.Sync(), f.Close()); err != nil {
		return err
	}
	return os.Rename(f.Name(), e.path)
}

func keyOf(id ID) (k rawKey, err error) {
	p, err := netip.ParsePrefix(id.Net)
	if err != nil {
		return k, err
	}
	return rawKey{Bits: 32 + num.U32(p.Bits()), Scope: num.U32(id.VMID), IP: p.Addr().As4()}, nil
}

func (e *Engine) put(r Rule) error {
	k, err := keyOf(r.ID())
	if err != nil {
		return err
	}
	v := rawRule{Hits: r.Hits}
	if r.RST {
		v.RST = 1
	}
	if r.Until != 0 {
		var ts unix.Timespec
		if err := unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts); err != nil {
			return err
		}
		v.Until = max(num.U64(ts.Nano()+int64(time.Unix(r.Until, 0).Sub(e.now()))), 1) // 0 は「期限なし」の意味なので、過ぎていても 0 にしない
	}
	if err := e.coll.Maps["bk_deny"].Put(k, v); err != nil {
		return err
	}
	e.rules[r.ID()] = r
	return nil
}

// Add は、規則を足す。同じ範囲と対象のものがあれば、回数を引き継いで置き換える。
func (e *Engine) Add(r Rule) error {
	now := e.now()
	if err := r.Check(now); err != nil {
		return err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	old, ok := e.rules[r.ID()]
	if !ok && len(e.rules) >= MaxRules {
		return errors.New("too many rules")
	}
	r.Since, r.Hits = now.Unix(), 0
	if ok {
		r.Since, r.Hits = old.Since, e.hits(old)
	}
	if err := e.put(r); err != nil {
		return err
	}
	if err := e.save(); err != nil { // 残せないなら、止めるのもやめる。「失敗」と答えたのに止まっている、を作らない
		if ok {
			old.Hits = r.Hits
			return errors.Join(errors.New("cannot save the rule, so nothing was changed"), err, e.put(old))
		}
		return errors.Join(errors.New("cannot save the rule, so nothing was blocked"), err, e.drop(r.ID()))
	}
	e.late = false
	return nil
}

// drop は、規則を 1 つ、eBPF の表から外す。e.mu を持って呼ぶ
func (e *Engine) drop(id ID) error {
	k, err := keyOf(id)
	if err == nil {
		err = e.coll.Maps["bk_deny"].Delete(k)
	}
	if err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
		return err
	}
	delete(e.rules, id)
	return nil
}

// Remove は、match に合うものを外し、外したものを返す。
func (e *Engine) Remove(match func(Rule) bool) ([]Rule, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	var out []Rule
	for id, r := range e.rules {
		if !match(r) {
			continue
		}
		r.Hits = e.hits(r)
		if err := e.drop(id); err != nil {
			return out, err
		}
		out = append(out, r)
	}
	if len(out) == 0 {
		return nil, nil
	}
	err := e.save()
	e.late = err != nil
	if err != nil {
		err = errors.Join(errors.New("removed, but cannot save; will try again"), err)
	}
	return out, err
}

// Retry は、書けていなかった分をもう一度書く。書かないまま起動し直すと、外した規則が戻ってしまう。
func (e *Engine) Retry() {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.late {
		e.late = e.save() != nil
	}
}

func (e *Engine) hits(r Rule) uint64 {
	var v rawRule
	if k, err := keyOf(r.ID()); err != nil || e.coll.Maps["bk_deny"].Lookup(k, &v) != nil {
		return r.Hits
	}
	return v.Hits
}

func (e *Engine) list() []Rule {
	out := make([]Rule, 0, len(e.rules))
	for _, r := range e.rules {
		r.Hits = e.hits(r)
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		return a.Since > b.Since || a.Since == b.Since && (a.Net < b.Net || a.Net == b.Net && a.VMID < b.VMID)
	})
	return out
}

func (e *Engine) List() []Rule {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.list()
}

// Sync は、取り付け先を want に合わせる。
func (e *Engine) Sync(want []nic.NIC) {
	e.mu.Lock()
	defer e.mu.Unlock()
	nics := e.coll.Maps["bk_nics"]
	for i, a := range e.links {
		if !slices.ContainsFunc(want, func(n nic.NIC) bool { return n.Index == i && n.Name == a.name }) {
			_ = a.l.Close()
			_ = nics.Delete(num.U32(i))
			delete(e.links, i)
			log.Printf("detach %s", a.name)
		}
	}
	for _, n := range want {
		if _, ok := e.links[n.Index]; ok {
			continue
		}
		if err := nics.Put(num.U32(n.Index), rawNIC{VMID: num.U32(n.VMID)}); err != nil {
			log.Printf("attach %s: NG %v", n.Name, err)
			continue
		}
		// 観測が数えた後で止めるため、最後に付ける
		l, err := link.AttachTCX(link.TCXOptions{Interface: n.Index, Program: e.coll.Programs["bk_eg"], Attach: ebpf.AttachTCXEgress, Anchor: link.Tail()})
		if err != nil {
			log.Printf("attach %s: NG %v", n.Name, err)
			continue
		}
		e.links[n.Index] = &attached{name: n.Name, vmid: n.VMID, macs: map[[6]byte]bool{}, l: l}
		e.learn(n.Index)
		log.Printf("attach %s: OK", n.Name)
	}
}

// learn は、ブリッジが覚えた MAC を足す。一度覚えたものは、ブリッジが忘れても、NIC がある間は残す
// （ゲストが黙っていると、ブリッジは 5 分ほどで忘れて、ばらまき始めるため）。e.mu を持って呼ぶ
func (e *Engine) learn(i int) {
	a := e.links[i]
	macs, err := nic.LearnedMACs(i)
	if err != nil {
		a.again(false, e.now())
		return
	}
	n := len(a.macs)
	for _, m := range macs {
		if !a.macs[m] && len(a.macs) < 64 && e.coll.Maps["bk_macs"].Put(rawMAC{Ifindex: num.U32(i), MAC: m}, uint8(1)) == nil {
			a.macs[m] = true
		}
	}
	a.again(len(a.macs) != n, e.now())
	if len(a.macs) != n {
		_ = e.coll.Maps["bk_nics"].Put(num.U32(i), rawNIC{num.U32(a.vmid), num.U32(len(a.macs))})
	}
}

// again は、次に見直す時刻を決める。
func (a *attached) again(found bool, now time.Time) {
	a.wait = min(max(2*a.wait, learnMin), learnMax)
	if found {
		a.wait = learnMin
	}
	a.next = now.Add(a.wait)
}

// Learn は、取り付け中の NIC のうち、時刻が来たもので、ゲストの MAC を見直す。
func (e *Engine) Learn() {
	e.mu.Lock()
	defer e.mu.Unlock()
	for i, a := range e.links {
		if !e.now().Before(a.next) {
			e.learn(i)
		}
	}
}

// Close は、すべて外す（通す側に倒れる）。規則はファイルに残る。
func (e *Engine) Close() {
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := e.save(); err != nil {
		log.Print("saving rules: ", err)
	}
	for _, a := range e.links {
		_ = a.l.Close()
	}
	e.coll.Close()
}
