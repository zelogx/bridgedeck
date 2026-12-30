// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

// Package record は、ゲストごとの待ち受けポートと、1 時間ごとの通信量・CPU 時間を覚える。
// メモリで数え、Encode した中身を 1 時間に 1 回だけ書く（SSD を削らないため）。
package record

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/zelogx/bridgedeck/internal/files"
	"github.com/zelogx/bridgedeck/internal/schema"
)

const (
	version   = 1
	maxHours  = 24 * 28             // 4 週間
	keepPorts = 30 * 24 * time.Hour // 使われなくなったポートを忘れるまで
	maxPorts  = 256                 // ゲストごとに覚えるポート。超えたら、最後に使われたのが古いものから捨てる
	maxGuests = 2000
	maxWait   = 1024             // 持ち主が分かるのを待つ SYN-ACK の種類
	waitFor   = 30 * time.Minute // 待つ長さ
	maxGap    = 3 * time.Minute  // これより長く空いたら、その間の通信量は数えない
	maxFile   = 64 << 20         // 読み込むファイル（展開後）の上限
	fileName  = "guests.json.gz"
)

type port struct {
	First int64  `json:"f"`
	Last  int64  `json:"l"`
	Wan   int64  `json:"w,omitempty"` // 最後に外部の相手に返した時刻
	N     uint64 `json:"n"`           // 返した SYN-ACK
}

type hour struct {
	T int64             `json:"t"`           // 時間の始まり（UNIX 秒）
	S int64             `json:"s"`           // 数えていた秒数。1 時間に足りなければ、途中が抜けている
	G map[int][2]uint64 `json:"g"`           // ゲスト → 送った量、受けた量（ゲストから見た向き、バイト）
	C map[int]uint64    `json:"c,omitempty"` // ゲスト → 使った CPU 時間（全コアの合計、ミリ秒）
}

// 持ち主がまだ分からない IP から返した SYN-ACK
type waitKey struct {
	vmid int
	src  netip.Addr
	port uint16
}

type state struct {
	Version int                      `json:"version"`
	Ports   map[int]map[uint16]*port `json:"ports"`
	Hours   []*hour                  `json:"hours"`
}

// Record は、呼ぶ側で排他する。
type Record struct {
	st     state
	own    map[netip.Addr]int
	wait   map[waitKey]*port
	nics   map[string][2]uint64 // ホスト側の NIC の前の値
	cpu    map[int]uint64       // 前に読んだ CPU 時間（マイクロ秒）
	at     time.Time
	dirty  bool
	kinds  uint64 // ポートが増減するか、初めて外部に返すと増える
	change uint64
}

func New() *Record {
	return &Record{st: state{Version: version, Ports: map[int]map[uint16]*port{}}, own: map[netip.Addr]int{}, wait: map[waitKey]*port{}, nics: map[string][2]uint64{}}
}

// SetOwn は、IP の持ち主のゲストを伝える。古い順なので、最後に名乗ったゲストが残る。
// 起動した直後は、ゲストが ARP・ND で名乗るまで持ち主が分からない。待っていた分は、分かったところで数える。
func (r *Record) SetOwn(l []schema.Neighbor) {
	clear(r.own)
	for _, n := range l {
		if a, err := netip.ParseAddr(n.IP); err == nil {
			r.own[a] = n.VMID
		}
	}
	for k, p := range r.wait {
		if id, ok := r.own[k.src]; ok {
			if id == k.vmid { // 古すぎるものも、使われたことは確かなので数える
				r.count(k.vmid, k.port, *p)
			}
			delete(r.wait, k)
		}
	}
}

// Add は、ゲストが自分の IP から返した SYN-ACK を数える。
// ルーター役のゲストが中継した、ほかの機器の SYN-ACK は、送信元の IP の持ち主が違うので入らない。
func (r *Record) Add(flows []schema.Flow, now time.Time, outside func(string) bool) {
	for _, f := range flows {
		if f.Proto != 6 || f.Dir != "out" || f.Flags.SYNACK == 0 || f.VMID == 0 {
			continue
		}
		a, err := netip.ParseAddr(f.Src)
		if err != nil {
			continue
		}
		p := port{First: now.Unix(), Last: now.Unix(), N: uint64(f.Flags.SYNACK)}
		if outside(f.Dst) {
			p.Wan = p.Last
		}
		if id, ok := r.own[a]; ok {
			if id == f.VMID {
				r.count(f.VMID, f.Sport, p)
			}
		} else if !outside(f.Src) { // 外のサーバーの返信を中継しただけのものは、待たない
			r.hold(waitKey{f.VMID, a, f.Sport}, p, now)
		}
	}
}

func (r *Record) hold(k waitKey, p port, now time.Time) {
	if w := r.wait[k]; w != nil {
		w.merge(p)
		return
	}
	if len(r.wait) >= maxWait {
		maps.DeleteFunc(r.wait, func(_ waitKey, w *port) bool { return now.Sub(time.Unix(w.Last, 0)) > waitFor })
	}
	if len(r.wait) < maxWait {
		r.wait[k] = &p
	}
}

func (p *port) merge(o port) {
	p.First, p.Last, p.Wan, p.N = min(p.First, o.First), max(p.Last, o.Last), max(p.Wan, o.Wan), p.N+o.N
}

func (r *Record) count(vmid int, n uint16, p port) {
	g := r.st.Ports[vmid]
	if g == nil {
		if len(r.st.Ports) >= maxGuests {
			return
		}
		g = map[uint16]*port{}
		r.st.Ports[vmid] = g
	}
	r.dirty, r.change = true, r.change+1
	if old := g[n]; old != nil {
		if old.Wan == 0 && p.Wan > 0 {
			r.kinds++
		}
		old.merge(p)
		return
	}
	if len(g) >= maxPorts {
		delete(g, slices.MinFunc(slices.Collect(maps.Keys(g)), func(a, b uint16) int { return int(g[a].Last - g[b].Last) }))
	}
	g[n] = &p
	r.kinds++
}

// Keep は、いまはない VM・CT の待ち受けポートを忘れる。同じ番号で作り直した別のゲストのものに見えないように。
func (r *Record) Keep(ids []int) {
	for id := range r.st.Ports {
		if !slices.Contains(ids, id) {
			delete(r.st.Ports, id)
			r.dirty, r.change, r.kinds = true, r.change+1, r.kinds+1
		}
	}
}

// Kinds と Change は、変わるたびに増える。Kinds は急いで伝えたい変化だけ。
func (r *Record) Kinds() uint64  { return r.kinds }
func (r *Record) Change() uint64 { return r.change }

// Listening は、ゲストごとの待ち受けポート。どちらも番号順。
func (r *Record) Listening(now time.Time) schema.Listening {
	out := schema.Listening{Guests: []schema.ListenGuest{}}
	for _, id := range slices.Sorted(maps.Keys(r.st.Ports)) {
		g := schema.ListenGuest{VMID: id}
		for _, n := range slices.Sorted(maps.Keys(r.st.Ports[id])) {
			p := r.st.Ports[id][n]
			if now.Sub(time.Unix(p.Last, 0)) > keepPorts {
				delete(r.st.Ports[id], n)
				r.dirty = true
				continue
			}
			g.Ports = append(g.Ports, schema.ListenPort{Port: n, First: p.First, Last: p.Last, Wan: p.Wan, N: p.N})
		}
		if len(g.Ports) > 0 {
			out.Guests = append(out.Guests, g)
		} else {
			delete(r.st.Ports, id)
		}
	}
	return out
}

// Count は、ホスト側の NIC のカウンターと、ゲストの CPU 時間（マイクロ秒）から、前回との差をいまの時間に足す。
// 1 分に 1 回ほど呼ぶ。
func (r *Record) Count(nics []schema.NIC, cpu map[int]uint64, now time.Time, read func(name string) (rx, tx uint64, ok bool)) {
	if len(nics) == 0 { // まだ届いていない。数えた時間にも入れない
		r.at = time.Time{}
		return
	}
	gap := now.Sub(r.at)
	count := !r.at.IsZero() && gap > 0 && gap <= maxGap
	next := map[string][2]uint64{}
	var h *hour
	if count {
		h = r.hour(now)
		h.S = min(3600, h.S+int64(gap.Round(time.Second)/time.Second))
		r.dirty = true
	}
	for _, n := range nics {
		rx, tx, ok := read(n.Name)
		if !ok {
			continue
		}
		next[n.Name] = [2]uint64{rx, tx}
		last, had := r.nics[n.Name]
		if !count || !had {
			continue
		}
		if rx < last[0] || tx < last[1] { // 作り直された
			last = [2]uint64{}
		}
		if _, ok := h.G[n.VMID]; !ok && len(h.G) >= maxGuests {
			continue
		}
		g := h.G[n.VMID] // ホストの受信が、ゲストの送信
		h.G[n.VMID] = [2]uint64{g[0] + rx - last[0], g[1] + tx - last[1]}
	}
	for id, u := range cpu {
		last, had := r.cpu[id]
		if !count || !had {
			continue
		}
		if u < last { // 再起動した
			last = 0
		}
		if _, ok := h.C[id]; ok || len(h.C) < maxGuests {
			h.C[id] += (u - last) / 1000
		}
	}
	r.nics, r.cpu, r.at = next, cpu, now
}

func (r *Record) hour(now time.Time) *hour {
	at := now.Unix() / 3600 * 3600
	if n := len(r.st.Hours); n > 0 && r.st.Hours[n-1].T >= at { // 時計が戻ったときも、最後の時間に足す
		return r.st.Hours[n-1]
	}
	h := &hour{T: at, G: map[int][2]uint64{}, C: map[int]uint64{}}
	r.st.Hours = append(r.st.Hours, h)
	if len(r.st.Hours) > maxHours {
		r.st.Hours = r.st.Hours[len(r.st.Hours)-maxHours:]
	}
	return h
}

// Unsaved は、Encode したものを書けなかったときに呼ぶ。次の Encode で、もう一度作る。
func (r *Record) Unsaved() { r.dirty = true }

// Encode は、保存する中身を作る。前回から変わっていなければ nil を返す。
func (r *Record) Encode() ([]byte, error) {
	if !r.dirty {
		return nil, nil
	}
	b, err := json.Marshal(r.st)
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
	r.dirty = false
	return z.Bytes(), nil
}

// Write は、途中で止まっても前の分が残るように、別名で書いてから置き換える。
func Write(dir string, b []byte) error {
	f, err := os.CreateTemp(dir, ".guests-*") // 0600 で作られる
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

// Load は、前回の続きから始める。ファイルがなければ新しく始める。
// 壊れていれば、名前を変えて残し、新しく始める（err も返す）。
func Load(dir string) (*Record, error) {
	r, path := New(), filepath.Join(dir, fileName)
	b, err := files.Read(dir, fileName)
	if errors.Is(err, fs.ErrNotExist) {
		return r, nil
	}
	if err != nil {
		return r, err
	}
	st, err := decode(b)
	if err != nil {
		return r, errors.Join(fmt.Errorf("cannot read %s, starting over: %w", path, err), os.Rename(path, path+".bad"))
	}
	r.st = st
	return r, nil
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
	if st.Ports == nil {
		st.Ports = map[int]map[uint16]*port{}
	}
	for id, g := range st.Ports {
		maps.DeleteFunc(g, func(_ uint16, p *port) bool { return p == nil })
		if g == nil {
			delete(st.Ports, id)
		}
	}
	for i, h := range st.Hours {
		if h == nil || i > 0 && h.T <= st.Hours[i-1].T {
			return st, errors.New("hours are out of order")
		}
		if h.G == nil {
			h.G = map[int][2]uint64{}
		}
		if h.C == nil {
			h.C = map[int]uint64{}
		}
	}
	return st, nil
}
