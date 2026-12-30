// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

package main

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/zelogx/bridgedeck/internal/capstat"
	"github.com/zelogx/bridgedeck/internal/capture"
	"github.com/zelogx/bridgedeck/internal/files"
	"github.com/zelogx/bridgedeck/internal/schema"
)

const (
	keepFiles = 10
	keepTime  = 24 * time.Hour
)

// captures は、キャプチャを頼み、結果をファイルに置いて配る。同時に 1 つだけ。
type captures struct {
	socket string
	dir    string
	notify func([]byte) // 状態が変わるたびに、全員のブラウザへ

	mu    sync.Mutex
	conn  net.Conn // 動いている間だけ
	by    string   // 動いているものを始めた人
	files []schema.Capture
	stats map[string][]byte // ID → 統計の JSON
}

func newCaptures(socket, dir string, notify func([]byte)) (*captures, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	old, _ := filepath.Glob(filepath.Join(dir, "*.pcap")) // 前回の残り。一覧にないので消す
	for _, f := range old {
		_ = os.Remove(f)
	}
	return &captures{socket: socket, dir: dir, notify: notify, stats: map[string][]byte{}}, nil
}

func (c *captures) path(id string) string { return filepath.Join(c.dir, id+".pcap") }

func (c *captures) status() []byte {
	return envelope("capture.status", schema.CaptureStatus{Enabled: true, Captures: append([]schema.Capture{}, c.files...)})
}

func (c *captures) update(id string, f func(*schema.Capture)) {
	c.mu.Lock()
	for i := range c.files {
		if c.files[i].ID == id {
			f(&c.files[i])
		}
	}
	b := c.status()
	c.mu.Unlock()
	c.notify(b)
}

func (c *captures) remove(match func(schema.Capture) bool) {
	c.mu.Lock()
	var keep []schema.Capture
	for _, f := range c.files {
		if f.State != "running" && match(f) {
			_ = os.Remove(c.path(f.ID))
			delete(c.stats, f.ID)
			continue
		}
		keep = append(keep, f)
	}
	changed := len(keep) != len(c.files)
	c.files = keep
	b := c.status()
	c.mu.Unlock()
	if changed {
		c.notify(b)
	}
}

func (c *captures) expire() {
	for range time.Tick(10 * time.Minute) {
		c.remove(func(f schema.Capture) bool { return time.Since(time.Unix(f.Ended, 0)) > keepTime })
	}
}

var errBusy = errors.New("another capture is running")

func (c *captures) start(r capture.Request) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn != nil {
		return errBusy
	}
	conn, err := net.DialTimeout("unix", c.socket, 3*time.Second)
	if err != nil {
		return errors.New("the capture service is not running")
	}
	id := make([]byte, 8)
	_, _ = rand.Read(id)
	n := schema.Capture{ID: hex.EncodeToString(id), State: "running", Started: time.Now().Unix(), VMID: r.VMID, NIC: r.NIC, Peer: r.Peer, Proto: r.Proto, Port: r.Port, Full: r.Full, Seconds: r.Seconds, By: r.By}
	f, err := os.OpenFile(c.path(n.ID), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		_ = conn.Close()
		return err
	}
	b, _ := json.Marshal(r)
	if _, err := conn.Write(append(b, '\n')); err != nil {
		_ = conn.Close()
		_ = f.Close()
		_ = os.Remove(f.Name())
		return err
	}
	c.conn, c.by = conn, r.By
	c.files = append([]schema.Capture{n}, c.files...)
	for len(c.files) > keepFiles {
		old := c.files[len(c.files)-1].ID
		_ = os.Remove(c.path(old))
		delete(c.stats, old)
		c.files = c.files[:len(c.files)-1]
	}
	go c.receive(n.ID, conn, f, time.Duration(r.Seconds+30)*time.Second)
	return nil
}

func (c *captures) receive(id string, conn net.Conn, f *os.File, wait time.Duration) {
	end, err := c.copy(id, conn, f, time.Now().Add(wait))
	err = errors.Join(err, f.Close())
	if err != nil {
		end = capture.End{Reason: "error", Error: "failed to receive the capture"}
		log.Print("receiving capture: ", err)
	}
	_ = conn.Close()
	var stats []byte
	if end.Reason != "error" {
		if stats, err = summarize(c.path(id), time.Now()); err != nil {
			log.Print("capture statistics: ", err)
		}
	}
	c.mu.Lock()
	if stats != nil {
		c.stats[id] = stats
	}
	c.conn, c.by = nil, ""
	c.mu.Unlock()
	log.Printf("capture %s ended: %s %s", id, end.Reason, end.Error)
	c.update(id, func(x *schema.Capture) {
		x.State, x.Reason, x.Error, x.Dropped, x.Ended = "done", end.Reason, end.Error, end.Dropped, time.Now().Unix()
		if end.Reason == "error" {
			x.State = "error"
		}
	})
}

// summarize は、取り終わった pcap から統計を作る。中身は攻撃者が決められるので、
// 読み取りの誤りで web 全体が止まらないようにする。
func summarize(path string, end time.Time) (b []byte, err error) {
	defer func() {
		if r := recover(); r != nil {
			b, err = nil, fmt.Errorf("error while reading: %v", r)
		}
	}()
	f, err := files.Open(filepath.Dir(path), filepath.Base(path))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	s, err := capstat.Read(bufio.NewReader(f), end)
	if err != nil {
		return nil, err
	}
	return json.Marshal(s)
}

func (c *captures) copy(id string, conn net.Conn, f *os.File, limit time.Time) (end capture.End, err error) {
	r, total := bufio.NewReader(conn), int64(0)
	for {
		_ = conn.SetReadDeadline(limit)
		kind, b, err := capture.ReadFrame(r)
		if err != nil {
			return end, err
		}
		switch kind {
		case capture.FrameData:
			if total += int64(len(b)); total > capture.MaxBytes {
				return end, errors.New("too large")
			}
			if _, err := f.Write(b); err != nil {
				return end, err
			}
		case capture.FrameProgress:
			var p capture.Progress
			if err := json.Unmarshal(b, &p); err != nil {
				return end, err
			}
			c.update(id, func(x *schema.Capture) { x.Packets, x.Bytes = p.Packets, p.Bytes })
		case capture.FrameEnd:
			return end, json.Unmarshal(b, &end)
		default:
			return end, errors.New("unknown frame")
		}
	}
}

// owner は、動いているキャプチャを始めた人。
func (c *captures) owner() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.by
}

// find は、記録に残すための、対象の短い説明。
func (c *captures) find(id string) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, f := range c.files {
		if f.ID == id {
			return fmt.Sprintf("%s VMID %d %s peer %q payload=%v", id, f.VMID, f.NIC, f.Peer, f.Full)
		}
	}
	return ""
}

func (c *captures) stop() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn != nil {
		_, _ = c.conn.Write([]byte("\n"))
	}
}

func readJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024))
	d.DisallowUnknownFields()
	if d.Decode(v) != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return false
	}
	return true
}

func (c *captures) routes(mux *http.ServeMux, h *hub) {
	mux.HandleFunc("POST /api/captures", h.operate(func(w http.ResponseWriter, r *http.Request) {
		var q capture.Request
		if !readJSON(w, r, &q) {
			return
		}
		q.By = who(r).User // 画面から渡された名前は使わない
		if err := q.Check(); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		switch err := c.start(q); {
		case errors.Is(err, errBusy):
			http.Error(w, err.Error(), http.StatusConflict)
		case err != nil:
			http.Error(w, err.Error(), http.StatusServiceUnavailable)
		default:
			h.audit(r, "capture started", fmt.Sprintf("VMID %d %s filter '%s' %d s payload=%v", q.VMID, q.NIC, q.Filter(), q.Seconds, q.Full))
			c.update("", nil)
			w.WriteHeader(http.StatusAccepted)
		}
	}))
	mux.HandleFunc("POST /api/captures/stop", h.operate(func(w http.ResponseWriter, r *http.Request) {
		h.audit(r, "capture stopped", "")
		c.stop()
		w.WriteHeader(http.StatusAccepted)
	}))
	mux.HandleFunc("POST /api/captures/delete", h.operate(func(w http.ResponseWriter, r *http.Request) {
		var q struct{ ID string }
		if readJSON(w, r, &q) {
			if t := c.find(q.ID); t != "" {
				h.audit(r, "capture deleted", t)
			}
			c.remove(func(f schema.Capture) bool { return f.ID == q.ID })
			w.WriteHeader(http.StatusAccepted)
		}
	}))
	mux.HandleFunc("GET /api/captures/{id}/stats", h.operate(func(w http.ResponseWriter, r *http.Request) {
		c.mu.Lock()
		b, ok := c.stats[r.PathValue("id")]
		c.mu.Unlock()
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(b)
	}))
	mux.HandleFunc("GET /api/captures/{file}", h.operate(func(w http.ResponseWriter, r *http.Request) {
		id, ok := strings.CutSuffix(r.PathValue("file"), ".pcap")
		c.mu.Lock()
		var x *schema.Capture
		for i := range c.files { // 一覧にあるものだけ。渡された名前でファイルを探さない
			if ok && c.files[i].ID == id && c.files[i].State == "done" {
				v := c.files[i]
				x = &v
			}
		}
		c.mu.Unlock()
		if x == nil {
			http.NotFound(w, r)
			return
		}
		f, err := os.Open(c.path(x.ID))
		if err != nil {
			http.NotFound(w, r)
			return
		}
		defer f.Close()
		name := fmt.Sprintf("bridgedeck-%d-%s-%s.pcap", x.VMID, x.NIC, time.Unix(x.Started, 0).Format("20060102-150405"))
		w.Header().Set("Content-Type", "application/vnd.tcpdump.pcap")
		w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
		if r.Header.Get("Range") == "" {
			h.audit(r, "pcap downloaded", c.find(x.ID))
		} else {
			h.audit(r, "partial pcap downloaded", c.find(x.ID))
		}
		http.ServeContent(w, r, "", time.Time{}, f)
	}))
}
