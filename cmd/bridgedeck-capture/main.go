// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

// bridgedeck-capture は、systemd のソケット起動で動き、1 回だけキャプチャして終わる。
// 持つ権限は CAP_NET_RAW だけ。待ち受けのソケットは systemd から受け取る（fd 3）。
package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/zelogx/bridgedeck/internal/capture"
	"github.com/zelogx/bridgedeck/internal/nic"
	"github.com/zelogx/bridgedeck/internal/version"
)

func main() {
	version.Handle()
	guests := flag.String("guests", "", "VMIDs that may be captured (comma-separated, or \"all\"; required)")
	flag.Parse()
	log.SetFlags(0)
	allow, err := nic.ParseGuests(*guests)
	if err != nil {
		log.Fatal(err)
	}
	if os.Getenv("LISTEN_FDS") != "1" {
		log.Fatal("must be started by systemd socket activation")
	}
	ln, err := net.FileListener(os.NewFile(3, "listen"))
	if err != nil {
		log.Fatal(err)
	}
	_ = ln.(*net.UnixListener).SetDeadline(time.Now().Add(5 * time.Second))
	ln.(*net.UnixListener).SetUnlinkOnClose(false)
	conn, err := ln.Accept()
	if err != nil {
		return // 起動の直後に相手が切った
	}
	defer conn.Close()
	end := serve(conn, allow)
	b, _ := json.Marshal(end)
	_ = send(conn, capture.FrameEnd, b)
}

func fail(err error) capture.End {
	return capture.End{Reason: "error", Error: err.Error(), Dropped: -1}
}

var dropLine = regexp.MustCompile(`(?m)^(\d+) packets? dropped by kernel`)

func dropped(s string) int {
	if m := dropLine.FindStringSubmatch(s); m != nil {
		if n, err := strconv.Atoi(m[1]); err == nil {
			return n
		}
	}
	return -1
}

// send は、送るたびに期限を付け直す。前に付けた期限が残っていると、
// しばらくパケットがなかったあとの、終わりの知らせが送れなくなる。
func send(conn net.Conn, kind byte, b []byte) error {
	_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	return capture.WriteFrame(conn, kind, b)
}

func serve(conn net.Conn, allow map[int]bool) capture.End {
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	in := bufio.NewReaderSize(conn, 4096)
	line, err := in.ReadSlice('\n')
	if err != nil {
		return fail(errors.New("cannot read the request"))
	}
	_ = conn.SetReadDeadline(time.Time{})
	var r capture.Request
	d := json.NewDecoder(strings.NewReader(string(line)))
	d.DisallowUnknownFields()
	if err := d.Decode(&r); err != nil {
		return fail(errors.New("malformed request"))
	}
	if err := r.Check(); err != nil {
		return fail(err)
	}
	// 渡された名前は使わず、許可されたゲストの NIC の中から探す
	nics, err := nic.Find(allow)
	if err != nil {
		return fail(err)
	}
	dev := ""
	for _, n := range nics {
		if n.VMID == r.VMID && n.Net == r.NIC {
			dev = n.Name
		}
	}
	if dev == "" {
		return fail(errors.New("that NIC is not covered or does not exist now"))
	}
	// web が乗っ取られても残るよう、こちらでも記録する（頼んだ人の名前は web の申告）
	log.Printf("audit user=%q op=\"capture started\" target=\"%s filter '%s' %d s payload=%v\"", r.By, dev, r.Filter(), r.Seconds, r.Full)
	end := run(conn, in, dev, r)
	log.Printf("audit user=%q op=\"capture ended\" target=\"%s %s\"", r.By, dev, end.Reason)
	return end
}

func run(conn net.Conn, in io.Reader, dev string, r capture.Request) capture.End {
	snap := "192" // ヘッダーの最大より長く取り、正確な位置で切る
	if r.Full {
		snap = "65535"
	}
	args := []string{"-i", dev, "-p", "-nn", "-U", "-w", "-", "-s", snap, "-B", "4096", "-c", strconv.Itoa(capture.MaxPackets)}
	if f := r.Filter(); f != "" {
		args = append(args, f)
	}
	cmd := exec.Command("/usr/bin/tcpdump", args...) // シェルは通さない
	cmd.Env = []string{"PATH=/usr/bin", "LANG=C"}
	var msg strings.Builder
	cmd.Stderr = &limited{w: &msg, n: 2000}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return fail(err)
	}
	if err := cmd.Start(); err != nil {
		return fail(err)
	}
	var mu sync.Mutex
	reason := ""
	stop := func(why string) {
		mu.Lock()
		defer mu.Unlock()
		if reason == "" {
			reason = why
			_ = cmd.Process.Signal(syscall.SIGINT)
		}
	}
	timer := time.AfterFunc(time.Duration(r.Seconds)*time.Second, func() { stop("time") })
	defer timer.Stop()
	go func() { // 何か届くか、切れたら止める
		_, _ = in.Read(make([]byte, 1))
		stop("stopped")
	}()

	var p capture.Progress
	last := time.Now()
	report := func() error {
		b, _ := json.Marshal(p)
		return send(conn, capture.FrameProgress, b)
	}
	first := true
	err = capture.Copy(out, !r.Full, func(b []byte) error {
		if p.Bytes+int64(len(b)) > capture.MaxBytes {
			stop("size")
			return errStop
		}
		if err := send(conn, capture.FrameData, b); err != nil {
			return err
		}
		p.Bytes += int64(len(b))
		if !first {
			p.Packets++
		}
		if first || time.Since(last) > 500*time.Millisecond {
			first, last = false, time.Now()
			return report()
		}
		return nil
	})
	if errors.Is(err, errStop) { // 止まるまで読み捨てる。最後に取りこぼしの数が出る
		_, _ = io.Copy(io.Discard, out)
	} else if err != nil {
		_ = cmd.Process.Kill()
	}
	werr := cmd.Wait()
	mu.Lock()
	why := reason
	mu.Unlock()
	switch {
	case err != nil && !errors.Is(err, errStop) && why == "":
		return fail(errors.New(first1(msg.String(), err.Error())))
	case why == "" && p.Packets >= capture.MaxPackets:
		why = "packets"
	case why == "":
		return fail(errors.New(first1(msg.String(), "tcpdump ended early "+errText(werr))))
	}
	_ = report()
	return capture.End{Reason: why, Dropped: dropped(msg.String())}
}

var errStop = errors.New("limit")

func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// tcpdump の最後の 1 行。なければ or
func first1(s, or string) string {
	for _, l := range slices.Backward(strings.Split(s, "\n")) { // 最後の理由。「何個取った」の行と、始めたときの行は除く
		if l = strings.TrimSpace(l); strings.HasPrefix(l, "tcpdump: ") && !strings.HasPrefix(l, "tcpdump: listening on ") {
			return l
		}
	}
	return or
}

type limited struct {
	w io.Writer
	n int
}

func (l *limited) Write(b []byte) (int, error) {
	k := min(len(b), l.n)
	l.n -= k
	_, _ = l.w.Write(b[:k])
	return len(b), nil
}
