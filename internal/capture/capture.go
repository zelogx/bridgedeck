// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

// Package capture は、1 つの NIC のキャプチャの依頼・実行・受け渡しを扱う。
//
// 実行する側（bridgedeck-capture）は CAP_NET_RAW だけを持ち、キャプチャの間だけ動く。
// 頼む側（bridgedeck-web）は特権を持たない。間は Unix ソケットで、
// 依頼の JSON 1 行 → フレーム（種類 1 バイト、長さ 4 バイト、中身）の列、の順に流れる。
package capture

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"regexp"
	"strings"

	"github.com/zelogx/bridgedeck/internal/num"
)

const (
	MaxPackets = 10000
	MaxBytes   = 20 << 20
	MaxSeconds = 12 * 3600 // 「止めるまで」もこの長さで終わる。消し忘れのため
	maxFrame   = 1 << 20
)

type Request struct {
	VMID    int    `json:"vmid"`
	NIC     string `json:"nic"`     // net0 など
	Peer    string `json:"peer"`    // 相手の IP か、1.2.3.0/24 のようなまとまり。空なら絞らない
	Proto   uint8  `json:"proto"`   // 0 なら絞らない
	Port    uint16 `json:"port"`    // 0 なら絞らない
	Full    bool   `json:"full"`    // 中身も取る。false ならヘッダーだけ
	Seconds int    `json:"seconds"` // 0 なら 30 秒
	By      string `json:"by"`      // 頼んだ人。記録のためだけに使う
}

var nicName = regexp.MustCompile(`^net[0-9]{1,2}$`)

// Check は、値の範囲を確かめ、既定値を入れる。頼む側と実行する側の両方で呼ぶ。
func (r *Request) Check() error {
	if r.VMID < 1 || r.VMID > 999999999 || !nicName.MatchString(r.NIC) {
		return errors.New("invalid NIC")
	}
	if p, err := netip.ParsePrefix(r.Peer); err == nil {
		if p.Addr().Is4In6() || p.Bits() < 8 {
			return errors.New("invalid peer range")
		}
		r.Peer = p.Masked().String()
	} else if r.Peer != "" {
		a, err := netip.ParseAddr(r.Peer)
		if err != nil || a.Zone() != "" {
			return errors.New("invalid peer IP")
		}
		r.Peer = a.Unmap().String() // 正規化した形だけを使う
	}
	if r.Port != 0 && r.Proto != 6 && r.Proto != 17 {
		return errors.New("a port needs TCP or UDP")
	}
	if len(r.By) > 200 {
		return errors.New("the requesting user name is too long")
	}
	if r.Seconds == 0 {
		r.Seconds = 30
	}
	if r.Seconds < 1 || r.Seconds > MaxSeconds {
		return errors.New("invalid duration")
	}
	return nil
}

// Filter は、検査済みの値だけから tcpdump のフィルタを組み立てる。
func (r Request) Filter() string {
	var l []string
	if strings.Contains(r.Peer, "/") {
		l = append(l, "net "+r.Peer)
	} else if r.Peer != "" {
		l = append(l, "host "+r.Peer)
	}
	switch r.Proto {
	case 0:
	case 1:
		l = append(l, "icmp")
	case 6:
		l = append(l, "tcp")
	case 17:
		l = append(l, "udp")
	case 58:
		l = append(l, "icmp6")
	default:
		l = append(l, fmt.Sprintf("(ip proto %d or ip6 proto %d)", r.Proto, r.Proto))
	}
	if r.Port != 0 {
		l = append(l, fmt.Sprintf("port %d", r.Port))
	}
	return strings.Join(l, " and ")
}

// End は、終わった理由。
type End struct {
	Reason string `json:"reason"` // time / packets / size / stopped / error
	Error  string `json:"error,omitempty"`
	// Dropped は、カーネルが取りこぼした数。分からなければ -1
	Dropped int `json:"dropped"`
}

type Progress struct {
	Packets int   `json:"packets"`
	Bytes   int64 `json:"bytes"` // pcap の大きさ
}

const (
	FrameData     = 'D' // pcap の続き
	FrameProgress = 'P'
	FrameEnd      = 'E'
)

func WriteFrame(w io.Writer, kind byte, b []byte) error {
	if len(b) > maxFrame {
		return errors.New("frame too large")
	}
	h := make([]byte, 5)
	h[0] = kind
	binary.BigEndian.PutUint32(h[1:], num.U32(len(b)))
	_, err := w.Write(append(h, b...))
	return err
}

func ReadFrame(r io.Reader) (byte, []byte, error) {
	var h [5]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return 0, nil, err
	}
	n := binary.BigEndian.Uint32(h[1:])
	if n > maxFrame {
		return 0, nil, errors.New("frame too large")
	}
	b := make([]byte, n)
	_, err := io.ReadFull(r, b)
	return h[0], b, err
}

const (
	pcapHeader   = 24
	packetHeader = 16
)

// Copy は、tcpdump の出す pcap を読み、1 パケットずつ emit に渡す。
// headers が true なら、ヘッダーより後ろを取り除く。
func Copy(r io.Reader, headers bool, emit func([]byte) error) error {
	h := make([]byte, pcapHeader)
	if _, err := io.ReadFull(r, h); err != nil {
		return err
	}
	if binary.LittleEndian.Uint32(h) != 0xa1b2c3d4 || binary.LittleEndian.Uint32(h[20:])&0xffff != 1 {
		return errors.New("unexpected pcap format")
	}
	if err := emit(h); err != nil {
		return err
	}
	for {
		p := make([]byte, packetHeader, 2048)
		if _, err := io.ReadFull(r, p); err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				return nil
			}
			return err
		}
		n := binary.LittleEndian.Uint32(p[8:])
		if n > 256<<10 {
			return errors.New("packet too large")
		}
		p = append(p, make([]byte, n)...)
		if _, err := io.ReadFull(r, p[packetHeader:]); err != nil {
			return nil // 途中で止めたときの、最後の切れ端は捨てる
		}
		if headers {
			k := HeaderLen(p[packetHeader:])
			p = p[:packetHeader+k]
			binary.LittleEndian.PutUint32(p[8:], num.U32(k))
		}
		if err := emit(p); err != nil {
			return err
		}
	}
}

// Layers は、Ethernet フレームの各層の位置。L3・L4 は、そこまで読めなければ 0。
type Layers struct {
	Kind   uint16 // EtherType（VLAN タグの後ろのもの）
	Proto  byte   // IP の上のプロトコル
	L3, L4 int
	End    int  // ヘッダーの終わり。種類が分からないものは、分かったところまで
	Frag   bool // 2 つ目以降の断片。L4 のヘッダーはない
}

// HeaderLen は、ヘッダーの終わりまでの長さを返す。
func HeaderLen(b []byte) int { return Split(b).End }

func Split(b []byte) (l Layers) {
	l.End = len(b)
	cut := func(n int) Layers { l.End = min(n, len(b)); return l }
	off := 14
	if len(b) < off {
		return l
	}
	l.Kind = binary.BigEndian.Uint16(b[12:])
	for i := 0; i < 2 && (l.Kind == 0x8100 || l.Kind == 0x88a8) && len(b) >= off+4; i++ {
		l.Kind = binary.BigEndian.Uint16(b[off+2:])
		off += 4
	}
	switch l.Kind {
	case 0x0806: // ARP は全体がヘッダーのようなもの
		return cut(off + 28)
	case 0x0800:
		if len(b) < off+20 {
			return l
		}
		l.L3, l.Proto = off, b[off+9]
		l.Frag = binary.BigEndian.Uint16(b[off+6:])&0x1fff != 0
		off += int(b[off]&15) * 4
	case 0x86dd:
		if len(b) < off+40 {
			return l
		}
		l.L3, l.Proto = off, b[off+6]
		off += 40
		for i := 0; i < 4 && len(b) >= off+8 && !l.Frag; i++ {
			if l.Proto == 44 {
				l.Frag = binary.BigEndian.Uint16(b[off+2:])&0xfff8 != 0
				l.Proto = b[off]
				off += 8
				continue
			}
			if l.Proto != 0 && l.Proto != 43 && l.Proto != 60 {
				break
			}
			l.Proto, off = b[off], off+(int(b[off+1])+1)*8
		}
	default:
		return cut(off)
	}
	if l.Frag {
		return cut(off)
	}
	switch l.Proto {
	case 6:
		if len(b) < off+13 {
			return l
		}
		l.L4 = off
		return cut(off + max(20, int(b[off+12]>>4)*4))
	case 17, 1, 58:
		if len(b) >= off+8 {
			l.L4 = off
		}
		return cut(off + 8)
	}
	return cut(off)
}
