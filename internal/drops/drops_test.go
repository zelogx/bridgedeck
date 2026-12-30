// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

package drops

import (
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/zelogx/bridgedeck/internal/num"
	"github.com/zelogx/bridgedeck/internal/schema"
)

func TestRead(t *testing.T) {
	dir := t.TempDir()
	set := func(index, tx int) {
		p := filepath.Join(dir, "tap110i0")
		_ = os.MkdirAll(filepath.Join(p, "statistics"), 0o700)
		_ = os.WriteFile(filepath.Join(p, "ifindex"), []byte(strconv.Itoa(index)+"\n"), 0o600)
		_ = os.WriteFile(filepath.Join(p, "statistics/tx_dropped"), []byte(strconv.Itoa(tx)+"\n"), 0o600)
	}
	q, qerr := map[int]uint32{7: 5}, error(nil)
	r := &Reader{sys: dir, qdisc: func() (map[int]uint32, error) { return q, qerr }, last: map[string]count{}}
	nics := []schema.NIC{{VMID: 110, NIC: "net0", Name: "tap110i0"}, {VMID: 1, NIC: "net0", Name: "gone"}}
	step := func(name string, want ...schema.NICDrop) {
		t.Helper()
		if got, _ := r.Read(nics); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %+v, want %+v", name, got, want)
		}
	}
	set(7, 100)
	step("初めて見たものは出さない")
	step("変化なし")
	set(7, 12112)
	step("tx_dropped", schema.NICDrop{VMID: 110, NIC: "net0", Queue: 12012})
	q[7] = 8
	step("qdisc", schema.NICDrop{VMID: 110, NIC: "net0", Qdisc: 3})
	qerr = errors.New("x")
	set(7, 12113)
	step("qdisc が読めなくても tx_dropped は出す", schema.NICDrop{VMID: 110, NIC: "net0", Queue: 1})
	qerr = nil
	step("読めなかった間の分を二重に数えない")
	set(9, 50000)
	step("作り直された NIC")
}

func TestParse(t *testing.T) {
	ne := binary.NativeEndian
	at := func(typ uint16, b []byte) []byte {
		o := ne.AppendUint16(ne.AppendUint16(nil, num.U16(4+len(b))), typ)
		o = append(o, b...)
		return append(o, make([]byte, (4-len(o)%4)%4)...)
	}
	msg := func(typ uint16, b []byte) []byte {
		h := ne.AppendUint32(nil, num.U32(16+len(b)))
		return append(append(ne.AppendUint16(h, typ), make([]byte, 10)...), b...)
	}
	qdisc := func(index int, parent, drops uint32) []byte {
		tc := make([]byte, tcmsgLen)
		ne.PutUint32(tc[4:], num.U32(index))
		ne.PutUint32(tc[12:], parent)
		queue := make([]byte, 20)
		ne.PutUint32(queue[8:], drops)
		return msg(unix.RTM_NEWQDISC, append(append(tc, at(1, []byte("fq_codel\x00"))...), at(tcaStats2, append(at(1, make([]byte, 16)), at(tcaStatsQueue, queue)...))...))
	}
	out := map[int]uint32{}
	b := append(qdisc(7, parentRoot, 42), qdisc(7, 1, 9)...) // 2 つ目は子
	if done, err := parse(b, out); done || err != nil {
		t.Fatal(done, err)
	}
	if done, err := parse(msg(unix.NLMSG_DONE, make([]byte, 4)), out); !done || err != nil {
		t.Fatal(done, err)
	}
	if !reflect.DeepEqual(out, map[int]uint32{7: 42}) {
		t.Error(out)
	}
	for i := range b { // 途中で切れていても落ちない
		_, _ = parse(b[:i], map[int]uint32{})
	}
}
