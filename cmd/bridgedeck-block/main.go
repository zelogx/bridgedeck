// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

// bridgedeck-block は、決めた相手から始まる TCP の接続を、ゲストの NIC の手前で止める。
// 止まる・落ちると、すべて外れて通るようになる。
//
//	bridgedeck-block -guests 101,102        動かす
//	bridgedeck-block list | clear           いまの規則を見る・すべて外す（root で）
package main

import (
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/zelogx/bridgedeck/internal/block"
	"github.com/zelogx/bridgedeck/internal/files"
	"github.com/zelogx/bridgedeck/internal/nic"
	"github.com/zelogx/bridgedeck/internal/notify"
	"github.com/zelogx/bridgedeck/internal/version"
)

func main() {
	version.Handle()
	guests := flag.String("guests", "", "VMIDs that may be blocked for (comma-separated, or \"all\"; required)")
	socket := flag.String("socket", "/run/bridgedeck-block/block.sock", "Unix socket for requests from web")
	state := flag.String("state", "/var/lib/bridgedeck-block", "directory for saved rules")
	check := flag.Bool("check", false, "only check that the eBPF programs load, then exit (nothing is attached)")
	flag.Parse()
	if *check {
		n, err := block.Check()
		if err != nil {
			log.Fatal(err)
		}
		fmt.Printf("bk_eg: verified %d instructions\n", n)
		return
	}
	log.SetFlags(0)
	switch flag.Arg(0) {
	case "list":
		l, err := block.Dial(*socket).Rules()
		if err != nil {
			log.Fatal(err)
		}
		for _, r := range l {
			fmt.Println(describe(r))
		}
		fmt.Printf("%d rules\n", len(l))
		return
	case "clear":
		if err := block.Dial(*socket).Do("clear", block.Request{By: "root (command line)"}); err != nil {
			log.Fatal(err)
		}
		fmt.Println("All blocks removed")
		return
	case "":
	default:
		log.Fatal("usage: list | clear")
	}
	allow, err := nic.ParseGuests(*guests)
	if err != nil {
		log.Fatal(err)
	}
	if err := run(allow, *socket, *state); err != nil {
		log.Fatal(err)
	}
}

func describe(r block.Rule) string {
	who, how, until := "all guests", "drop", "removed"
	if r.VMID != 0 {
		who = strconv.Itoa(r.VMID)
	}
	if r.RST {
		how = "send RST"
	}
	if r.Until != 0 {
		until = time.Unix(r.Until, 0).Format("01-02 15:04")
	}
	return fmt.Sprintf("%-18s %s, %s, until %s, blocked %d times, by %q", r.Net, who, how, until, r.Hits, r.By)
}

func run(allow map[int]bool, socket, state string) error {
	e, err := block.New(state)
	if err != nil {
		return err
	}
	defer e.Close()
	if err := os.Remove(socket); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	ln, err := files.Listen(socket)
	if err != nil {
		return err
	}
	srv := &http.Server{Handler: e.Handler(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, IdleTimeout: time.Minute}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	changed := make(chan struct{}, 1)
	if err := nic.Watch(changed); err != nil {
		return err
	}
	sync := func() {
		l, err := nic.Find(allow)
		if err != nil {
			log.Print("listing NICs: ", err)
			return
		}
		e.Sync(l)
	}
	sync()
	notify.Ready()
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGTERM, syscall.SIGINT)
	tick := time.NewTicker(10 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-changed:
			sync()
		case <-tick.C:
			e.Expire()
			e.Retry()
			e.Learn()
		case <-stop:
			return nil
		}
	}
}
