// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

// sbom は、できあがった実行ファイルから部品の一覧（CycloneDX 1.6）を作る。
// 使い方: sbom -version 版 -libbpf 版 実行ファイル…
// 同じ実行ファイルと SOURCE_DATE_EPOCH からは、いつも同じ一覧ができる。
// ライセンスを確かめていない部品が入ったら失敗する。確かめてから licenses に足す。
package main

import (
	"crypto/sha256"
	"debug/buildinfo"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/zelogx/bridgedeck/internal/files"
)

var licenses = map[string]string{
	"github.com/cilium/ebpf":               "MIT",
	"github.com/coder/websocket":           "ISC",
	"github.com/oschwald/maxminddb-golang": "ISC",
	"golang.org/x/net":                     "BSD-3-Clause",
	"golang.org/x/sys":                     "BSD-3-Clause",
}

type (
	license struct {
		Expression string `json:"expression"`
	}
	hash struct {
		Alg     string `json:"alg"`
		Content string `json:"content"`
	}
	supplier struct {
		Name string   `json:"name"`
		URL  []string `json:"url,omitempty"`
	}
	comp struct {
		Type        string    `json:"type"`
		Ref         string    `json:"bom-ref"`
		Supplier    *supplier `json:"supplier,omitempty"`
		Name        string    `json:"name"`
		Version     string    `json:"version,omitempty"`
		Description string    `json:"description,omitempty"`
		Scope       string    `json:"scope,omitempty"`
		Hashes      []hash    `json:"hashes,omitempty"`
		Licenses    []license `json:"licenses,omitempty"`
		Copyright   string    `json:"copyright,omitempty"`
		PURL        string    `json:"purl,omitempty"`
	}
	dep struct {
		Ref string   `json:"ref"`
		On  []string `json:"dependsOn,omitempty"`
	}
)

func main() {
	log.SetFlags(0)
	version := flag.String("version", "", "Bridgedeck の版")
	libbpf := flag.String("libbpf", "", "libbpf-dev の版")
	flag.Parse()
	epoch, err := strconv.ParseInt(os.Getenv("SOURCE_DATE_EPOCH"), 10, 64)
	if err != nil || *version == "" || *libbpf == "" || flag.NArg() == 0 {
		log.Fatal("SOURCE_DATE_EPOCH、-version、-libbpf と実行ファイルが必要です")
	}
	zelogx := &supplier{"Zelogx", []string{"https://www.zelogx.com"}}
	root := comp{Type: "application", Ref: "bridgedeck", Supplier: zelogx, Name: "bridgedeck", Version: *version,
		Description: "Live network view for Proxmox VE", Licenses: []license{{"AGPL-3.0-only"}}, Copyright: "© 2026 Zelogx", PURL: "pkg:github/zelogx/bridgedeck@" + strings.ReplaceAll(*version, "~", "%7E")}
	deb := func(name, v, lic, desc string) comp {
		p := "pkg:deb/debian/" + name + "@" + strings.NewReplacer(":", "%3A", "+", "%2B", "~", "%7E").Replace(v) + "?arch=amd64&distro=debian-13"
		return comp{Type: "library", Ref: p, Name: name, Version: v, Description: desc, Licenses: []license{{lic}}, PURL: p}
	}
	bpfHeaders := []comp{
		deb("libbpf-dev", *libbpf, "LGPL-2.1-only OR BSD-2-Clause", "Headers compiled into the eBPF programs"),
		// 版は書かない。Debian の更新で頻繁に上がり、出来上がりが同じでも一覧だけが変わってしまうため
		{Type: "library", Ref: "linux-uapi-headers", Name: "linux-libc-dev", Description: "Kernel UAPI headers compiled into the eBPF programs (Debian 13)", Licenses: []license{{"GPL-2.0-only WITH Linux-syscall-note"}}},
	}
	world := comp{Type: "data", Ref: "natural-earth", Name: "Natural Earth", Description: "Country outlines of the world map in bridgedeck-web (public domain)"}

	all, deps := map[string]comp{}, []dep{}
	rootDep := dep{Ref: root.Ref}
	for _, path := range flag.Args() {
		info, err := buildinfo.ReadFile(path)
		if err != nil {
			log.Fatal(err)
		}
		b, err := files.Read(filepath.Dir(path), filepath.Base(path))
		if err != nil {
			log.Fatal(err)
		}
		name := filepath.Base(path)
		d := dep{Ref: name}
		add := func(c comp) { all[c.Ref] = c; d.On = append(d.On, c.Ref) }
		std := "pkg:golang/std@" + strings.TrimPrefix(info.GoVersion, "go")
		add(comp{Type: "library", Ref: std, Name: "std", Version: strings.TrimPrefix(info.GoVersion, "go"), Description: "Go standard library", Licenses: []license{{"BSD-3-Clause"}}, PURL: std})
		for _, m := range info.Deps {
			lic, ok := licenses[m.Path]
			if !ok || m.Replace != nil {
				log.Fatalf("%s: ライセンスを確かめていない部品です: %s %s", name, m.Path, m.Version)
			}
			sum, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(m.Sum, "h1:"))
			if err != nil || len(sum) != 32 {
				log.Fatalf("%s: %s のチェックサムが読めません", name, m.Path)
			}
			p := "pkg:golang/" + m.Path + "@" + m.Version
			add(comp{Type: "library", Ref: p, Name: m.Path, Version: m.Version, Hashes: []hash{{"SHA-256", fmt.Sprintf("%x", sum)}}, Licenses: []license{{lic}}, PURL: p})
			if m.Path == "github.com/cilium/ebpf" && name != "bridgedeck-web" { // eBPF のプログラムを中に持つもの
				for _, h := range bpfHeaders {
					add(h)
				}
			}
		}
		if name == "bridgedeck-web" {
			add(world)
		}
		all[name] = comp{Type: "application", Ref: name, Supplier: zelogx, Name: name, Version: *version, Hashes: []hash{{"SHA-256", fmt.Sprintf("%x", sha256.Sum256(b))}}, Licenses: []license{{"AGPL-3.0-only"}}}
		slices.Sort(d.On)
		deps = append(deps, d)
		rootDep.On = append(rootDep.On, name)
	}
	comps := make([]comp, 0, len(all))
	for _, c := range all {
		comps = append(comps, c)
	}
	slices.SortFunc(comps, func(a, b comp) int { return strings.Compare(a.Ref, b.Ref) })
	bom := map[string]any{
		"$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json", "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
		"metadata":   map[string]any{"timestamp": time.Unix(epoch, 0).UTC().Format(time.RFC3339), "component": root, "supplier": zelogx},
		"components": comps, "dependencies": append([]dep{rootDep}, deps...),
	}
	body, _ := json.Marshal(bom)
	h := sha256.Sum256(body) // 中身から決まる番号にして、作り直しても同じにする
	h[6], h[8] = h[6]&0x0f|0x80, h[8]&0x3f|0x80
	bom["serialNumber"] = fmt.Sprintf("urn:uuid:%x-%x-%x-%x-%x", h[:4], h[4:6], h[6:8], h[8:10], h[10:16])
	e := json.NewEncoder(os.Stdout)
	e.SetEscapeHTML(false)
	e.SetIndent("", "  ")
	if err := e.Encode(bom); err != nil {
		log.Fatal(err)
	}
}
