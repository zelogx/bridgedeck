// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

package connect

import (
	"archive/zip"
	"bytes"
	_ "embed"
	"encoding/json"
	"regexp"
	"strings"
	"time"
)

//go:embed bundle/index.js
var relay []byte

//go:embed bundle/icon.png
var icon []byte

// Target は、つなぐ相手と、つながらないときに答える写し。
type Target struct {
	Node     string                     // PVE のノード名。複数のホストを入れても区別できるように使う
	Host     string                     // ブラウザで開いているのと同じ名前
	Port     string                     //
	Name     string                     // 証明書の名前
	CA       string                     // PVE の認証局（PEM）。証明書が更新されても、つなぎ直さなくてよい
	Token    string                     //
	Version  string                     // Bridgedeck の版
	Offline  map[string]json.RawMessage // メソッド → 答え
	Versions []string                   // 話せる MCP の版
}

type tool struct {
	Name        string `json:"name"`
	Description string `json:"description"`
}

var (
	unsafe = regexp.MustCompile(`[^a-z0-9-]+`)
	semver = regexp.MustCompile(`^\d+\.\d+\.\d+`)
)

func slug(s string) string {
	return strings.Trim(unsafe.ReplaceAllString(strings.ToLower(s), "-"), "-")
}

// File は、ダウンロードするときの名前。
func (t Target) File() string { return "bridgedeck-" + slug(t.Node) + ".mcpb" }

// Bundle は、Claude のアプリに入れる .mcpb（ZIP）を作る。合言葉が入っているので、作った後は保存しない。
func (t Target) Bundle(now time.Time) ([]byte, error) {
	v := semver.FindString(t.Version)
	if v == "" {
		v = "0.0.0"
	}
	manifest := map[string]any{
		"manifest_version": "0.3", "name": "bridgedeck-" + slug(t.Node), "display_name": "Bridgedeck (" + t.Node + ")", "version": v,
		"description": "Find out why VMs and containers on the Proxmox VE host " + t.Node + " cannot connect. View only: it cannot change anything.",
		"author":      map[string]string{"name": "Zelogx", "url": "https://github.com/zelogx/bridgedeck"},
		"license":     "AGPL-3.0-only", "icon": "icon.png",
		"server": map[string]any{"type": "node", "entry_point": "server/index.js",
			"mcp_config": map[string]any{"command": "node", "args": []string{"${__dirname}/server/index.js"}, "env": map[string]string{}}},
		"tools": []tool{{"diagnose", "Find where connections stop"}, {"network", "List guest NICs, networks and host routes"}, {"explain", "How the numbers are counted"}},
		"compatibility": map[string]any{"platforms": []string{"darwin", "win32", "linux"},
			"runtimes": map[string]string{"node": ">=16.0.0"}},
	}
	conn := map[string]any{"host": t.Host, "port": t.Port, "name": t.Name, "ca": t.CA, "token": t.Token, "offline": t.Offline, "versions": t.Versions}
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	add := func(name string, data []byte) error {
		w, err := z.CreateHeader(&zip.FileHeader{Name: name, Method: zip.Deflate, Modified: now})
		if err == nil {
			_, err = w.Write(data)
		}
		return err
	}
	for _, x := range []struct {
		name string
		v    any
	}{{"manifest.json", manifest}, {"server/connection.json", conn}} {
		j, err := json.MarshalIndent(x.v, "", "  ")
		if err != nil {
			return nil, err
		}
		if err := add(x.name, j); err != nil {
			return nil, err
		}
	}
	if err := add("server/index.js", relay); err != nil {
		return nil, err
	}
	if err := add("icon.png", icon); err != nil {
		return nil, err
	}
	if err := z.Close(); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}
