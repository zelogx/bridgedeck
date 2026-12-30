// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

package main

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// テナントの管理者（自分のプールと SDN ゾーンだけの PVEAdmin。MSL Setup が渡す形）は、入れない。
// 図には、ほかのテナントとホストの網が出るため。キャプチャとブロックのグループに入れてあっても同じ。
// testdata は、PVE 9 の get_effective_permissions に、その権限を計算させたもの。
func TestTenantAdminStaysOut(t *testing.T) {
	g := newRig(t)
	b, err := os.ReadFile("testdata/tenant-permissions.json")
	if err == nil {
		err = json.Unmarshal(b, &g.pve.perms)
	}
	if err != nil || len(g.pve.perms) != 3 {
		t.Fatal(err, len(g.pve.perms))
	}
	for _, group := range []string{"", "bridgedeck-view", "bridgedeck-capture", "bridgedeck-block"} {
		for _, u := range []string{"pj01Admin@pve", "mixed@pve"} { // mixed: 全 VM を操作できるが、ホストは見られない
			g.pve.groups[u] = group
			st, body, c := g.login(u, "good", "")
			if st != 403 || c != "" {
				t.Errorf("%s（%s）が入れた: %d %s", u, group, st, body)
			}
			for _, x := range []string{"192.168", "vmbr", "guests", "8.8.8"} {
				if strings.Contains(body, x) {
					t.Error("断る答えに、構成が入っている", body)
				}
			}
		}
	}
	if st, _, _ := g.login("aud@pve", "good", ""); st != 403 { // 全体を見られても、入れていなければ開けない
		t.Error(st)
	}
	g.pve.groups["aud@pve"] = "bridgedeck-view"
	if st, body, _ := g.login("aud@pve", "good", ""); st != 200 {
		t.Error(st, body)
	}
}
