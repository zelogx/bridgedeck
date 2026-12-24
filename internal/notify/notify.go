// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

// Package notify は、準備ができたことを systemd に知らせる（Type=notify）。
package notify

import (
	"net"
	"os"
)

// Ready は、NOTIFY_SOCKET がなければ何もしない。
func Ready() {
	name := os.Getenv("NOTIFY_SOCKET")
	if name == "" {
		return
	}
	c, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: name, Net: "unixgram"})
	if err != nil {
		return
	}
	defer c.Close()
	_, _ = c.Write([]byte("READY=1"))
}
