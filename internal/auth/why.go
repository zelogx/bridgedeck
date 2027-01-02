// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

package auth

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log"
	"net"
	"net/url"
	"syscall"
	"time"
)

// outage は、PVE に聞けなかった理由。ログインする前の人にも見せるので、決まった文だけにする。元のエラーはログにだけ書く。
type outage string

func (o outage) Error() string { return string(o) }

const (
	errReach        outage = "cannot reach the PVE API"
	errCert         outage = "cannot verify the certificate of PVE. Bridgedeck trusts only certificates issued by PVE itself. This happens if port 8006 uses your own certificate, such as Let's Encrypt"
	errRefused      outage = "nothing answers on port 8006 of this host. Check that pveproxy is running"
	errSlow         outage = "PVE did not answer in time. Check that pveproxy and pvedaemon are running"
	errClosed       outage = "PVE closed the connection without an answer. If /etc/default/pveproxy limits who can connect, allow 127.0.0.1"
	errUnauthorized outage = "PVE did not accept the API token of Bridgedeck"
	errDaemon       outage = "pveproxy answered, but could not reach the service behind it. Check that pvedaemon is running"
	errStatus       outage = "PVE returned an error"
	errForm         outage = "PVE gave an answer that Bridgedeck cannot read"
)

// why は、つなげなかったときのエラーを、利用者に見せる理由に分ける。
func why(err error) outage {
	var cert *tls.CertificateVerificationError
	var n net.Error
	switch {
	case errors.As(err, &cert):
		return errCert
	case errors.Is(err, syscall.ECONNREFUSED):
		return errRefused
	case errors.As(err, &n) && n.Timeout():
		return errSlow
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF), errors.Is(err, syscall.ECONNRESET), errors.Is(err, syscall.EPIPE):
		return errClosed
	}
	return errReach
}

// fail は、理由と元のエラーをログに残して、理由だけを返す。
// ログイン画面を開くだけで呼べるので、同じ理由は 1 分に 1 回しか書かない。
func (p *PVE) fail(o outage, err error) error {
	if errors.Is(err, context.Canceled) { // 画面が閉じられただけ
		return o
	}
	var u *url.Error
	if errors.As(err, &u) { // 聞いた先のパスには、ユーザー名が入ることがある
		err = u.Err
	}
	now := time.Now()
	if t, ok := p.logged.Load(o); !ok || now.Sub(t.(time.Time)) >= time.Minute {
		p.logged.Store(o, now)
		log.Printf("PVE API: %s (%q)", string(o), err.Error())
	}
	return o
}

// told は、利用者に見せる文。理由が分からないときは other。
func told(err error, other string) string {
	var o outage
	if errors.As(err, &o) {
		return string(o)
	}
	return other
}
