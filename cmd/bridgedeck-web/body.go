// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

package main

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"time"
)

const maxBody = 64 << 10

var bodyWait = 10 * time.Second

// bodies は、本文を先に全部受け取ってから、続きに渡す。送りかけて黙る相手を、ログインの前でも待ち続けないため。
// http.Server の ReadTimeout は使わない。答えに時間のかかる要求や、つないだままの画面にも効いてしまう。
func bodies(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ContentLength != 0 {
			c := http.NewResponseController(w)
			_ = c.SetReadDeadline(time.Now().Add(bodyWait))
			b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
			if err != nil {
				w.Header().Set("Connection", "close")
				code := http.StatusRequestTimeout
				if e := (*http.MaxBytesError)(nil); errors.As(err, &e) {
					code = http.StatusRequestEntityTooLarge
				}
				http.Error(w, "the request body was too large or too slow", code)
				return
			}
			_ = c.SetReadDeadline(time.Time{})
			r.Body = io.NopCloser(bytes.NewReader(b))
		}
		next.ServeHTTP(w, r)
	})
}
