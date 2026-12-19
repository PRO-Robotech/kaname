// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"net/mail"
	"net/textproto"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/config"
	"github.com/PRO-Robotech/kaname/internal/clients"
	"github.com/PRO-Robotech/kaname/internal/observability/metrics"
)

// MAIL-05. Смотрим письмо на стороне SMTP и исход в реальной экспозиции.
// На одном и том же узле пропуск корня доверия должен оборвать STARTTLS
// до передачи адреса и тела письма.
func TestInviteMailStartTLSReceiver(t *testing.T) {
	dir := t.TempDir()
	writeSelfSignedCert(t, dir)
	anchor := filepath.Join(dir, "tls.crt")
	cert, err := tls.LoadX509KeyPair(anchor, filepath.Join(dir, "tls.key"))
	require.NoError(t, err)
	for _, tc := range []struct{ name, bundle string }{
		{"missing_anchor", ""}, {"private_anchor", anchor},
	} {
		t.Run(tc.name, func(t *testing.T) {
			listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
			require.NoError(t, err)
			defer func() { _ = listener.Close() }()
			deadline := time.Now().Add(10 * time.Second)
			require.NoError(t, listener.SetDeadline(deadline))
			relay, err := buildMailRelay(config.InviteMailConfig{
				Relay: listener.Addr().String(), From: "kaname@example.invalid",
				TLSMode: "starttls", CABundleFile: tc.bundle,
			})
			require.NoError(t, err)
			ctx, cancel := context.WithDeadline(t.Context(), deadline)
			defer cancel()
			reg := metrics.NewRegistry()
			send := clients.NewInviteMailApplier(clients.NewInviteMailSender(relay), reg.InviteMailRecorder(), nil)
			result := make(chan error, 1)
			const recipient = "invited@example.invalid"
			go func() {
				result <- send(ctx, clients.EventInviteMailSend, clients.MailEvent{To: recipient, AccountID: "test-account"})
			}()
			conn, err := listener.Accept()
			require.NoError(t, err)
			defer func() { _ = conn.Close() }()
			require.NoError(t, conn.SetDeadline(deadline))
			peer := textproto.NewConn(conn)
			expect := func(prefix string) {
				t.Helper()
				line, err := peer.ReadLine()
				require.NoError(t, err)
				require.True(t, strings.HasPrefix(line, prefix), "ожидали %q, получили %q", prefix, line)
			}
			require.NoError(t, peer.PrintfLine("220 localhost ESMTP"))
			expect("EHLO ")
			require.NoError(t, peer.PrintfLine("250-localhost"))
			require.NoError(t, peer.PrintfLine("250 STARTTLS"))
			expect("STARTTLS")
			require.NoError(t, peer.PrintfLine("220 ready"))
			secure := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
			err = secure.HandshakeContext(ctx)
			sent, misconfigured := "0", "1"
			if tc.bundle == "" {
				require.Error(t, err)
				require.Error(t, <-result)
			} else {
				require.NoError(t, err)
				peer = textproto.NewConn(secure)
				expect("EHLO ")
				require.NoError(t, peer.PrintfLine("250 localhost"))
				expect("MAIL FROM:<kaname@example.invalid>")
				require.NoError(t, peer.PrintfLine("250 sender"))
				expect("RCPT TO:<" + recipient + ">")
				require.NoError(t, peer.PrintfLine("250 recipient"))
				expect("DATA")
				require.NoError(t, peer.PrintfLine("354 send message"))
				raw, err := peer.ReadDotBytes()
				require.NoError(t, err)
				message, err := mail.ReadMessage(bytes.NewReader(raw))
				require.NoError(t, err)
				require.Contains(t, message.Header.Get("To"), recipient)
				require.NotEmpty(t, message.Header.Get("Subject"))
				require.Contains(t, string(raw), "Вас пригласили")
				require.NoError(t, peer.PrintfLine("250 queued"))
				expect("QUIT")
				require.NoError(t, peer.PrintfLine("221 bye"))
				require.NoError(t, <-result)
				sent, misconfigured = "1", "0"
			}
			rec := httptest.NewRecorder()
			reg.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
			require.Equal(t, http.StatusOK, rec.Code)
			for outcome, want := range map[string]string{
				clients.InviteMailOutcomeSent: sent, clients.InviteMailOutcomeMisconfigured: misconfigured,
				clients.InviteMailOutcomeTransient: "0",
			} {
				require.Contains(t, rec.Body.String(), metrics.InviteMailOutcomesMetric+`{outcome="`+outcome+`"} `+want+"\n")
			}
		})
	}
}
