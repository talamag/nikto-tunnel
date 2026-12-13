package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"runtime"
	"sync/atomic"
	"syscall"
	"time"
)

type appCheck struct {
	Stage  string `json:"stage"`
	Reason string `json:"reason"`
	Status int    `json:"status,omitempty"`
}

func appFailureReason(err error) string {
	var dns *net.DNSError
	var cert *tls.CertificateVerificationError
	var unknownAuthority x509.UnknownAuthorityError
	var network net.Error
	switch {
	case err == nil:
		return "ok"
	case errors.As(err, &dns):
		return "dns"
	case errors.As(err, &cert), errors.As(err, &unknownAuthority):
		return "certificate"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "refused"
	case errors.Is(err, syscall.ECONNRESET):
		return "reset"
	case errors.Is(err, syscall.ENETUNREACH), errors.Is(err, syscall.EHOSTUNREACH):
		return "unreachable"
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &network) && network.Timeout():
		return "timeout"
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return "closed"
	case errors.Is(err, errTarget):
		return "target_rejected"
	case errors.Is(err, errPacketUnavailable), errors.Is(err, errStreamRejected), errors.Is(err, errStreamUnavailable):
		return "session_unavailable"
	}
	// Winsock returns its socket-specific error values rather than POSIX errno.
	if runtime.GOOS == "windows" {
		var errno syscall.Errno
		if errors.As(err, &errno) {
			switch errno {
			case 10051, 10065:
				return "unreachable"
			case 10054:
				return "reset"
			case 10060:
				return "timeout"
			case 10061:
				return "refused"
			}
		}
	}
	return "failed"
}

// A fresh, unauthenticated HEAD checks the path to the relay. A 404 is normal
// for this request. The key is used only by the regular session protocol.
func checkRelayHTTPS(ctx context.Context, client *embeddedClient) ([]appCheck, bool) {
	ctx, cancel := context.WithTimeout(ctx, 7*time.Second)
	defer cancel()
	var tcpReady, tlsReady atomic.Bool
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		ConnectDone: func(_, _ string, err error) {
			if err == nil {
				tcpReady.Store(true)
			}
		},
		TLSHandshakeDone: func(_ tls.ConnectionState, err error) {
			if err == nil {
				tlsReady.Store(true)
			}
		},
	})
	request, err := http.NewRequestWithContext(ctx, http.MethodHead, client.relay.endpoint.String(), nil)
	if err != nil {
		return []appCheck{{Stage: "relay_http", Reason: appFailureReason(err)}}, false
	}
	httpClient := httpClient(client.tls.Clone())
	defer httpClient.CloseIdleConnections()
	reached, err := httpClient.Do(request)
	if err == nil {
		reached.Body.Close()
		return []appCheck{
			{Stage: "relay_tcp", Reason: "ok"},
			{Stage: "relay_tls", Reason: "ok"},
			{Stage: "relay_http", Reason: "ok", Status: reached.StatusCode},
		}, true
	}
	checks := make([]appCheck, 0, 3)
	reason := appFailureReason(err)
	if reason == "dns" {
		return append(checks, appCheck{Stage: "relay_dns", Reason: reason}), false
	}
	if !tcpReady.Load() {
		return append(checks, appCheck{Stage: "relay_tcp", Reason: reason}), false
	}
	checks = append(checks, appCheck{Stage: "relay_tcp", Reason: "ok"})
	if !tlsReady.Load() {
		return append(checks, appCheck{Stage: "relay_tls", Reason: reason}), false
	}
	checks = append(checks, appCheck{Stage: "relay_tls", Reason: "ok"})
	return append(checks, appCheck{Stage: "relay_http", Reason: reason}), false
}

func checkAppConnection(ctx context.Context, client *embeddedClient, failure appResult) []appCheck {
	if failure.Stage == "destination_tls" || failure.Stage == "destination_http" {
		// TLS to the destination can only start after SOCKS CONNECT succeeds.
		return []appCheck{
			{Stage: "tunnel", Reason: "ok"},
			{Stage: failure.Stage, Reason: failure.Reason, Status: failure.Status},
		}
	}
	checks, reached := checkRelayHTTPS(ctx, client)
	if !reached {
		return checks
	}
	openCtx, cancel := context.WithTimeout(ctx, 7*time.Second)
	defer cancel()
	session, err := client.relay.open(openCtx, "example.com:443")
	if err == nil {
		session.close()
		return append(checks,
			appCheck{Stage: "tunnel_recheck", Reason: "ok"},
			appCheck{Stage: "destination_probe", Reason: failure.Reason},
		)
	}
	check := appCheck{Stage: "tunnel_recheck", Reason: appFailureReason(err)}
	var status *relayStatusError
	if errors.As(err, &status) {
		check.Status = status.status
	}
	return append(checks, check)
}
