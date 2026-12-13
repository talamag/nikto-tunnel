package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"time"
)

type probeResult struct {
	Stage        string `json:"stage"`
	OK           bool   `json:"ok"`
	Details      string `json:"details,omitempty"`
	Milliseconds int64  `json:"ms"`
}

func reportProbe(stage string, start time.Time, details string, err error) {
	if err != nil {
		details = err.Error()
	}
	_ = json.NewEncoder(os.Stdout).Encode(probeResult{
		Stage: stage, OK: err == nil, Details: details, Milliseconds: time.Since(start).Milliseconds(),
	})
}

func diagnoseCommand(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("diagnose", flag.ContinueOnError)
	endpoint := fs.String("endpoint", "", "your relay HTTPS URL")
	pinned := fs.String("relay-ip", "", "test this known address independently of the DNS result")
	caFile := fs.String("ca-file", "", "additional trusted CA certificate")
	timeout := fs.Duration("timeout", 4*time.Second, "maximum time for each step")
	if err := parseFlags(fs, args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if *timeout < 100*time.Millisecond || *timeout > time.Minute {
		return errors.New("diagnose timeout must be between 100ms and 1m")
	}
	u, err := validEndpoint(*endpoint)
	if err != nil {
		return err
	}
	var explicit netip.Addr
	if *pinned != "" {
		explicit, err = netip.ParseAddr(*pinned)
		if err != nil || explicit.Zone() != "" {
			return errors.New("relay-ip must be an IP address")
		}
	}
	config, err := clientTLSConfig(*caFile)
	if err != nil {
		return err
	}
	config.ServerName = u.Hostname()
	config.NextProtos = []string{"h2", "http/1.1"}

	start := time.Now()
	lookupCtx, cancel := context.WithTimeout(ctx, *timeout)
	ips, dnsErr := net.DefaultResolver.LookupNetIP(lookupCtx, "ip", u.Hostname())
	cancel()
	reportProbe("dns", start, fmt.Sprint(ips), dnsErr)
	if explicit.IsValid() {
		ips = []netip.Addr{explicit}
	}

	port := u.Port()
	if port == "" {
		port = "443"
	}
	var checked int
	for _, ip := range ips {
		if checked >= 4 {
			break
		}
		if !explicit.IsValid() && !isPublic(ip) && u.Hostname() != ip.String() {
			fmt.Fprintf(os.Stderr, "Skipped non-public DNS answer %s. Use -relay-ip for an address you own.\n", ip)
			continue
		}
		checked++
		if diagnoseAddress(ctx, ip, port, u.String(), config, *timeout) {
			return nil
		}
	}
	return errors.New("no successful HTTPS request during this measurement")
}

func diagnoseAddress(ctx context.Context, ip netip.Addr, port, endpoint string, tlsConfig *tls.Config, timeout time.Duration) bool {
	dialer := &net.Dialer{Timeout: timeout}
	address := net.JoinHostPort(ip.String(), port)
	start := time.Now()
	conn, err := dialer.DialContext(ctx, "tcp", address)
	reportProbe("tcp", start, address, err)
	if err != nil {
		return false
	}
	client := tls.Client(conn, tlsConfig)
	start = time.Now()
	handshake, cancel := context.WithTimeout(ctx, timeout)
	err = client.HandshakeContext(handshake)
	cancel()
	reportProbe("tls", start, client.ConnectionState().NegotiatedProtocol, err)
	_ = client.Close()
	if err != nil {
		return false
	}

	requestCtx, stop := context.WithTimeout(ctx, timeout)
	defer stop()
	req, err := http.NewRequestWithContext(requestCtx, http.MethodHead, endpoint, nil)
	if err != nil {
		return false
	}
	h := httpClient(tlsConfig)
	defer h.CloseIdleConnections()
	pinClient(h, ip, timeout)
	start = time.Now()
	res, err := h.Do(req)
	if err != nil {
		reportProbe("http", start, "", err)
		return false
	}
	_ = res.Body.Close()
	// The relay deliberately returns 404 to unauthenticated HEAD requests.
	// Receiving a status proves the HTTP path, not an authenticated session.
	reportProbe("http", start, "HTTP "+strconv.Itoa(res.StatusCode), nil)
	return true
}
