package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"sync/atomic"
	"time"
)

const appProbeURL = "https://example.com/"
const appPageLimit = 1024 * 1024

type appCommand struct {
	Action      string `json:"action"`
	Endpoint    string `json:"endpoint"`
	Key         string `json:"key"`
	Certificate string `json:"certificate"`
	Mode        string `json:"mode"`
	URL         string `json:"url"`
}

type appResult struct {
	OK        bool       `json:"ok"`
	Status    int        `json:"status,omitempty"`
	ElapsedMS int64      `json:"elapsedMs"`
	URL       string     `json:"url,omitempty"`
	MIME      string     `json:"mime,omitempty"`
	Charset   string     `json:"charset,omitempty"`
	Body      []byte     `json:"body,omitempty"`
	Error     string     `json:"error,omitempty"`
	Stage     string     `json:"stage,omitempty"`
	Reason    string     `json:"reason,omitempty"`
	Checks    []appCheck `json:"checks,omitempty"`
}

func appCoreCommand(ctx context.Context, in io.Reader, out io.Writer) error {
	input := bufio.NewScanner(in)
	input.Buffer(make([]byte, 4096), 128*1024)
	output := json.NewEncoder(out)
	if !input.Scan() {
		return input.Err()
	}
	var setup appCommand
	if json.Unmarshal(input.Bytes(), &setup) != nil || setup.Action != "connect" {
		return output.Encode(appResult{Error: "invalid app profile"})
	}
	var random [32]byte
	if _, err := rand.Read(random[:]); err != nil {
		return output.Encode(appResult{Error: "local password generation failed"})
	}
	password := hex.EncodeToString(random[:])
	embedded, err := startEmbeddedClient(setup.Endpoint, setup.Key, setup.Certificate, setup.Mode, password)
	if err != nil {
		return output.Encode(appResult{Error: err.Error()})
	}
	defer embedded.stop()
	httpClient := appPageClient(embedded.address.String(), password)
	defer httpClient.CloseIdleConnections()

	probe := appFetch(ctx, httpClient, http.MethodHead, appProbeURL)
	if !probe.OK {
		probe.Checks = checkAppConnection(ctx, embedded, probe)
	}
	if err := output.Encode(probe); err != nil || !probe.OK {
		return err
	}
	for input.Scan() {
		var cmd appCommand
		var reply appResult
		switch {
		case json.Unmarshal(input.Bytes(), &cmd) != nil:
			reply = appResult{Error: "invalid request"}
		case cmd.Action == "open":
			reply = appFetch(ctx, httpClient, http.MethodGet, cmd.URL)
		case cmd.Action == "quit":
			return nil
		default:
			reply = appResult{Error: "unsupported request"}
		}
		if err := output.Encode(reply); err != nil {
			return err
		}
	}
	return input.Err()
}

func appPageClient(address, password string) *http.Client {
	proxy := &url.URL{Scheme: "socks5h", Host: address, User: url.UserPassword("nikto", password)}
	return &http.Client{
		Transport: &http.Transport{
			Proxy:             http.ProxyURL(proxy),
			DialContext:       (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
			ForceAttemptHTTP2: true, MaxResponseHeaderBytes: 64 * 1024,
			IdleConnTimeout: 30 * time.Second, TLSHandshakeTimeout: 12 * time.Second,
			TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
		},
		Timeout: 25 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 6 || !validAppURL(req.URL) {
				return errors.New("HTTPS redirect rejected")
			}
			return nil
		},
	}
}

func validAppURL(u *url.URL) bool {
	return u.Scheme == "https" && u.Hostname() != "" && u.User == nil &&
		u.Opaque == "" && len(u.String()) <= 4096
}

func appFetch(ctx context.Context, client *http.Client, method, address string) appResult {
	u, err := url.Parse(address)
	if err != nil || !validAppURL(u) {
		return appResult{Error: "enter a valid HTTPS address"}
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), nil)
	if err != nil {
		return appResult{Error: "cannot create request"}
	}
	req.Header.Set("Cache-Control", "no-cache")
	req.Header.Set("Accept", "text/html,application/xhtml+xml,text/plain")
	var tlsStarted, tlsReady atomic.Bool
	req = req.WithContext(httptrace.WithClientTrace(req.Context(), &httptrace.ClientTrace{
		TLSHandshakeStart: func() { tlsStarted.Store(true) },
		TLSHandshakeDone: func(_ tls.ConnectionState, err error) {
			if err == nil {
				tlsReady.Store(true)
			}
		},
	}))
	start := time.Now()
	response, err := client.Do(req)
	if err != nil {
		// Avoid showing URLs containing private query parameters in error text.
		stage := "tunnel"
		if tlsReady.Load() {
			stage = "destination_http"
		} else if tlsStarted.Load() {
			stage = "destination_tls"
		}
		return appResult{Error: "HTTPS request failed through the relay", Stage: stage, Reason: appFailureReason(err)}
	}
	defer response.Body.Close()
	result := appResult{
		Status: response.StatusCode, URL: response.Request.URL.String(),
		ElapsedMS: time.Since(start).Milliseconds(),
	}
	result.OK = response.StatusCode >= 200 && response.StatusCode < 300
	if !result.OK {
		result.Error = "destination returned an HTTP error"
		result.Stage = "destination_http"
		result.Reason = "http_status"
		return result
	}
	if method == http.MethodHead {
		return result
	}

	format, params, _ := mime.ParseMediaType(response.Header.Get("Content-Type"))
	switch format {
	case "text/html", "application/xhtml+xml", "text/plain":
		result.MIME = format
		result.Charset = params["charset"]
	default:
		result.OK = false
		result.Error = "destination did not return an HTML or text page"
		return result
	}
	result.Body, err = io.ReadAll(io.LimitReader(response.Body, appPageLimit+1))
	result.ElapsedMS = time.Since(start).Milliseconds()
	if err != nil || len(result.Body) > appPageLimit {
		result.OK = false
		result.Body = nil
		result.Error = "page exceeds the preview limit or was interrupted"
	}
	return result
}
