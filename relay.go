package main

import (
	"bytes"
	"context"
	"crypto/subtle"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const defaultPath = "/v1/session"

type relay struct {
	path        string
	key         string
	slots       chan struct{}
	dial        func(context.Context, string) (tcpStream, error)
	openTimeout time.Duration
	idle        time.Duration
	packets     *packetRelay
}

func matchesVersion(header string) bool {
	format, params, err := mime.ParseMediaType(header)
	return err == nil && format == "application/nikto-tunnel" && params["version"] == "1"
}

func (s *relay) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	control := http.NewResponseController(w)
	if r.ProtoMajor == 1 {
		if err := control.EnableFullDuplex(); err != nil {
			http.Error(w, "Streaming unavailable", http.StatusInternalServerError)
			return
		}
	}
	w.Header().Set("Cache-Control", "no-store")
	auth := r.Header.Get("Authorization")
	isPacket := s.packets != nil && r.URL.Path == s.path+"/packet"
	if r.Method != http.MethodPost || (r.URL.Path != s.path && !isPacket) || r.URL.RawPath != "" ||
		r.URL.RawQuery != "" || !matchesVersion(r.Header.Get("Content-Type")) ||
		subtle.ConstantTimeCompare([]byte(auth), []byte("Bearer "+s.key)) != 1 {
		http.NotFound(w, r)
		return
	}
	if isPacket {
		s.packets.serve(w, r, control)
		return
	}
	if r.ProtoMajor == 1 {
		// An interrupted full-duplex body can leave the connection unreadable
		// for reuse. Keep HTTP/2 multiplexing and packet requests independent.
		w.Header().Set("Connection", "close")
	}
	select {
	case s.slots <- struct{}{}:
		defer func() { <-s.slots }()
	default:
		http.Error(w, "Service unavailable", http.StatusServiceUnavailable)
		return
	}

	deadline := time.Now().Add(s.openTimeout)
	if err := control.SetReadDeadline(deadline); err != nil {
		http.Error(w, "Streaming unavailable", http.StatusInternalServerError)
		return
	}
	kind, payload, err := readFrame(r.Body, make([]byte, maxTarget))
	if err != nil || kind != frameOpen {
		http.Error(w, "Invalid request", http.StatusBadRequest)
		return
	}
	if err := control.SetReadDeadline(time.Time{}); err != nil {
		http.Error(w, "Streaming unavailable", http.StatusInternalServerError)
		return
	}
	if err := control.SetWriteDeadline(deadline); err != nil {
		http.Error(w, "Streaming unavailable", http.StatusInternalServerError)
		return
	}

	openCtx, cancel := context.WithDeadline(r.Context(), deadline)
	target, err := s.dial(openCtx, string(payload))
	cancel()

	w.Header().Set("Content-Type", versionHeader)
	w.Header().Set("Cache-Control", "no-store, no-transform")
	w.Header().Set("X-Accel-Buffering", "no")
	out := streamWriter{Writer: w, flush: control.Flush}
	var scratch [3]byte
	if err != nil {
		_ = writeFrame(out, scratch[:], frameReject, nil)
		return
	}
	defer target.Close()
	if err := writeFrame(out, scratch[:], frameAccept, nil); err != nil {
		return
	}
	if err := control.SetWriteDeadline(time.Time{}); err != nil {
		return
	}

	_ = bridge(r.Context(), target, r.Body, out, s.idle, func() {
		now := time.Now()
		_ = control.SetReadDeadline(now)
		_ = control.SetWriteDeadline(now)
	})
}

func validEndpoint(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil ||
		u.Fragment != "" || u.RawQuery != "" || u.ForceQuery || u.RawPath != "" {
		return nil, errors.New("endpoint must be an HTTPS URL without credentials, percent escapes, query, or fragment")
	}
	if u.Path == "" || u.Path == "/" {
		u.Path = defaultPath
	}
	if !validPath(u.Path) {
		return nil, errors.New("endpoint path must be a plain absolute route")
	}
	return u, nil
}

func validPath(path string) bool {
	if !strings.HasPrefix(path, "/") || path == "/" || strings.HasSuffix(path, "/") || strings.Contains(path, "//") {
		return false
	}
	for _, c := range path {
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '/' && c != '-' && c != '_' {
			return false
		}
	}
	return true
}

var errStreamRejected = errors.New("stream request rejected")
var errStreamUnavailable = errors.New("stream session unavailable")

type relayStatusError struct {
	status int
	cause  error
}

func (e *relayStatusError) Error() string { return fmt.Sprintf("%v (HTTP %d)", e.cause, e.status) }
func (e *relayStatusError) Unwrap() error { return e.cause }

type relayClient struct {
	endpoint      *url.URL
	key           string
	socksPassword string
	http          *http.Client
	openTimeout   time.Duration
	idle          time.Duration
	mode          string
	packetUntil   atomic.Int64
}

type session struct {
	input  io.Reader
	output io.Writer
	stop   func()
	once   sync.Once
}

func (s *session) close() { s.once.Do(s.stop) }

type requestBody struct {
	io.Reader
	io.Closer
}

func (c *relayClient) open(ctx context.Context, target string) (*session, error) {
	switch c.mode {
	case "stream":
		return c.openStream(ctx, target, c.openTimeout)
	case "packet":
		return c.openPacket(ctx, target)
	}

	if time.Now().UnixNano() < c.packetUntil.Load() {
		s, err := c.openPacket(ctx, target)
		if err == nil || ctx.Err() != nil || errors.Is(err, errTarget) {
			return s, err
		}
		// The previous packet route may have recovered or changed.
		c.packetUntil.Store(0)
		return c.openStream(ctx, target, c.openTimeout)
	}

	s, err := c.openStream(ctx, target, min(c.openTimeout, 5*time.Second))
	var certErr *tls.CertificateVerificationError
	if err == nil || ctx.Err() != nil || errors.Is(err, errTarget) ||
		errors.Is(err, errStreamRejected) || errors.As(err, &certErr) {
		return s, err
	}
	s, packetErr := c.openPacket(ctx, target)
	if packetErr != nil {
		return nil, errors.Join(err, packetErr)
	}
	c.packetUntil.Store(time.Now().Add(90 * time.Second).UnixNano())
	return s, nil
}

func (c *relayClient) openStream(ctx context.Context, target string, wait time.Duration) (_ *session, returnedErr error) {
	if _, _, err := splitTarget(target); err != nil {
		return nil, err
	}
	initial := make([]byte, 3+len(target))
	var encoded bytes.Buffer
	if err := writeFrame(&encoded, initial, frameOpen, []byte(target)); err != nil {
		return nil, err
	}

	ctx, cancel := context.WithCancel(ctx)
	timeout := time.AfterFunc(wait, cancel)
	reader, writer := io.Pipe()
	defer func() {
		timeout.Stop()
		if returnedErr != nil {
			cancel()
			_ = reader.Close()
			_ = writer.Close()
		}
	}()

	body := requestBody{Reader: io.MultiReader(&encoded, reader), Closer: reader}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint.String(), body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.key)
	req.Header.Set("Content-Type", versionHeader)
	req.Header.Set("Cache-Control", "no-store, no-transform")
	response, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() {
		if returnedErr != nil {
			cancel()
			_ = response.Body.Close()
		}
	}()
	if response.StatusCode == http.StatusUnauthorized || response.StatusCode == http.StatusForbidden {
		return nil, &relayStatusError{status: response.StatusCode, cause: errStreamRejected}
	}
	if response.StatusCode != http.StatusOK || !matchesVersion(response.Header.Get("Content-Type")) {
		return nil, &relayStatusError{status: response.StatusCode, cause: errStreamUnavailable}
	}
	kind, _, err := readFrame(response.Body, nil)
	if err != nil {
		return nil, err
	}
	if kind != frameAccept {
		return nil, errTarget
	}
	if !timeout.Stop() {
		return nil, errors.New("relay handshake timed out")
	}
	return &session{
		input: response.Body, output: writer, stop: func() {
			cancel()
			_ = writer.Close()
			_ = response.Body.Close()
		},
	}, nil
}
