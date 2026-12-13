package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const testKey = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

const echoTarget = "target.example:443"

func listenLocal(t *testing.T) *net.TCPListener {
	t.Helper()
	l, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	return l
}

func echoServer(t *testing.T) string {
	t.Helper()
	l := listenLocal(t)
	go func() {
		for {
			c, err := l.AcceptTCP()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(15 * time.Second))
				if _, err := io.WriteString(c, "READY"); err != nil {
					return
				}
				if _, err := io.Copy(c, c); err == nil {
					_, _ = io.WriteString(c, "DONE")
				}
			}()
		}
	}()
	return l.Addr().String()
}

type testRelay struct {
	client      *relayClient
	certificate *x509.Certificate
	dials       atomic.Int64
	flushed     func(w http.ResponseWriter, r *http.Request, next http.Handler)
}

func startTestRelay(t *testing.T, target string, h2 bool, mode string,
	middleware func(w http.ResponseWriter, r *http.Request, next http.Handler),
) *testRelay {
	t.Helper()
	rt := &testRelay{flushed: middleware}
	r := &relay{
		path: defaultPath, key: testKey, slots: make(chan struct{}, 32),
		openTimeout: 3 * time.Second, idle: 6 * time.Second,
		dial: func(ctx context.Context, address string) (tcpStream, error) {
			if address != echoTarget {
				return nil, errTarget
			}
			rt.dials.Add(1)
			c, err := (&net.Dialer{}).DialContext(ctx, "tcp", target)
			if err != nil {
				return nil, err
			}
			return c.(*net.TCPConn), nil
		},
	}
	r.packets = newPacketRelay(r)
	ctx, cancel := context.WithCancel(context.Background())
	go r.packets.sweep(ctx)
	t.Cleanup(cancel)
	var rightProto atomic.Bool
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		want := 1
		if h2 {
			want = 2
		}
		if req.ProtoMajor == want && req.TLS.Version == tls.VersionTLS13 {
			rightProto.Store(true)
		}
		if middleware != nil {
			middleware(w, req, r)
			return
		}
		r.ServeHTTP(w, req)
	}))
	server.EnableHTTP2 = h2
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
	server.StartTLS()
	rt.certificate = server.Certificate()
	t.Cleanup(func() {
		server.Close()
		if !rightProto.Load() {
			t.Error("expected HTTPS protocol was never negotiated")
		}
	})
	trusted := x509.NewCertPool()
	trusted.AddCert(server.Certificate())
	h := httpClient(&tls.Config{MinVersion: tls.VersionTLS13, RootCAs: trusted})
	t.Cleanup(h.CloseIdleConnections)
	endpoint, err := validEndpoint(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	rt.client = &relayClient{
		endpoint: endpoint, key: testKey, http: h, mode: mode,
		openTimeout: 3 * time.Second, idle: 6 * time.Second,
	}
	return rt
}

func startSOCKSTest(t *testing.T, c *relayClient) string {
	t.Helper()
	l := listenLocal(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = serveSOCKS(ctx, l, c, 32)
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(4 * time.Second):
			t.Error("SOCKS sessions did not terminate on shutdown")
		}
	})
	return l.Addr().String()
}

func socksConnect(address, host string) (*net.TCPConn, error) {
	return socksConnectWithPassword(address, host, "")
}

func socksConnectWithPassword(address, host, password string) (*net.TCPConn, error) {
	client, err := net.DialTimeout("tcp4", address, 2*time.Second)
	if err != nil {
		return nil, err
	}
	c := client.(*net.TCPConn)
	_ = c.SetDeadline(time.Now().Add(14 * time.Second))
	success := false
	defer func() {
		if !success {
			_ = c.Close()
		}
	}()
	var method byte
	if password != "" {
		method = 2
	}
	if _, err := c.Write([]byte{5, 1, method}); err != nil {
		return nil, err
	}
	var choice [2]byte
	if _, err := io.ReadFull(c, choice[:]); err != nil || choice != [2]byte{5, method} {
		return nil, errors.New("bad SOCKS method selection")
	}
	if password != "" {
		auth := append([]byte("\x01\x05nikto"), byte(len(password)))
		if _, err := c.Write(append(auth, password...)); err != nil {
			return nil, err
		}
		if _, err := io.ReadFull(c, choice[:]); err != nil || choice != [2]byte{1, 0} {
			return nil, errors.New("SOCKS authentication failed")
		}
	}
	request := []byte{5, 1, 0, 3, byte(len(host))}
	request = append(request, host...)
	request = append(request, 1, 187) // 443
	if _, err := c.Write(request); err != nil {
		return nil, err
	}
	var reply [10]byte
	if _, err := io.ReadFull(c, reply[:]); err != nil {
		return nil, err
	}
	if reply[1] != socksSucceeded {
		return nil, errors.New("SOCKS CONNECT failed")
	}
	success = true
	return c, nil
}

func TestEmbeddedClient(t *testing.T) {
	const password = "dec9ecb7edce77dbb2db71945667b1f4"
	for _, mode := range []string{"auto", "stream", "packet"} {
		t.Run(mode, func(t *testing.T) {
			testRelay := startTestRelay(t, echoServer(t), true, mode, nil)
			cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: testRelay.certificate.Raw})
			client, err := startEmbeddedClient(testRelay.client.endpoint.String(), testKey, string(cert), mode, password)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(client.stop)
			address := client.address.String()
			for _, credential := range []string{"", "wrong"} {
				conn, err := socksConnectWithPassword(address, "target.example", credential)
				if err == nil {
					conn.Close()
					t.Fatal("local proxy allowed access without correct credentials")
				}
			}
			if testRelay.dials.Load() != 0 {
				t.Fatal("relay received a connection from an unauthenticated local app")
			}
			conn, err := socksConnectWithPassword(address, "target.example", password)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			var banner [5]byte
			if _, err := io.ReadFull(conn, banner[:]); err != nil || string(banner[:]) != "READY" {
				t.Fatalf("did not receive destination data: %q, %v", banner, err)
			}
			client.stop()
			if _, err := conn.Read(banner[:]); err == nil {
				t.Fatal("closing the client left the proxy connection active")
			}
		})
	}
}

func exerciseSOCKS(address string, payload []byte) error {
	c, err := socksConnect(address, "target.example")
	if err != nil {
		return err
	}
	defer c.Close()
	var banner [5]byte
	if _, err := io.ReadFull(c, banner[:]); err != nil || string(banner[:]) != "READY" {
		return errors.New("target banner failed before upload")
	}
	writing := make(chan error, 1)
	go func() {
		if _, err := io.Copy(c, bytes.NewReader(payload)); err != nil {
			writing <- err
			return
		}
		writing <- c.CloseWrite()
	}()
	got, readErr := io.ReadAll(io.LimitReader(c, int64(len(payload))+5))
	if readErr != nil {
		_ = c.Close()
	}
	if err := errors.Join(readErr, <-writing); err != nil {
		return err
	}
	if len(got) != len(payload)+4 || string(got[len(payload):]) != "DONE" ||
		sha256.Sum256(got[:len(payload)]) != sha256.Sum256(payload) {
		return errors.New("echo content, size, or half-close mismatch")
	}
	return nil
}

func TestEndToEndModes(t *testing.T) {
	for _, spec := range []struct {
		name string
		h2   bool
		mode string
	}{
		{"http2-stream", true, "stream"},
		{"http1-stream", false, "stream"},
		{"http2-packet", true, "packet"},
		{"http1-packet", false, "packet"},
	} {
		t.Run(spec.name, func(t *testing.T) {
			rt := startTestRelay(t, echoServer(t), spec.h2, spec.mode, nil)
			address := startSOCKSTest(t, rt.client)
			payload := bytes.Repeat([]byte("abcdefghijklmnop"), 64*1024)
			if err := exerciseSOCKS(address, payload); err != nil {
				t.Fatal(err)
			}
			if rt.dials.Load() != 1 {
				t.Fatalf("created %d target connections, want one", rt.dials.Load())
			}
		})
	}
}

func TestAutomaticFallbackAndReplay(t *testing.T) {
	var failedStream, changedUpload, changedDownload atomic.Int32
	rt := startTestRelay(t, echoServer(t), true, "auto", func(w http.ResponseWriter, r *http.Request, next http.Handler) {
		if r.URL.Path == defaultPath {
			failedStream.Add(1)
			http.Error(w, "simulated streaming gateway failure", http.StatusGatewayTimeout)
			return
		}
		if r.URL.Path != defaultPath+"/packet" {
			t.Error("unexpected tunnel path")
			http.NotFound(w, r)
			return
		}
		body, err := io.ReadAll(r.Body)
		if err != nil || len(body) == 0 {
			t.Error("missing packet request")
			return
		}
		_ = r.Body.Close()
		r.Body = io.NopCloser(bytes.NewReader(body))
		var counter *atomic.Int32
		switch packetOp(body[0]) {
		case packetUp:
			counter = &changedUpload
		case packetDown:
			counter = &changedDownload
		}
		if counter != nil && counter.CompareAndSwap(0, 1) {
			// Invoke the real handler and then replace the completed response.
			// The exact request must be replayed without a duplicate target write.
			rec := httptest.NewRecorder()
			next.ServeHTTP(rec, r)
			if rec.Code != http.StatusOK {
				t.Errorf("expected processed packet, got HTTP %d", rec.Code)
			}
			http.Error(w, "simulated response loss", http.StatusBadGateway)
			return
		}
		next.ServeHTTP(w, r)
	})
	address := startSOCKSTest(t, rt.client)
	for i := 0; i < 2; i++ {
		if err := exerciseSOCKS(address, bytes.Repeat([]byte("fallback\x00"), 6000)); err != nil {
			t.Fatal(err)
		}
	}
	if failedStream.Load() != 1 || changedUpload.Load() != 1 || changedDownload.Load() != 1 || rt.dials.Load() != 2 {
		t.Fatalf("streams=%d, upload retries=%d, download retries=%d, target dials=%d",
			failedStream.Load(), changedUpload.Load(), changedDownload.Load(), rt.dials.Load())
	}
}

func TestConcurrentStreams(t *testing.T) {
	const clients = 12
	rt := startTestRelay(t, echoServer(t), true, "stream", nil)
	address := startSOCKSTest(t, rt.client)
	var wg sync.WaitGroup
	for i := 0; i < clients; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			if err := exerciseSOCKS(address, bytes.Repeat([]byte{byte(id)}, 256*1024)); err != nil {
				t.Errorf("client %d: %v", id, err)
			}
		}(i)
	}
	wg.Wait()
	if rt.dials.Load() != clients {
		t.Fatalf("got %d target dials", rt.dials.Load())
	}
}

func TestAuthAndMalformedFrames(t *testing.T) {
	for _, h2 := range []bool{false, true} {
		rt := startTestRelay(t, echoServer(t), h2, "stream", nil)
		rt.client.key = strings.Repeat("f", 64)
		if _, err := rt.client.open(context.Background(), echoTarget); err == nil {
			t.Fatal("unauthorized tunnel opened")
		}
		req, err := http.NewRequest(http.MethodPost, rt.client.endpoint.String(), bytes.NewReader([]byte{byte(frameOpen), 255, 255}))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+testKey)
		req.Header.Set("Content-Type", versionHeader)
		res, err := rt.client.http.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = res.Body.Close()
		if res.StatusCode != http.StatusBadRequest || rt.dials.Load() != 0 {
			t.Fatalf("HTTP %d, %d unauthorized target dials", res.StatusCode, rt.dials.Load())
		}
	}
}

func TestTargetPolicy(t *testing.T) {
	for _, ip := range []string{
		"127.0.0.1", "::1", "::ffff:10.0.1.1", "10.10.34.35", "100.64.1.2", "169.254.169.254",
		"192.0.2.1", "198.18.1.1", "239.1.2.3", "fc00::1", "fe80::1", "64:ff9b::a00:1", "2002:7f00:1::1",
	} {
		if isPublic(netip.MustParseAddr(ip)) {
			t.Errorf("%s is not a valid public destination", ip)
		}
	}
	for _, ip := range []string{"1.1.1.1", "8.8.8.8", "2606:4700::1111"} {
		if !isPublic(netip.MustParseAddr(ip)) {
			t.Errorf("%s should be accepted by public IP policy", ip)
		}
	}
	for _, invalid := range []string{"intranet:80", "x..org:80", "[fe80::1%eth0]:443", "a.b:0", "а.b:443", "https://a.b:443"} {
		if _, _, err := splitTarget(invalid); err == nil {
			t.Errorf("%q accepted", invalid)
		}
	}
	if host, port, err := splitTarget("ExAmPle.org.:443"); err != nil || host != "example.org" || port != 443 {
		t.Fatal("DNS normalization failed")
	}
}

func FuzzFrameParser(f *testing.F) {
	f.Add([]byte{byte(frameData), 0, 1, 0})
	f.Add([]byte{byte(frameOpen), 0, 4, 'h', ':', '8', '0'})
	f.Add([]byte{byte(frameFinish), 0, 0})
	f.Fuzz(func(t *testing.T, data []byte) {
		kind, payload, err := readFrame(bytes.NewReader(data), make([]byte, maxData))
		if err == nil && !validFrame(kind, len(payload)) {
			t.Fatal("accepted invalid frame")
		}
	})
}

func TestAutomaticFallbackAfterStreamStalls(t *testing.T) {
	var stalled atomic.Int32
	rt := startTestRelay(t, echoServer(t), true, "auto", func(w http.ResponseWriter, r *http.Request, next http.Handler) {
		if r.URL.Path == defaultPath {
			stalled.Add(1)
			// An intermediary that waits for the whole request can never see
			// EOF before the client has received the response in stream mode.
			_, _ = io.Copy(io.Discard, r.Body)
			return
		}
		next.ServeHTTP(w, r)
	})
	rt.client.openTimeout = 750 * time.Millisecond
	address := startSOCKSTest(t, rt.client)
	if err := exerciseSOCKS(address, bytes.Repeat([]byte("buffered"), 12*1024)); err != nil {
		t.Fatal(err)
	}
	if stalled.Load() != 1 || rt.dials.Load() != 1 {
		t.Fatalf("stalled stream attempts: %d, destination connections: %d", stalled.Load(), rt.dials.Load())
	}
}

func TestUntrustedRelayStopsBeforeHTTP(t *testing.T) {
	var contacted atomic.Int32
	rt := startTestRelay(t, echoServer(t), true, "auto", func(w http.ResponseWriter, r *http.Request, next http.Handler) {
		contacted.Add(1)
		next.ServeHTTP(w, r)
	})
	trusted := rt.client.http
	rt.client.http = httpClient(&tls.Config{MinVersion: tls.VersionTLS13, RootCAs: x509.NewCertPool()})
	defer rt.client.http.CloseIdleConnections()
	_, err := rt.client.open(context.Background(), echoTarget)
	var certErr *tls.CertificateVerificationError
	if !errors.As(err, &certErr) || contacted.Load() != 0 || rt.dials.Load() != 0 {
		t.Fatalf("certificate error expected before any HTTP request: %v", err)
	}
	res, err := trusted.Head(rt.client.endpoint.String())
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
}
