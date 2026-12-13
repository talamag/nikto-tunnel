package main

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

const version = "0.1.0"

func usage() {
	fmt.Fprintln(os.Stderr, "Nikto Tunnel "+version)
	fmt.Fprintln(os.Stderr, "Usage: nikto-tunnel <keygen|server|client|diagnose|version> [options]")
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		log.Print(err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		usage()
		return errors.New("missing command")
	}
	if args[0] == "app-core" {
		// A mobile app owns this child process and can terminate it even
		// while the core is waiting for the next command on standard input.
		return appCoreCommand(context.Background(), os.Stdin, os.Stdout)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	switch args[0] {
	case "keygen":
		return keygenCommand(args[1:])
	case "server":
		return serverCommand(ctx, args[1:])
	case "client":
		return clientCommand(ctx, args[1:])
	case "diagnose":
		return diagnoseCommand(ctx, args[1:])
	case "version":
		fmt.Println(version)
		return nil
	case "help", "-h", "--help":
		usage()
		return nil
	default:
		usage()
		return errors.New("unknown command")
	}
}

func parseFlags(fs *flag.FlagSet, args []string) error {
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("unexpected positional arguments")
	}
	return nil
}

func keygenCommand(args []string) error {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	out := fs.String("out", "tunnel.secret", "new key file")
	if err := parseFlags(fs, args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	var key [32]byte
	if _, err := rand.Read(key[:]); err != nil {
		return err
	}
	f, err := os.OpenFile(*out, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	_, writeErr := fmt.Fprintln(f, hex.EncodeToString(key[:]))
	if err := errors.Join(writeErr, f.Close()); err != nil {
		return err
	}
	fmt.Println("Created key file.")
	return nil
}

func readKey(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, 101))
	if err != nil {
		return "", err
	}
	if len(raw) > 100 {
		return "", errors.New("key file must contain a 32-byte hexadecimal key")
	}
	return normalizeClientKey(string(raw))
}

func normalizeClientKey(raw string) (string, error) {
	key := strings.TrimSpace(raw)
	if len(key) != 64 {
		return "", errors.New("key file must contain a 32-byte hexadecimal key")
	}
	if _, err := hex.DecodeString(key); err != nil {
		return "", errors.New("key file must contain a 32-byte hexadecimal key")
	}
	return strings.ToLower(key), nil
}

type connectionOptions struct {
	keyFile     *string
	limit       *int
	openTimeout *time.Duration
	idle        *time.Duration
}

func commonFlags(fs *flag.FlagSet) connectionOptions {
	return connectionOptions{
		keyFile:     fs.String("key-file", "tunnel.secret", "path to the shared key file"),
		limit:       fs.Int("max-sessions", 128, "maximum concurrent sessions"),
		openTimeout: fs.Duration("open-timeout", 12*time.Second, "tunnel handshake timeout"),
		idle:        fs.Duration("idle-timeout", 3*time.Minute, "close a session that transfers no data for this long"),
	}
}

func (o connectionOptions) key() (string, error) {
	if *o.limit < 1 || *o.limit > 4096 || *o.openTimeout <= 0 || *o.idle <= 0 {
		return "", errors.New("provide a session limit from 1 to 4096 and positive timeouts")
	}
	return readKey(*o.keyFile)
}

func serverCommand(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("server", flag.ContinueOnError)
	opts := commonFlags(fs)
	listen := fs.String("listen", "127.0.0.1:8443", "HTTPS listen address")
	path := fs.String("path", defaultPath, "tunnel route")
	cert := fs.String("cert", "", "certificate chain in PEM format")
	certKey := fs.String("tls-key", "", "certificate private key in PEM format")
	if err := parseFlags(fs, args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if !validPath(*path) || *cert == "" || *certKey == "" {
		return errors.New("a valid -path, -cert and -tls-key are required")
	}
	key, err := opts.key()
	if err != nil {
		return err
	}
	pair, err := tls.LoadX509KeyPair(*cert, *certKey)
	if err != nil {
		return err
	}
	handler := &relay{
		path: *path, key: key, slots: make(chan struct{}, *opts.limit),
		dial: dialPublic, openTimeout: *opts.openTimeout, idle: *opts.idle,
	}
	handler.packets = newPacketRelay(handler)
	sweepCtx, stopSweep := context.WithCancel(ctx)
	defer stopSweep()
	go handler.packets.sweep(sweepCtx)

	server := &http.Server{
		Addr: *listen, Handler: handler, ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout: time.Minute, MaxHeaderBytes: 8 * 1024,
		TLSConfig:   &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{pair}},
		BaseContext: func(net.Listener) context.Context { return ctx },
	}
	sock, err := net.Listen("tcp", *listen)
	if err != nil {
		return err
	}
	defer sock.Close()
	halted := make(chan struct{})
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		var stopErr error
		select {
		case <-ctx.Done():
			closing, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			stopErr = server.Shutdown(closing)
			cancel()
		case <-halted:
			return
		}
		if stopErr != nil {
			_ = server.Close()
		}
	}()
	log.Printf("HTTPS relay listening on %s", sock.Addr())
	err = server.ServeTLS(sock, "", "")
	close(halted)
	<-finished
	if !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func httpClient(tlsConfig *tls.Config) *http.Client {
	transport := &http.Transport{
		ForceAttemptHTTP2: true, TLSClientConfig: tlsConfig,
		TLSHandshakeTimeout: 8 * time.Second, IdleConnTimeout: time.Minute,
		MaxIdleConnsPerHost: 4, MaxResponseHeaderBytes: 16 * 1024,
		DisableCompression: true,
	}
	return &http.Client{
		Transport:     transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func clientCommand(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("client", flag.ContinueOnError)
	opts := commonFlags(fs)
	endpoint := fs.String("endpoint", "", "relay HTTPS URL")
	mode := fs.String("mode", "auto", "transfer mode: auto, stream, or packet")
	relayIP := fs.String("relay-ip", "", "connect to this relay IP while checking TLS against the endpoint hostname")
	listen := fs.String("listen", "127.0.0.1:1080", "local SOCKS5 listen address")
	caFile := fs.String("ca-file", "", "additional trusted CA certificate for a private relay")
	if err := parseFlags(fs, args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if *mode != "auto" && *mode != "stream" && *mode != "packet" {
		return errors.New("mode must be auto, stream, or packet")
	}
	url, err := validEndpoint(*endpoint)
	if err != nil {
		return err
	}
	addr, err := netip.ParseAddrPort(*listen)
	if err != nil || !addr.Addr().Unmap().IsLoopback() {
		return errors.New("SOCKS listener must be a loopback IP address and port")
	}
	key, err := opts.key()
	if err != nil {
		return err
	}

	tlsConfig, err := clientTLSConfig(*caFile)
	if err != nil {
		return err
	}
	client := httpClient(tlsConfig)
	defer client.CloseIdleConnections()
	if *relayIP != "" {
		ip, err := netip.ParseAddr(*relayIP)
		if err != nil || ip.Zone() != "" {
			return errors.New("relay-ip must be an IP address")
		}
		pinClient(client, ip, *opts.openTimeout)
	}
	sock, err := net.ListenTCP("tcp", net.TCPAddrFromAddrPort(addr))
	if err != nil {
		return err
	}
	log.Printf("SOCKS5 listening on %s", sock.Addr())
	return serveSOCKS(ctx, sock, &relayClient{
		endpoint: url, key: key, http: client, idle: *opts.idle, mode: *mode,
		openTimeout: *opts.openTimeout,
	}, *opts.limit)
}

func clientTLSConfig(caFile string) (*tls.Config, error) {
	if caFile == "" {
		return clientTLSConfigPEM(nil)
	}
	cert, err := os.ReadFile(caFile)
	if err != nil {
		return nil, err
	}
	if len(cert) == 0 {
		return nil, errors.New("CA file contains no PEM certificates")
	}
	return clientTLSConfigPEM(cert)
}

func clientTLSConfigPEM(cert []byte) (*tls.Config, error) {
	config := &tls.Config{MinVersion: tls.VersionTLS13}
	if len(cert) == 0 {
		return config, nil
	}
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if !pool.AppendCertsFromPEM(cert) {
		return nil, errors.New("CA file contains no PEM certificates")
	}
	config.RootCAs = pool
	return config, nil
}

func pinClient(client *http.Client, ip netip.Addr, timeout time.Duration) {
	dialer := &net.Dialer{Timeout: timeout}
	client.Transport.(*http.Transport).DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		_, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		return dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
	}
}
