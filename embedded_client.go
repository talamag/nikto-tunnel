package main

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"time"
)

type embeddedClient struct {
	address *net.TCPAddr
	relay   *relayClient
	tls     *tls.Config
	cancel  context.CancelFunc
	done    chan struct{}
}

func startEmbeddedClient(endpoint, key, caPEM, mode, localPassword string) (*embeddedClient, error) {
	u, err := validEndpoint(endpoint)
	if err != nil {
		return nil, err
	}
	key, err = normalizeClientKey(key)
	if err != nil {
		return nil, err
	}
	if len(localPassword) < 32 || len(localPassword) > 255 {
		return nil, errors.New("local proxy password must contain between 32 and 255 bytes")
	}
	if mode != "auto" && mode != "stream" && mode != "packet" {
		return nil, errors.New("mode must be auto, stream, or packet")
	}
	tlsConfig, err := clientTLSConfigPEM([]byte(caPEM))
	if err != nil {
		return nil, err
	}
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	http := httpClient(tlsConfig)
	client := &embeddedClient{
		address: listener.Addr().(*net.TCPAddr),
		relay: &relayClient{
			endpoint: u, key: key, http: http, socksPassword: localPassword,
			openTimeout: 12 * time.Second, idle: 3 * time.Minute, mode: mode,
		},
		tls:    tlsConfig,
		cancel: cancel,
		done:   make(chan struct{}),
	}
	go func() {
		defer close(client.done)
		defer http.CloseIdleConnections()
		_ = serveSOCKS(ctx, listener, client.relay, 32)
	}()
	return client, nil
}

func (c *embeddedClient) stop() {
	c.cancel()
	<-c.done
}
