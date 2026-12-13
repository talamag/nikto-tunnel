package main

import (
	"context"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"time"
)

const (
	socksSucceeded          byte = 0
	socksFailure            byte = 1
	socksUnsupportedCommand byte = 7
	socksUnsupportedAddress byte = 8
)

func socksReply(w io.Writer, code byte) error {
	// No meaningful server-side BND.ADDR exists at the SOCKS listener.
	_, err := w.Write([]byte{5, code, 0, 1, 0, 0, 0, 0, 0, 0})
	return err
}

func negotiateSOCKS(conn net.Conn, password string) error {
	var greeting [2]byte
	if _, err := io.ReadFull(conn, greeting[:]); err != nil {
		return err
	}
	if greeting[0] != 5 || greeting[1] == 0 {
		return errProtocol
	}
	var methods [255]byte
	if _, err := io.ReadFull(conn, methods[:greeting[1]]); err != nil {
		return err
	}
	var method byte
	if password != "" {
		method = 2
	}
	if !slices.Contains(methods[:greeting[1]], method) {
		_, _ = conn.Write([]byte{5, 255})
		return errProtocol
	}
	if _, err := conn.Write([]byte{5, method}); err != nil {
		return err
	}
	if method == 2 {
		return authenticateSOCKS(conn, password)
	}
	return nil
}

func authenticateSOCKS(conn net.Conn, password string) error {
	var header [2]byte
	if _, err := io.ReadFull(conn, header[:]); err != nil {
		return err
	}
	if header[0] != 1 || header[1] == 0 {
		return errProtocol
	}
	var username [255]byte
	if _, err := io.ReadFull(conn, username[:header[1]]); err != nil {
		return err
	}
	var size [1]byte
	if _, err := io.ReadFull(conn, size[:]); err != nil {
		return err
	}
	var received [255]byte
	if _, err := io.ReadFull(conn, received[:size[0]]); err != nil {
		return err
	}
	if string(username[:header[1]]) != "nikto" ||
		subtle.ConstantTimeCompare(received[:size[0]], []byte(password)) != 1 {
		_, _ = conn.Write([]byte{1, 1})
		return errProtocol
	}
	_, err := conn.Write([]byte{1, 0})
	return err
}

func readSOCKSTarget(conn net.Conn, password string) (string, error) {
	if err := negotiateSOCKS(conn, password); err != nil {
		return "", err
	}

	var header [4]byte
	if _, err := io.ReadFull(conn, header[:]); err != nil {
		return "", err
	}
	if header[0] != 5 || header[2] != 0 {
		return "", errProtocol
	}
	if header[1] != 1 {
		_ = socksReply(conn, socksUnsupportedCommand)
		return "", errProtocol
	}

	var host string
	var address [255]byte
	switch header[3] {
	case 1, 4:
		size := 4
		if header[3] == 4 {
			size = 16
		}
		if _, err := io.ReadFull(conn, address[:size]); err != nil {
			return "", err
		}
		ip, _ := netip.AddrFromSlice(address[:size])
		host = ip.Unmap().String()
	case 3:
		if _, err := io.ReadFull(conn, address[:1]); err != nil {
			return "", err
		}
		size := int(address[0])
		if size == 0 {
			_ = socksReply(conn, socksUnsupportedAddress)
			return "", errProtocol
		}
		if _, err := io.ReadFull(conn, address[:size]); err != nil {
			return "", err
		}
		host = string(address[:size])
	default:
		_ = socksReply(conn, socksUnsupportedAddress)
		return "", errProtocol
	}

	var port [2]byte
	if _, err := io.ReadFull(conn, port[:]); err != nil {
		return "", err
	}
	target := net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(port[:]))))
	if _, _, err := splitTarget(target); err != nil {
		_ = socksReply(conn, socksUnsupportedAddress)
		return "", err
	}
	return target, nil
}

func (c *relayClient) serveConnection(ctx context.Context, conn *net.TCPConn) {
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
	target, err := readSOCKSTarget(conn, c.socksPassword)
	if err != nil {
		return
	}
	_ = conn.SetDeadline(time.Time{})

	own, err := c.open(ctx, target)
	_ = conn.SetWriteDeadline(time.Now().Add(4 * time.Second))
	if err != nil {
		_ = socksReply(conn, socksFailure)
		return
	}
	defer own.close()
	if err := socksReply(conn, socksSucceeded); err != nil {
		return
	}
	_ = conn.SetWriteDeadline(time.Time{})
	_ = bridge(ctx, conn, own.input, own.output, c.idle, own.close)
}

func serveSOCKS(ctx context.Context, listener *net.TCPListener, client *relayClient, limit int) error {
	defer listener.Close()
	stop := context.AfterFunc(ctx, func() { _ = listener.Close() })
	defer stop()
	slots := make(chan struct{}, limit)
	var active sync.WaitGroup
	// When Accept returns unexpectedly, cancel and close any active SOCKS sessions.
	ctx, cancel := context.WithCancel(ctx)
	defer func() {
		cancel()
		active.Wait()
	}()
	for {
		conn, err := listener.AcceptTCP()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		select {
		case slots <- struct{}{}:
			active.Add(1)
			go func() {
				defer active.Done()
				defer func() { <-slots }()
				client.serveConnection(ctx, conn)
			}()
		default:
			_ = conn.Close()
		}
	}
}
