package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"time"
)

const (
	versionHeader = "application/nikto-tunnel; version=1"
	maxData       = 16 * 1024
	maxTarget     = 320
)

type frameKind byte

const (
	frameOpen frameKind = iota + 1
	frameAccept
	frameReject
	frameData
	frameFinish
)

var errProtocol = errors.New("invalid tunnel frame")

func validFrame(kind frameKind, size int) bool {
	switch kind {
	case frameOpen:
		return size > 0 && size <= maxTarget
	case frameAccept, frameReject, frameFinish:
		return size == 0
	case frameData:
		return size > 0 && size <= maxData
	default:
		return false
	}
}

func readFrame(src io.Reader, buffer []byte) (frameKind, []byte, error) {
	var header [3]byte
	if _, err := io.ReadFull(src, header[:]); err != nil {
		return 0, nil, err
	}
	kind := frameKind(header[0])
	size := int(binary.BigEndian.Uint16(header[1:]))
	if !validFrame(kind, size) || size > len(buffer) {
		return 0, nil, errProtocol
	}
	payload := buffer[:size]
	if _, err := io.ReadFull(src, payload); err != nil {
		return 0, nil, err
	}
	return kind, payload, nil
}

// A single ordered write keeps each data frame together before flushing HTTP.
func writeFrame(dst io.Writer, scratch []byte, kind frameKind, payload []byte) error {
	size := len(payload)
	if !validFrame(kind, size) || size+3 > len(scratch) {
		return errProtocol
	}
	scratch[0] = byte(kind)
	binary.BigEndian.PutUint16(scratch[1:3], uint16(size))
	copy(scratch[3:], payload)
	n, err := dst.Write(scratch[:size+3])
	if err == nil && n != size+3 {
		return io.ErrShortWrite
	}
	return err
}

type streamWriter struct {
	io.Writer
	flush func() error
}

func (w streamWriter) Write(p []byte) (int, error) {
	n, err := w.Writer.Write(p)
	if err == nil && w.flush != nil {
		err = w.flush()
	}
	return n, err
}

type tcpStream interface {
	net.Conn
	CloseWrite() error
}

func sendFrames(dst io.Writer, src io.Reader, touch func()) error {
	buffer := make([]byte, maxData+3)
	for {
		n, err := src.Read(buffer[3:])
		if n > 0 {
			if errWrite := writeFrame(dst, buffer, frameData, buffer[3:3+n]); errWrite != nil {
				return errWrite
			}
			touch()
		}
		if errors.Is(err, io.EOF) {
			if err := writeFrame(dst, buffer, frameFinish, nil); err != nil {
				return err
			}
			// The streaming client owns its request pipe. Ending the HTTP body
			// here also lets the relay finish the request independently.
			if closer, ok := dst.(io.Closer); ok {
				return closer.Close()
			}
			return nil
		}
		if err != nil {
			return err
		}
	}
}

func receiveFrames(dst tcpStream, src io.Reader, touch func()) error {
	buffer := make([]byte, maxData)
	for {
		kind, payload, err := readFrame(src, buffer)
		if err != nil {
			return fmt.Errorf("stream ended before finish frame: %w", err)
		}
		switch kind {
		case frameFinish:
			return dst.CloseWrite()
		case frameData:
			n, err := dst.Write(payload)
			if err != nil {
				return err
			}
			if n != len(payload) {
				return io.ErrShortWrite
			}
			touch()
		default:
			return errProtocol
		}
	}
}

// Both directions are allowed to finish independently. On error, interrupt
// both I/O paths and wait for their goroutines before releasing the HTTP stream.
func bridge(ctx context.Context, conn tcpStream, in io.Reader, out io.Writer, idle time.Duration, interrupt func()) error {
	activity := make(chan struct{}, 1)
	touch := func() {
		select {
		case activity <- struct{}{}:
		default:
		}
	}
	done := make(chan error, 2)
	go func() { done <- sendFrames(out, conn, touch) }()
	go func() { done <- receiveFrames(conn, in, touch) }()

	timer := time.NewTimer(idle)
	defer timer.Stop()
	remaining := 2
	var result error
	for remaining > 0 && result == nil {
		select {
		case <-activity:
			timer.Reset(idle)
		case <-timer.C:
			result = errors.New("tunnel idle timeout")
		case <-ctx.Done():
			result = ctx.Err()
		case err := <-done:
			remaining--
			result = err
		}
	}
	if remaining > 0 {
		_ = conn.Close()
		interrupt()
		for i := 0; i < remaining; i++ {
			<-done
		}
	}
	return result
}
