package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"net/http"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

const (
	packetHeader = 25 // operation, 16-byte session ID, and sequence number
	packetLimit  = packetHeader + maxData + 3
	packetWait   = 1200 * time.Millisecond
)

type packetOp byte

const (
	packetOpen packetOp = iota + 1
	packetUp
	packetDown
	packetClose
)

type packetID [16]byte

type packetSession struct {
	ready        chan struct{}
	target       string
	conn         tcpStream
	lastActivity atomic.Int64

	upMu       sync.Mutex
	nextUp     uint64
	lastUpload [32]byte
	upFinished bool

	downMu       sync.Mutex
	downSeq      uint64
	lastDownload []byte
	downFinished bool
}

func (s *packetSession) touch() { s.lastActivity.Store(time.Now().UnixNano()) }

type packetRelay struct {
	relay    *relay
	mu       sync.Mutex
	closed   bool
	sessions map[packetID]*packetSession
}

func newPacketRelay(relay *relay) *packetRelay {
	return &packetRelay{relay: relay, sessions: make(map[packetID]*packetSession)}
}

func (p *packetRelay) removeLocked(id packetID, s *packetSession) {
	if p.sessions[id] == s {
		delete(p.sessions, id)
		if s.conn != nil {
			_ = s.conn.Close()
		}
		<-p.relay.slots
	}
}

func (p *packetRelay) sweep(ctx context.Context) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			p.expire(time.Time{}, true)
			return
		case now := <-ticker.C:
			p.expire(now.Add(-p.relay.idle), false)
		}
	}
}

func (p *packetRelay) expire(olderThan time.Time, all bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if all {
		p.closed = true
	}
	for id, s := range p.sessions {
		select {
		case <-s.ready:
			if all || s.lastActivity.Load() < olderThan.UnixNano() {
				p.removeLocked(id, s)
			}
		default:
			// Pending opens have an independent, bounded dial deadline.
		}
	}
}

func (p *packetRelay) get(id packetID) *packetSession {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.sessions[id]
}

func (p *packetRelay) open(ctx context.Context, id packetID, target string) int {
	if _, _, err := splitTarget(target); err != nil {
		return http.StatusBadRequest
	}
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return http.StatusServiceUnavailable
	}
	s := p.sessions[id]
	if s != nil {
		p.mu.Unlock()
		if s.target != target {
			return http.StatusConflict
		}
		select {
		case <-s.ready:
			if s.conn == nil {
				return http.StatusForbidden
			}
			return http.StatusOK
		case <-ctx.Done():
			return http.StatusGatewayTimeout
		}
	}
	select {
	case p.relay.slots <- struct{}{}:
	default:
		p.mu.Unlock()
		return http.StatusServiceUnavailable
	}
	s = &packetSession{ready: make(chan struct{}), target: target}
	s.touch()
	p.sessions[id] = s
	p.mu.Unlock()

	dialCtx, cancel := context.WithTimeout(ctx, p.relay.openTimeout)
	defer cancel()
	conn, err := p.relay.dial(dialCtx, target)
	p.mu.Lock()
	if p.closed && err == nil {
		err = context.Canceled
	}
	s.conn = conn
	close(s.ready)
	if err != nil {
		p.removeLocked(id, s)
	}
	p.mu.Unlock()
	if err != nil {
		return http.StatusForbidden
	}
	return http.StatusOK
}

func (s *packetSession) upload(seq uint64, payload []byte, timeout time.Duration) int {
	reader := bytes.NewReader(payload)
	kind, data, err := readFrame(reader, make([]byte, maxData))
	if err != nil || reader.Len() != 0 || (kind != frameData && kind != frameFinish) {
		return http.StatusBadRequest
	}
	digest := sha256.Sum256(payload)

	s.upMu.Lock()
	defer s.upMu.Unlock()
	if s.nextUp > 0 && seq == s.nextUp-1 && digest == s.lastUpload {
		return http.StatusOK
	}
	if seq != s.nextUp || s.upFinished {
		return http.StatusConflict
	}

	if kind == frameFinish {
		err = s.conn.CloseWrite()
		s.upFinished = true
	} else {
		_ = s.conn.SetWriteDeadline(time.Now().Add(timeout))
		var written int
		written, err = s.conn.Write(data)
		if err == nil && written != len(data) {
			err = io.ErrShortWrite
		}
	}
	if err != nil {
		s.upFinished = true
		_ = s.conn.Close()
		// A target write can fail after transferring a prefix. The caller
		// removes the session instead of letting the upload repeat.
		return http.StatusGone
	}
	s.lastUpload = digest
	s.nextUp++
	s.touch()
	return http.StatusOK
}

func (s *packetSession) download(seq uint64) (int, []byte) {
	s.downMu.Lock()
	defer s.downMu.Unlock()

	if len(s.lastDownload) != 0 {
		if seq == s.downSeq {
			return http.StatusOK, s.lastDownload
		}
		if seq != s.downSeq+1 || s.downFinished {
			return http.StatusConflict, nil
		}
		s.lastDownload = nil
		s.downSeq++
	}
	if seq != s.downSeq {
		return http.StatusConflict, nil
	}

	var scratch [maxData + 3]byte
	_ = s.conn.SetReadDeadline(time.Now().Add(packetWait))
	n, err := s.conn.Read(scratch[3:])
	var encoded bytes.Buffer
	switch {
	case n > 0:
		_ = writeFrame(&encoded, scratch[:], frameData, scratch[3:3+n])
	case errors.Is(err, io.EOF):
		s.downFinished = true
		_ = writeFrame(&encoded, scratch[:], frameFinish, nil)
	case errors.Is(err, os.ErrDeadlineExceeded):
		return http.StatusNoContent, nil
	default:
		return http.StatusGone, nil
	}

	s.lastDownload = encoded.Bytes()
	s.touch()
	return http.StatusOK, s.lastDownload
}

func (p *packetRelay) serve(w http.ResponseWriter, r *http.Request, ctrl *http.ResponseController) {
	_ = ctrl.SetReadDeadline(time.Now().Add(p.relay.openTimeout))
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, packetLimit))
	if err != nil || len(body) < packetHeader {
		http.Error(w, "Invalid request", http.StatusBadRequest)
		return
	}
	_ = ctrl.SetReadDeadline(time.Time{})
	w.Header().Set("Content-Type", versionHeader)
	w.Header().Set("Cache-Control", "no-store, no-transform")
	op := packetOp(body[0])
	id := packetID(body[1:17])
	seq := binary.BigEndian.Uint64(body[17:packetHeader])
	payload := body[packetHeader:]
	if op == packetOpen {
		if seq != 0 || len(payload) > maxTarget {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.WriteHeader(p.open(r.Context(), id, string(payload)))
		return
	}
	s := p.get(id)
	if s == nil {
		w.WriteHeader(http.StatusGone)
		return
	}
	select {
	case <-s.ready:
		if s.conn == nil {
			w.WriteHeader(http.StatusGone)
			return
		}
	case <-r.Context().Done():
		return
	}
	var status int
	var response []byte
	switch {
	case op == packetUp:
		status = s.upload(seq, payload, p.relay.openTimeout)
	case op == packetDown && len(payload) == 0:
		status, response = s.download(seq)
	case op == packetClose && len(payload) == 0:
		p.mu.Lock()
		p.removeLocked(id, s)
		p.mu.Unlock()
		status = http.StatusOK
	default:
		status = http.StatusBadRequest
	}

	if status == http.StatusGone {
		p.mu.Lock()
		p.removeLocked(id, s)
		p.mu.Unlock()
	}
	w.WriteHeader(status)
	if len(response) > 0 {
		_, _ = w.Write(response)
	}
}

var errPacketUnavailable = errors.New("short-request relay unavailable")

type packetClient struct {
	client *relayClient
	ctx    context.Context
	id     packetID
}

func (p *packetClient) attempt(ctx context.Context, op packetOp, seq uint64, payload []byte) (int, []byte, error) {
	endpoint := *p.client.endpoint
	endpoint.Path += "/packet"
	reqBody := make([]byte, packetHeader+len(payload))
	reqBody[0] = byte(op)
	copy(reqBody[1:17], p.id[:])
	binary.BigEndian.PutUint64(reqBody[17:packetHeader], seq)
	copy(reqBody[packetHeader:], payload)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint.String(), bytes.NewReader(reqBody))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", versionHeader)
	req.Header.Set("Authorization", "Bearer "+p.client.key)
	req.Header.Set("Cache-Control", "no-store, no-transform")
	resp, err := p.client.http.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	if !matchesVersion(resp.Header.Get("Content-Type")) {
		return resp.StatusCode, nil, errPacketUnavailable
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxData+4))
	if len(body) > maxData+3 {
		return resp.StatusCode, nil, errProtocol
	}
	return resp.StatusCode, body, err
}

func (p *packetClient) request(ctx context.Context, op packetOp, seq uint64, payload []byte) (int, []byte, error) {
	for attempt := 0; attempt < 3; attempt++ {
		wait := p.client.openTimeout
		if op == packetDown {
			wait = max(wait, 2*packetWait)
		}
		attemptCtx, cancel := context.WithTimeout(ctx, wait)
		status, body, err := p.attempt(attemptCtx, op, seq, payload)
		cancel()
		if err == nil && status < 500 {
			return status, body, nil
		}
		if status != 0 && status < 500 && errors.Is(err, errPacketUnavailable) {
			return status, nil, err
		}
		if attempt == 2 {
			if ctx.Err() != nil {
				return 0, nil, ctx.Err()
			}
			return 0, nil, errors.Join(errPacketUnavailable, err)
		}
		select {
		case <-ctx.Done():
			return 0, nil, ctx.Err()
		case <-time.After(time.Duration(attempt+1) * 120 * time.Millisecond):
		}
	}
	return 0, nil, errPacketUnavailable
}

type packetWriter struct {
	peer *packetClient
	seq  uint64
}

func (w *packetWriter) Write(data []byte) (int, error) {
	status, _, err := w.peer.request(w.peer.ctx, packetUp, w.seq, data)
	if err != nil {
		return 0, err
	}
	if status != http.StatusOK {
		return 0, errPacketUnavailable
	}
	w.seq++
	return len(data), nil
}

type packetReader struct {
	peer    *packetClient
	seq     uint64
	residue []byte
}

func (r *packetReader) Read(out []byte) (int, error) {
	for len(r.residue) == 0 {
		status, body, err := r.peer.request(r.peer.ctx, packetDown, r.seq, nil)
		if err != nil {
			return 0, err
		}
		if status == http.StatusNoContent {
			// Some intermediary timeouts return sooner than the server's poll.
			select {
			case <-r.peer.ctx.Done():
				return 0, r.peer.ctx.Err()
			case <-time.After(20 * time.Millisecond):
			}
			continue
		}
		encoded := bytes.NewReader(body)
		kind, _, parseErr := readFrame(encoded, make([]byte, maxData))
		if status != http.StatusOK || parseErr != nil || encoded.Len() != 0 || (kind != frameData && kind != frameFinish) {
			return 0, errPacketUnavailable
		}
		r.residue = body
		r.seq++
	}
	n := copy(out, r.residue)
	r.residue = r.residue[n:]
	return n, nil
}

func (c *relayClient) openPacket(ctx context.Context, target string) (*session, error) {
	if _, _, err := splitTarget(target); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(ctx)
	p := &packetClient{client: c, ctx: ctx}
	if _, err := rand.Read(p.id[:]); err != nil {
		cancel()
		return nil, err
	}
	openCtx, endOpen := context.WithTimeout(ctx, c.openTimeout)
	status, _, err := p.request(openCtx, packetOpen, 0, []byte(target))
	endOpen()
	closePacket := func() {
		cancel()
		closing, done := context.WithTimeout(context.Background(), time.Second)
		defer done()
		_, _, _ = p.attempt(closing, packetClose, 0, nil)
	}
	if err != nil || status != http.StatusOK {
		closePacket()
		if status == http.StatusForbidden {
			return nil, &relayStatusError{status: status, cause: errTarget}
		}
		if status != 0 {
			return nil, &relayStatusError{status: status, cause: errPacketUnavailable}
		}
		return nil, errors.Join(errPacketUnavailable, err)
	}
	return &session{
		input: &packetReader{peer: p}, output: &packetWriter{peer: p},
		stop: closePacket,
	}, nil
}
