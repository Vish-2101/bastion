// Package transport carries Raft traffic between nodes over HTTP/2 with
// mutual TLS.
//
// Every request is authenticated twice: the TLS layer verifies the peer's
// certificate against the cluster CA, and the handler checks that each Raft
// message's From field equals the node ID in that certificate. A node can
// therefore not speak for another node, even with a valid certificate.
package transport

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Vish-2101/bastion/internal/raft"
	"github.com/Vish-2101/bastion/internal/tlsutil"
)

// Endpoint paths.
const (
	PathMessages = "/raft/v1/messages"
	PathSnapshot = "/raft/v1/snapshot"
	PathForward  = "/raft/v1/forward"
	PathStatus   = "/raft/v1/status"
)

const (
	maxBatchBody    = 64 << 20
	maxSnapshotBody = raft.MaxSnapshotBytes + 1<<20
	maxForwardBody  = 4 << 20
	maxResponseBody = 8 << 20
	queueSize       = 4096
	batchMaxMsgs    = 256
	batchMaxBytes   = 4 << 20
)

// Errors returned by Forward.
var (
	// ErrNotLeader: the peer is not the leader; the command was not proposed.
	ErrNotLeader = errors.New("transport: peer is not the leader")
	// ErrNotSent: the command was definitely not proposed (this node is
	// isolated, or the leader reported that it could not propose).
	ErrNotSent = errors.New("transport: command not proposed")
	// ErrUnavailable: the exchange failed part-way; the command may or may
	// not have been proposed.
	ErrUnavailable = errors.New("transport: peer unavailable")
)

// ForwardError carries an application-level rejection from the leader.
type ForwardError struct {
	Status  int
	Message string
}

func (e *ForwardError) Error() string {
	return fmt.Sprintf("forward rejected (%d): %s", e.Status, e.Message)
}

// Handler is implemented by the node that owns the transport.
type Handler interface {
	// Step delivers a Raft message. It returns false if Raft is not running.
	Step(m raft.Message) bool
	// Forward runs a proposal forwarded by a follower and returns the
	// encoded result. It returns ErrNotLeader if this node is not the leader.
	Forward(ctx context.Context, cmd []byte) ([]byte, error)
	// Status returns this node's status for the cluster view.
	Status() any
	// ReportUnreachable and ReportSnapshot feed delivery results to Raft.
	ReportUnreachable(id string)
	ReportSnapshot(id string, ok bool)
}

// Config configures a transport.
type Config struct {
	ID     string
	Peers  map[string]string // peer ID -> base URL, e.g. https://node2:7000
	Cert   *tlsutil.Reloader
	CA     *x509.CertPool
	Logger *slog.Logger
}

type peer struct {
	id     string
	url    string
	client *http.Client
	msgc   chan raft.Message
	snapc  chan raft.Message
}

// Transport sends and receives Raft traffic.
type Transport struct {
	id       string
	logger   *slog.Logger
	peers    map[string]*peer
	handler  atomic.Pointer[Handler]
	isolated atomic.Bool
	ctx      context.Context
	cancel   context.CancelFunc
	wg       sync.WaitGroup
	dropped  atomic.Uint64
	rejected atomic.Uint64
}

// New creates a transport and starts its per-peer senders.
func New(cfg Config) (*Transport, error) {
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.DiscardHandler)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t := &Transport{
		id:     cfg.ID,
		logger: cfg.Logger.With("component", "transport"),
		peers:  make(map[string]*peer),
		ctx:    ctx,
		cancel: cancel,
	}
	for id, url := range cfg.Peers {
		if id == cfg.ID {
			continue
		}
		tr := &http.Transport{
			TLSClientConfig:       tlsutil.PeerClientConfig(cfg.Cert, cfg.CA, id),
			ForceAttemptHTTP2:     true,
			DialContext:           (&net.Dialer{Timeout: 2 * time.Second, KeepAlive: 15 * time.Second}).DialContext,
			TLSHandshakeTimeout:   3 * time.Second,
			ResponseHeaderTimeout: 10 * time.Second,
			MaxIdleConnsPerHost:   4,
			IdleConnTimeout:       90 * time.Second,
		}
		p := &peer{
			id:     id,
			url:    url,
			client: &http.Client{Transport: tr},
			msgc:   make(chan raft.Message, queueSize),
			snapc:  make(chan raft.Message, 1),
		}
		t.peers[id] = p
		t.wg.Add(2)
		go t.runSender(p)
		go t.runSnapshotSender(p)
	}
	return t, nil
}

// SetHandler sets the node that receives traffic.
func (t *Transport) SetHandler(h Handler) { t.handler.Store(&h) }

func (t *Transport) h() Handler {
	if p := t.handler.Load(); p != nil {
		return *p
	}
	return nil
}

// SetIsolated drops all Raft traffic to and from this node (chaos testing).
func (t *Transport) SetIsolated(v bool) { t.isolated.Store(v) }

// Isolated reports whether the node is isolated.
func (t *Transport) Isolated() bool { return t.isolated.Load() }

// Stats returns counters for monitoring.
func (t *Transport) Stats() (dropped, rejected uint64) { return t.dropped.Load(), t.rejected.Load() }

// Close stops the senders.
func (t *Transport) Close() {
	t.cancel()
	t.wg.Wait()
	for _, p := range t.peers {
		p.client.CloseIdleConnections()
	}
}

// Send queues messages for delivery. It never blocks.
func (t *Transport) Send(msgs []raft.Message) {
	h := t.h()
	for _, m := range msgs {
		p := t.peers[m.To]
		if p == nil {
			continue
		}
		if m.Type == raft.MsgSnap {
			if t.isolated.Load() {
				go t.reportSnapshot(h, m.To, false)
				continue
			}
			select {
			case p.snapc <- m:
			default:
				go t.reportSnapshot(h, m.To, false)
			}
			continue
		}
		if t.isolated.Load() {
			continue
		}
		select {
		case p.msgc <- m:
		default:
			t.dropped.Add(1)
			if h != nil {
				h.ReportUnreachable(m.To)
			}
		}
	}
}

func (t *Transport) reportSnapshot(h Handler, id string, ok bool) {
	if h != nil {
		h.ReportSnapshot(id, ok)
	}
}

func approxSize(m *raft.Message) int {
	n := 64
	for i := range m.Entries {
		n += len(m.Entries[i].Data) + 24
	}
	return n
}

func (t *Transport) runSender(p *peer) {
	defer t.wg.Done()
	for {
		var first raft.Message
		select {
		case first = <-p.msgc:
		case <-t.ctx.Done():
			return
		}
		batch := []raft.Message{first}
		size := approxSize(&first)
	drain:
		for len(batch) < batchMaxMsgs && size < batchMaxBytes {
			select {
			case m := <-p.msgc:
				batch = append(batch, m)
				size += approxSize(&m)
			default:
				break drain
			}
		}
		if t.isolated.Load() {
			continue
		}
		ctx, cancel := context.WithTimeout(t.ctx, 3*time.Second)
		_, _, err := t.post(ctx, p, PathMessages, raft.EncodeBatch(batch))
		cancel()
		if err != nil {
			t.dropped.Add(uint64(len(batch)))
			if h := t.h(); h != nil {
				h.ReportUnreachable(p.id)
			}
			t.logger.Debug("send failed", "peer", p.id, "err", err)
		}
	}
}

func (t *Transport) runSnapshotSender(p *peer) {
	defer t.wg.Done()
	for {
		select {
		case m := <-p.snapc:
			ctx, cancel := context.WithTimeout(t.ctx, 5*time.Minute)
			_, _, err := t.post(ctx, p, PathSnapshot, raft.EncodeBatch([]raft.Message{m}))
			cancel()
			if err != nil {
				t.logger.Warn("snapshot transfer failed", "peer", p.id, "err", err)
			}
			t.reportSnapshot(t.h(), p.id, err == nil && !t.isolated.Load())
		case <-t.ctx.Done():
			return
		}
	}
}

func (t *Transport) post(ctx context.Context, p *peer, path string, body []byte) ([]byte, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.url+path, bytes.NewReader(body))
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	resp, err := p.client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBody))
	if err != nil {
		return nil, resp.StatusCode, err
	}
	if resp.StatusCode/100 != 2 {
		return data, resp.StatusCode, fmt.Errorf("peer %s: %s", p.id, resp.Status)
	}
	return data, resp.StatusCode, nil
}

// Forward sends a proposal to the leader and returns the encoded result.
func (t *Transport) Forward(ctx context.Context, to string, cmd []byte) ([]byte, error) {
	p := t.peers[to]
	if p == nil {
		return nil, fmt.Errorf("transport: unknown peer %q", to)
	}
	if t.isolated.Load() {
		return nil, ErrNotSent
	}
	data, status, err := t.post(ctx, p, PathForward, cmd)
	switch {
	case err == nil:
		return data, nil
	case status == http.StatusConflict:
		return nil, ErrNotLeader
	case status == http.StatusServiceUnavailable:
		return nil, ErrNotSent
	case status == 0:
		return nil, fmt.Errorf("%w: %v", ErrUnavailable, err)
	default:
		return nil, &ForwardError{Status: status, Message: string(bytes.TrimSpace(data))}
	}
}

// PeerStatus fetches a peer's status document.
func (t *Transport) PeerStatus(ctx context.Context, to string) (json.RawMessage, error) {
	p := t.peers[to]
	if p == nil {
		return nil, fmt.Errorf("transport: unknown peer %q", to)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.url+PathStatus, nil)
	if err != nil {
		return nil, err
	}
	resp, err := p.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBody))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("peer %s: %s", to, resp.Status)
	}
	if !json.Valid(data) {
		return nil, fmt.Errorf("peer %s: invalid status document", to)
	}
	return data, nil
}

// PeerIDs returns the IDs of the other members.
func (t *Transport) PeerIDs() []string {
	out := make([]string, 0, len(t.peers))
	for id := range t.peers {
		out = append(out, id)
	}
	return out
}

// ServeHTTP handles peer requests. It must only be served on the mutual-TLS
// peer listener.
func (t *Transport) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	peerID, err := tlsutil.PeerNodeID(r.TLS)
	if err != nil || t.peers[peerID] == nil {
		t.rejected.Add(1)
		t.logger.Warn("rejected peer request", "remote", r.RemoteAddr, "err", err, "peer", peerID)
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	h := t.h()
	if h == nil {
		http.Error(w, "not ready", http.StatusServiceUnavailable)
		return
	}
	switch r.URL.Path {
	case PathMessages:
		t.handleMessages(w, r, h, peerID, maxBatchBody)
	case PathSnapshot:
		t.handleMessages(w, r, h, peerID, maxSnapshotBody)
	case PathForward:
		t.handleForward(w, r, h)
	case PathStatus:
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(h.Status())
	default:
		http.NotFound(w, r)
	}
}

func (t *Transport) handleMessages(w http.ResponseWriter, r *http.Request, h Handler, peerID string, limit int64) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if t.isolated.Load() {
		http.Error(w, "isolated", http.StatusServiceUnavailable)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
	if err != nil {
		http.Error(w, "request too large", http.StatusRequestEntityTooLarge)
		return
	}
	msgs, err := raft.DecodeBatch(body)
	if err != nil {
		t.rejected.Add(1)
		http.Error(w, "malformed batch", http.StatusBadRequest)
		return
	}
	for i := range msgs {
		m := &msgs[i]
		if m.From != peerID || m.To != t.id || !m.Type.IsRemote() {
			// A peer tried to speak for another node, address someone else,
			// or inject a local-only message: reject the whole batch.
			t.rejected.Add(1)
			t.logger.Warn("security: rejected message batch with mismatched identity or type",
				"peer", logSafe(peerID), "from", logSafe(m.From), "to", logSafe(m.To), "type", logSafe(m.Type.String()))
			http.Error(w, "message identity mismatch", http.StatusForbidden)
			return
		}
	}
	for _, m := range msgs {
		if !h.Step(m) {
			http.Error(w, "raft not running", http.StatusServiceUnavailable)
			return
		}
	}
	w.WriteHeader(http.StatusNoContent)
}

func (t *Transport) handleForward(w http.ResponseWriter, r *http.Request, h Handler) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if t.isolated.Load() {
		http.Error(w, "isolated", http.StatusServiceUnavailable)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxForwardBody))
	if err != nil {
		http.Error(w, "request too large", http.StatusRequestEntityTooLarge)
		return
	}
	res, err := h.Forward(r.Context(), body)
	switch {
	case err == nil:
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(res)
	case errors.Is(err, ErrNotLeader):
		http.Error(w, "not leader", http.StatusConflict)
	case errors.Is(err, ErrUnavailable):
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
	default:
		http.Error(w, err.Error(), http.StatusBadRequest)
	}
}

// logSafe makes a peer-supplied value safe to log: it is cut to a bounded
// length and line breaks are removed, so a peer cannot forge log lines.
func logSafe(s string) string {
	if len(s) > 128 {
		s = s[:128]
	}
	s = strings.ReplaceAll(s, "\n", "")
	return strings.ReplaceAll(s, "\r", "")
}
