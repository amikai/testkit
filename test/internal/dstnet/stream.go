package dstnet

import (
	"context"
	"hash/fnv"
	"math"
	"math/rand/v2"
	"net"
	"sync"
	"time"

	"github.com/amikai/testkit/wiretest"
)

var _ net.Listener = (*SeededStreamListener)(nil)

// StreamConfig specifies ranges and probabilities used to synthesize per-connection
// wiretest.StreamFault parameters deterministically from a connection's seed
// and sequence number.
type StreamConfig struct {
	MinDelay          time.Duration
	MaxDelay          time.Duration
	MaxJitter         time.Duration
	MinSegment        int
	MaxSegment        int
	DisconnectRate    float64
	MinDisconnectByte int64
	MaxDisconnectByte int64
	ResetRate         float64
	Direction         wiretest.Direction
	ReadBufferSize    int
}

func validateStreamConfig(cfg StreamConfig) {
	if cfg.MinDelay < 0 || cfg.MaxDelay < 0 {
		panic("dstnet: negative stream Delay")
	}
	if cfg.MaxDelay > 0 && cfg.MaxDelay < cfg.MinDelay {
		panic("dstnet: stream MaxDelay < MinDelay")
	}
	if cfg.MaxJitter < 0 {
		panic("dstnet: negative stream MaxJitter")
	}
	if cfg.MinSegment < 0 || cfg.MaxSegment < 0 {
		panic("dstnet: negative stream Segment")
	}
	if cfg.MaxSegment > 0 && cfg.MinSegment > cfg.MaxSegment {
		panic("dstnet: stream MinSegment > MaxSegment")
	}
	checkRate("DisconnectRate", cfg.DisconnectRate)
	checkRate("ResetRate", cfg.ResetRate)
	if cfg.MinDisconnectByte < 0 || cfg.MaxDisconnectByte < 0 {
		panic("dstnet: negative stream DisconnectByte")
	}
	if cfg.MaxDisconnectByte > 0 && cfg.MinDisconnectByte > cfg.MaxDisconnectByte {
		panic("dstnet: stream MinDisconnectByte > MaxDisconnectByte")
	}
	if cfg.Direction > wiretest.DirOutbound {
		panic("dstnet: invalid stream Direction")
	}
}

// StreamStats summarizes accepted connections and fault assignments on a
// SeededStreamListener.
type StreamStats struct {
	Accepted       uint64
	Dialed         uint64
	SegmentedConns uint64
	DelayedConns   uint64
	Disconnects    uint64
	Resets         uint64
}

// SeededStreamListener wraps a wiretest.PipeListener and assigns each accepted
// connection deterministic wiretest.StreamFault parameters drawn from
// rand.NewPCG(seed, connSeq).
type SeededStreamListener struct {
	pipe    *wiretest.PipeListener
	seed    uint64
	mu      sync.Mutex
	cfg     StreamConfig
	connSeq uint64
	faults  []wiretest.StreamFault
	stats   StreamStats
}

// NewSeededStreamListener creates a SeededStreamListener inside a
// testing/synctest bubble.
func NewSeededStreamListener(seed uint64, cfg StreamConfig) *SeededStreamListener {
	validateStreamConfig(cfg)
	pipe := wiretest.NewPipeListener()
	if cfg.ReadBufferSize != 0 {
		pipe.SetReadBufferSize(cfg.ReadBufferSize)
	}
	return &SeededStreamListener{
		pipe: pipe,
		seed: seed,
		cfg:  cfg,
	}
}

// SetConfig dynamically updates the StreamConfig applied to future accepted
// connections.
func (l *SeededStreamListener) SetConfig(cfg StreamConfig) {
	validateStreamConfig(cfg)
	l.mu.Lock()
	l.cfg = cfg
	if cfg.ReadBufferSize != 0 {
		l.pipe.SetReadBufferSize(cfg.ReadBufferSize)
	}
	l.mu.Unlock()
}

// Config returns the current StreamConfig.
func (l *SeededStreamListener) Config() StreamConfig {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.cfg
}

// Stats returns a snapshot of connection and fault assignment counters.
func (l *SeededStreamListener) Stats() StreamStats {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.stats
}

// Faults returns a copy of the per-connection StreamFault configurations drawn
// for accepted connections in accept order.
func (l *SeededStreamListener) Faults() []wiretest.StreamFault {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]wiretest.StreamFault, len(l.faults))
	copy(out, l.faults)
	return out
}

// DialContext pairs with Accept over the underlying PipeListener.
func (l *SeededStreamListener) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	c, err := l.pipe.DialContext(ctx, network, address)
	if err != nil {
		return nil, err
	}
	l.mu.Lock()
	l.stats.Dialed++
	l.mu.Unlock()
	return c, nil
}

// Accept waits for a DialContext call and wraps the server-side stream in a
// wiretest.FaultConn parameterized by rand.NewPCG(seed, connSeq).
func (l *SeededStreamListener) Accept() (net.Conn, error) {
	c, err := l.pipe.Accept()
	if err != nil {
		return nil, err
	}
	l.mu.Lock()
	seq := l.connSeq
	l.connSeq++
	cfg := l.cfg
	fault := drawStreamFault(l.seed, seq, cfg)
	l.faults = append(l.faults, fault)
	l.stats.Accepted++
	if fault.MaxSegment > 0 {
		l.stats.SegmentedConns++
	}
	if fault.Delay > 0 || fault.Jitter > 0 {
		l.stats.DelayedConns++
	}
	if fault.DisconnectAfterBytes > 0 {
		l.stats.Disconnects++
		if fault.ResetOnDisconnect {
			l.stats.Resets++
		}
	}
	l.mu.Unlock()
	return wiretest.WrapConn(c, fault), nil
}

// Close stops the underlying PipeListener.
func (l *SeededStreamListener) Close() error {
	return l.pipe.Close()
}

// Addr returns the underlying PipeListener's address.
func (l *SeededStreamListener) Addr() net.Addr {
	return l.pipe.Addr()
}

func drawStreamFault(seed, connSeq uint64, cfg StreamConfig) wiretest.StreamFault {
	rng := rand.New(rand.NewPCG(seed, connSeq))

	minD := cfg.MinDelay
	maxD := max(cfg.MaxDelay, minD)
	delay := minD
	if span := maxD - minD; span > 0 {
		delay += time.Duration(rng.Int64N(int64(span) + 1))
	}

	var jitter time.Duration
	if cfg.MaxJitter > 0 {
		jitter = time.Duration(rng.Int64N(int64(cfg.MaxJitter) + 1))
		if jitter > 0 && delay > math.MaxInt64-(jitter-1) {
			jitter = 0
		}
	}

	var maxSeg int
	if cfg.MaxSegment > 0 {
		minSeg := max(cfg.MinSegment, 1)
		if cfg.MaxSegment > minSeg {
			maxSeg = minSeg + rng.IntN(cfg.MaxSegment-minSeg+1)
		} else {
			maxSeg = minSeg
		}
	} else if cfg.MinSegment > 0 {
		maxSeg = cfg.MinSegment
	}

	var discBytes int64
	var resetOnDisc bool
	if cfg.DisconnectRate > 0 && rng.Float64() < cfg.DisconnectRate {
		minB := max(cfg.MinDisconnectByte, 1)
		maxB := max(cfg.MaxDisconnectByte, minB)
		if span := maxB - minB; span > 0 {
			discBytes = minB + rng.Int64N(span+1)
		} else {
			discBytes = minB
		}
		if cfg.ResetRate > 0 && rng.Float64() < cfg.ResetRate {
			resetOnDisc = true
		}
	}

	return wiretest.StreamFault{
		Delay:                delay,
		Jitter:               jitter,
		MaxSegment:           maxSeg,
		DisconnectAfterBytes: discBytes,
		ResetOnDisconnect:    resetOnDisc,
		Direction:            cfg.Direction,
		Seed:                 rng.Uint64(),
	}
}

// StreamHub manages a group of deterministic SeededStreamListeners derived from
// a root seed for multi-service stream protocol simulations.
type StreamHub struct {
	mu        sync.Mutex
	seed      uint64
	cfg       StreamConfig
	closed    bool
	listeners map[string]*SeededStreamListener
}

// NewStreamHub creates a StreamHub inside a testing/synctest bubble.
func NewStreamHub(seed uint64, cfg StreamConfig) *StreamHub {
	validateStreamConfig(cfg)
	return &StreamHub{
		seed:      seed,
		cfg:       cfg,
		listeners: make(map[string]*SeededStreamListener),
	}
}

// Listen creates or returns the named SeededStreamListener with a sub-seed
// deterministically derived from the hub seed and service name.
func (h *StreamHub) Listen(service string) *SeededStreamListener {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		panic("dstnet: Listen on closed StreamHub")
	}
	if ln, ok := h.listeners[service]; ok {
		return ln
	}
	hasher := fnv.New64a()
	_, _ = hasher.Write([]byte(service))
	subSeed := splitMix64(h.seed ^ hasher.Sum64())
	ln := NewSeededStreamListener(subSeed, h.cfg)
	h.listeners[service] = ln
	return ln
}

// SetConfig updates the default StreamConfig and applies it to all registered
// listeners.
func (h *StreamHub) SetConfig(cfg StreamConfig) {
	validateStreamConfig(cfg)
	h.mu.Lock()
	h.cfg = cfg
	for _, ln := range h.listeners {
		ln.SetConfig(cfg)
	}
	h.mu.Unlock()
}

// Close closes all listeners managed by the StreamHub.
func (h *StreamHub) Close() error {
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return nil
	}
	h.closed = true
	lns := make([]*SeededStreamListener, 0, len(h.listeners))
	for _, ln := range h.listeners {
		lns = append(lns, ln)
	}
	h.mu.Unlock()
	var firstErr error
	for _, ln := range lns {
		if err := ln.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}
