package wiretest

import (
	"math"
	"math/rand/v2"
	"net"
	"net/netip"
	"syscall"
	"time"

	"github.com/amikai/antlion/internal/lock"
	"github.com/amikai/antlion/wiretest/internal/core"
)

// GilbertElliottConfig configures a two-state Markov burst-loss model for UDP
// links. Zero value disables burst loss.
type GilbertElliottConfig struct {
	// GoodToBad is the probability in [0, 1] of entering the bad state after a
	// datagram sent in the good state.
	GoodToBad float64
	// BadToGood is the probability in [0, 1] of returning to the good state
	// after a datagram sent in the bad state.
	BadToGood float64
	// GoodDropRate is the drop probability in [0, 1] while in the good state.
	GoodDropRate float64
	// BadDropRate is the drop probability in [0, 1] while in the bad state.
	BadDropRate float64
}

func (g GilbertElliottConfig) active() bool {
	return g.GoodToBad > 0 || g.BadToGood > 0 || g.GoodDropRate > 0 || g.BadDropRate > 0
}

func validateGilbertElliott(g GilbertElliottConfig) {
	checkFaultRate("BurstLoss.GoodToBad", g.GoodToBad)
	checkFaultRate("BurstLoss.BadToGood", g.BadToGood)
	checkFaultRate("BurstLoss.GoodDropRate", g.GoodDropRate)
	checkFaultRate("BurstLoss.BadDropRate", g.BadDropRate)
}

// PacketConfig configures deterministic UDP delay, reordering, loss, burst
// loss, duplication, truncation, corruption, and receive-queue capacity on a
// [Net]. Values are comparable with ==.
type PacketConfig struct {
	// MinDelay is the minimum one-way flight delay added to each delivered datagram.
	MinDelay time.Duration
	// MaxDelay is the maximum one-way flight delay. When positive, each datagram
	// samples a uniform delay in [MinDelay, MaxDelay], which can reorder datagrams.
	// Zero uses MinDelay as a fixed delay.
	MaxDelay time.Duration
	// TailRate is the probability in [0, 1] of adding TailDelay on top of the sampled delay.
	TailRate float64
	// TailDelay is the extra delay added when TailRate triggers.
	TailDelay time.Duration
	// DropRate is the probability in [0, 1] of silently dropping a datagram.
	DropRate float64
	// DupRate is the probability in [0, 1] of delivering a duplicate copy after an
	// additional random delay in [0, max(MinDelay, MaxDelay)].
	DupRate float64
	// TruncateRate is the probability in [0, 1] of truncating a non-empty datagram.
	TruncateRate float64
	// CorruptRate is the probability in [0, 1] of flipping one random bit in a non-empty datagram.
	CorruptRate float64
	// MaxTruncate bounds the post-truncation byte length when TruncateRate triggers.
	// Zero truncates to a random length shorter than the original payload.
	MaxTruncate int
	// QueueCap sets the destination receive queue capacity in datagrams. Zero uses
	// DefaultPacketQueueCap (128), or the switch-wide QueueCap on a per-link override.
	QueueCap int
	// BurstLoss configures optional two-state Markov burst loss evaluated before DropRate.
	BurstLoss GilbertElliottConfig
}

func validatePacketConfig(cfg PacketConfig) {
	if cfg.MinDelay < 0 {
		panic("wiretest: negative MinDelay")
	}
	if cfg.MaxDelay < 0 {
		panic("wiretest: negative MaxDelay")
	}
	if cfg.MaxDelay > 0 && cfg.MaxDelay < cfg.MinDelay {
		panic("wiretest: MaxDelay < MinDelay")
	}
	if cfg.TailDelay < 0 {
		panic("wiretest: negative TailDelay")
	}
	checkFaultRate("TailRate", cfg.TailRate)
	checkFaultRate("DropRate", cfg.DropRate)
	checkFaultRate("DupRate", cfg.DupRate)
	checkFaultRate("TruncateRate", cfg.TruncateRate)
	checkFaultRate("CorruptRate", cfg.CorruptRate)
	validateGilbertElliott(cfg.BurstLoss)
	if cfg.MaxTruncate < 0 {
		panic("wiretest: negative MaxTruncate")
	}
	if cfg.QueueCap < 0 {
		panic("wiretest: negative QueueCap")
	}
}

// StreamConfig configures deterministic TCP link delay, jitter, tail latency,
// bandwidth, segmentation, disconnect and reset probability, buffer size,
// accept backlog, handshake delay, and blackhole timeouts on a [Net]. Values
// are comparable with ==.
type StreamConfig struct {
	// MinDelay is the minimum base one-way propagation delay drawn per direction at connection establishment.
	MinDelay time.Duration
	// MaxDelay is the maximum base one-way propagation delay drawn from [MinDelay, MaxDelay]. Zero uses MinDelay.
	MaxDelay time.Duration
	// MaxJitter is the maximum uniform per-chunk delay in [0, MaxJitter] added without reordering stream bytes.
	MaxJitter time.Duration
	// TailRate is the probability in [0, 1] of adding TailDelay to an outbound chunk without reordering bytes.
	TailRate float64
	// TailDelay is the extra per-chunk delay added when TailRate triggers.
	TailDelay time.Duration
	// Bandwidth caps stream throughput per direction in bytes per second when positive.
	Bandwidth int64
	// MinSegment is the minimum per-transfer byte cap drawn at connection establishment when MaxSegment > 0 (0 means 1). Setting MinSegment > 0 with MaxSegment == 0 panics.
	MinSegment int
	// MaxSegment is the maximum per-transfer byte cap drawn from [max(MinSegment, 1), MaxSegment] when positive.
	MaxSegment int
	// DisconnectRate is the probability in [0, 1] at connection establishment of arming a mid-stream byte-count disconnect.
	DisconnectRate float64
	// MinDisconnectByte is the minimum outbound byte threshold for an armed DisconnectRate cutoff (0 means 1).
	MinDisconnectByte int64
	// MaxDisconnectByte is the maximum outbound byte threshold for an armed DisconnectRate cutoff.
	MaxDisconnectByte int64
	// ResetRate is the probability in [0, 1] that an armed DisconnectRate cutoff aborts with syscall.ECONNRESET instead of io.EOF.
	ResetRate float64
	// ReadBufferSize configures the per-direction receive buffer capacity in bytes.
	// Zero and -1 select unlimited (DefaultPipeBufferSize); positive values enable
	// deterministic backpressure at that byte limit.
	ReadBufferSize int
	// HandshakeDelay is the virtual duration a TCP dial spends in handshake before entering the listener backlog.
	HandshakeDelay time.Duration
	// Backlog configures the bounded TCP accept queue depth. Zero selects
	// DefaultTCPBacklog (128).
	Backlog int
	// BlackholeTimeout aborts a connection locally with syscall.ETIMEDOUT when
	// outbound writes go unacknowledged across a blocked or one-way path for
	// this duration. Zero disables blackhole timeout.
	BlackholeTimeout time.Duration
	// HealReset aborts connections with ECONNRESET when healing a partition if
	// the stream experienced a blocked write while partitioned.
	HealReset bool
}

func validateStreamConfig(cfg StreamConfig) {
	if cfg.MinDelay < 0 {
		panic("wiretest: negative MinDelay")
	}
	if cfg.MaxDelay < 0 {
		panic("wiretest: negative MaxDelay")
	}
	if cfg.MaxDelay > 0 && cfg.MaxDelay < cfg.MinDelay {
		panic("wiretest: MaxDelay < MinDelay")
	}
	if cfg.MaxJitter < 0 {
		panic("wiretest: negative MaxJitter")
	}
	if cfg.TailDelay < 0 {
		panic("wiretest: negative TailDelay")
	}
	checkFaultRate("TailRate", cfg.TailRate)
	if cfg.Bandwidth < 0 {
		panic("wiretest: negative Bandwidth")
	}
	if cfg.MinSegment < 0 {
		panic("wiretest: negative MinSegment")
	}
	if cfg.MaxSegment < 0 {
		panic("wiretest: negative MaxSegment")
	}
	if cfg.MinSegment > 0 && cfg.MaxSegment == 0 {
		panic("wiretest: MinSegment requires positive MaxSegment")
	}
	if cfg.MaxSegment > 0 && cfg.MinSegment > cfg.MaxSegment {
		panic("wiretest: MinSegment > MaxSegment")
	}
	checkFaultRate("DisconnectRate", cfg.DisconnectRate)
	if cfg.MinDisconnectByte < 0 {
		panic("wiretest: negative MinDisconnectByte")
	}
	if cfg.MaxDisconnectByte < 0 {
		panic("wiretest: negative MaxDisconnectByte")
	}
	if cfg.MaxDisconnectByte > 0 && cfg.MinDisconnectByte > cfg.MaxDisconnectByte {
		panic("wiretest: MinDisconnectByte > MaxDisconnectByte")
	}
	checkFaultRate("ResetRate", cfg.ResetRate)
	if cfg.ReadBufferSize < -1 {
		panic("wiretest: ReadBufferSize must be >= -1")
	}
	if cfg.HandshakeDelay < 0 {
		panic("wiretest: negative HandshakeDelay")
	}
	if cfg.Backlog < 0 {
		panic("wiretest: negative Backlog")
	}
	if cfg.BlackholeTimeout < 0 {
		panic("wiretest: negative BlackholeTimeout")
	}
}

func (c StreamConfig) effectiveBufferSize() int {
	if c.ReadBufferSize <= 0 {
		return normalizeBufferSize(DefaultPipeBufferSize)
	}
	return normalizeBufferSize(c.ReadBufferSize)
}

func (c StreamConfig) effectiveBacklog() int {
	if c.Backlog <= 0 {
		return DefaultTCPBacklog
	}
	return c.Backlog
}

// packetFaultRNG isolates each packet fault type onto its own PCG stream so
// adding fields never perturbs existing seeds.
type packetFaultRNG struct {
	delay           *rand.PCG
	tail            *rand.PCG
	drop            *rand.PCG
	burst           *rand.PCG
	dup             *rand.PCG
	trunc           *rand.PCG
	corrupt         *rand.PCG
	inBadBurstState bool
}

func newPacketFaultRNG(seed uint64, from, to netip.AddrPort) *packetFaultRNG {
	base := splitMix64(hashAddrPort(seed^0x5544505f46524f4d, from) ^ hashAddrPort(seed^0x5544505f44455354, to))
	return &packetFaultRNG{
		delay:   newPCG(base, 0x101),
		tail:    newPCG(base, 0x102),
		drop:    newPCG(base, 0x103),
		burst:   newPCG(base, 0x104),
		dup:     newPCG(base, 0x105),
		trunc:   newPCG(base, 0x106),
		corrupt: newPCG(base, 0x107),
	}
}

func (r *packetFaultRNG) drawDelay(cfg PacketConfig) time.Duration {
	maxD := cfg.MaxDelay
	if maxD == 0 {
		maxD = cfg.MinDelay
	}
	d := drawDurationInclusive(r.delay, cfg.MinDelay, maxD)
	if cfg.TailRate > 0 && cfg.TailDelay > 0 && rollProb(r.tail, cfg.TailRate) {
		d = addDurationDurClamped(d, cfg.TailDelay)
	}
	return d
}

func (r *packetFaultRNG) drawDrop(cfg PacketConfig) bool {
	if cfg.BurstLoss.active() {
		pDrop := cfg.BurstLoss.GoodDropRate
		if r.inBadBurstState {
			pDrop = cfg.BurstLoss.BadDropRate
			if rollProb(r.burst, cfg.BurstLoss.BadToGood) {
				r.inBadBurstState = false
			}
		} else if rollProb(r.burst, cfg.BurstLoss.GoodToBad) {
			r.inBadBurstState = true
		}
		if rollProb(r.burst, pDrop) {
			return true
		}
	}
	return cfg.DropRate > 0 && rollProb(r.drop, cfg.DropRate)
}

func (n *Net) applyPacketConfigLocked(now time.Time, rng *packetFaultRNG, cfg PacketConfig, srcAP, dstAP netip.AddrPort, outData []byte) (data []byte, delay time.Duration, dup bool, dupDelay time.Duration, dropped bool) {
	if rng.drawDrop(cfg) {
		n.pktStats.Dropped++
		n.recordTraceLocked(TraceEvent{
			At:     now,
			Kind:   TracePacketDropped,
			From:   srcAP,
			To:     dstAP,
			Reason: "drop",
		}, outData)
		return nil, 0, false, 0, true
	}
	modified := false
	if cfg.TruncateRate > 0 && len(outData) > 0 && rollProb(rng.trunc, cfg.TruncateRate) {
		maxT := cfg.MaxTruncate
		if maxT <= 0 {
			maxT = len(outData) - 1
		}
		if maxT >= len(outData) {
			maxT = len(outData) - 1
		}
		cutLen := 0
		if maxT > 0 {
			cutLen = drawIntInclusive(rng.trunc, 1, maxT)
		}
		outData = outData[:cutLen]
		n.pktStats.Truncated++
		modified = true
	}
	if cfg.CorruptRate > 0 && len(outData) > 0 && rollProb(rng.corrupt, cfg.CorruptRate) {
		idx := int(drawUint64Bound(rng.corrupt, uint64(len(outData))))
		bit := byte(1 << drawUint64Bound(rng.corrupt, 8))
		outData[idx] ^= bit
		n.pktStats.Corrupted++
		modified = true
	}
	if modified {
		n.recordTraceLocked(TraceEvent{
			At:     now,
			Kind:   TracePacketModified,
			From:   srcAP,
			To:     dstAP,
			Reason: "modify",
		}, outData)
	}
	delay = rng.drawDelay(cfg)
	if cfg.DupRate > 0 && rollProb(rng.dup, cfg.DupRate) {
		dup = true
		extraMax := max(cfg.MaxDelay, cfg.MinDelay)
		dupDelay = drawDurationInclusive(rng.dup, 0, extraMax)
	}
	return outData, delay, dup, dupDelay, false
}

func addDurationDurClamped(a, b time.Duration) time.Duration {
	if b <= 0 {
		return a
	}
	if a > math.MaxInt64-b {
		return math.MaxInt64
	}
	return a + b
}

type streamFaultRNG struct {
	delay   *rand.PCG
	jitter  *rand.PCG
	tail    *rand.PCG
	segment *rand.PCG
	cut     *rand.PCG
	reset   *rand.PCG
}

func newStreamFaultRNG(seed uint64) *streamFaultRNG {
	return &streamFaultRNG{
		delay:   newPCG(seed, 0x201),
		jitter:  newPCG(seed, 0x202),
		tail:    newPCG(seed, 0x203),
		segment: newPCG(seed, 0x204),
		cut:     newPCG(seed, 0x205),
		reset:   newPCG(seed, 0x206),
	}
}

type defaultStreamPolicy struct {
	mu           lock.Mutex
	cfg          StreamConfig
	rng          *streamFaultRNG
	baseDelay    time.Duration
	txBusyUntil  time.Time
	cutArmed     bool
	cutRemaining int64
	cutReset     bool
	maxSeg       int
	segmented    bool
	delayed      bool
}

func newDefaultStreamPolicy(meta StreamLinkMeta, cfg StreamConfig) *defaultStreamPolicy {
	rng := newStreamFaultRNG(meta.Seed)
	p := &defaultStreamPolicy{
		cfg: cfg,
		rng: rng,
	}
	p.drawInitialLocked(cfg)
	return p
}

func (p *defaultStreamPolicy) drawInitialLocked(cfg StreamConfig) {
	maxD := cfg.MaxDelay
	if maxD == 0 {
		maxD = cfg.MinDelay
	}
	p.baseDelay = drawDurationInclusive(p.rng.delay, cfg.MinDelay, maxD)
	if p.baseDelay > 0 || cfg.MaxJitter > 0 || cfg.TailDelay > 0 || cfg.Bandwidth > 0 {
		p.delayed = p.baseDelay > 0 || cfg.Bandwidth > 0 || (cfg.MaxJitter > 0) || (cfg.TailRate > 0 && cfg.TailDelay > 0)
	}
	if cfg.MaxSegment > 0 {
		minS := cfg.MinSegment
		if minS <= 0 {
			minS = 1
		}
		p.maxSeg = drawIntInclusive(p.rng.segment, minS, cfg.MaxSegment)
		p.segmented = p.maxSeg > 0
	}
	if cfg.DisconnectRate > 0 && rollProb(p.rng.cut, cfg.DisconnectRate) {
		p.cutArmed = true
		minB := cfg.MinDisconnectByte
		if minB <= 0 {
			minB = 1
		}
		maxB := cfg.MaxDisconnectByte
		if maxB < minB {
			maxB = minB
		}
		p.cutRemaining = drawInt64Inclusive(p.rng.cut, minB, maxB)
		p.cutReset = cfg.ResetRate > 0 && rollProb(p.rng.reset, cfg.ResetRate)
	}
}

func (p *defaultStreamPolicy) MaxReadSegment() int {
	p.mu.Lock()
	cap := p.maxSeg
	p.mu.Unlock()
	return cap
}

func (p *defaultStreamPolicy) updateLiveConfig(cfg StreamConfig) {
	p.mu.Lock()
	physChanged := p.cfg.MinDelay != cfg.MinDelay ||
		p.cfg.MaxDelay != cfg.MaxDelay ||
		p.cfg.MaxJitter != cfg.MaxJitter ||
		p.cfg.TailRate != cfg.TailRate ||
		p.cfg.TailDelay != cfg.TailDelay ||
		p.cfg.Bandwidth != cfg.Bandwidth
	p.cfg = cfg
	if physChanged {
		maxD := cfg.MaxDelay
		if maxD == 0 {
			maxD = cfg.MinDelay
		}
		p.baseDelay = drawDurationInclusive(p.rng.delay, cfg.MinDelay, maxD)
		p.txBusyUntil = time.Time{}
	}
	p.mu.Unlock()
}

func (p *defaultStreamPolicy) PlanChunk(now time.Time, chunk []byte) ChunkPlan {
	p.mu.Lock()
	defer p.mu.Unlock()
	size := len(chunk)
	if p.maxSeg > 0 && size > p.maxSeg {
		size = p.maxSeg
	}
	var disc, rst bool
	if p.cutArmed {
		if int64(size) >= p.cutRemaining {
			size = int(p.cutRemaining)
			p.cutRemaining = 0
			p.cutArmed = false
			disc = true
			rst = p.cutReset
		} else {
			p.cutRemaining -= int64(size)
		}
	}
	serialStart := now
	if p.txBusyUntil.After(serialStart) {
		serialStart = p.txBusyUntil
	}
	serialDelay := serializationDuration(size, p.cfg.Bandwidth)
	serialEnd := addDurationClamped(serialStart, serialDelay)
	p.txBusyUntil = serialEnd

	propDelay := p.baseDelay
	if p.cfg.MaxJitter > 0 {
		propDelay = addDurationDurClamped(propDelay, drawDurationInclusive(p.rng.jitter, 0, p.cfg.MaxJitter))
	}
	if p.cfg.TailRate > 0 && p.cfg.TailDelay > 0 && rollProb(p.rng.tail, p.cfg.TailRate) {
		propDelay = addDurationDurClamped(propDelay, p.cfg.TailDelay)
	}
	return ChunkPlan{
		Size:       size,
		DeliverAt:  addDurationClamped(serialEnd, propDelay),
		Disconnect: disc,
		Reset:      rst,
	}
}

// SetPacketConfig sets the switch-wide default [PacketConfig]. Panics if cfg
// is invalid.
func (n *Net) SetPacketConfig(cfg PacketConfig) {
	validatePacketConfig(cfg)
	n.mu.Lock()
	n.pktCfg = cfg
	n.mu.Unlock()
}

// PacketConfig returns the switch-wide default [PacketConfig].
func (n *Net) PacketConfig() PacketConfig {
	n.mu.Lock()
	cfg := n.pktCfg
	n.mu.Unlock()
	return cfg
}

// SetLinkPacketConfig overrides UDP [PacketConfig] for directed (from -> to)
// traffic. Port 0 or [*net.IPAddr] matches all ports on that IP. Panics if cfg
// is invalid or from/to is nil or invalid.
func (n *Net) SetLinkPacketConfig(from, to net.Addr, cfg PacketConfig) {
	validatePacketConfig(cfg)
	lk := linkKey{
		from: mustAddrSelector("SetLinkPacketConfig", from),
		to:   mustAddrSelector("SetLinkPacketConfig", to),
	}
	n.mu.Lock()
	if !n.closed {
		n.linkPktCfgs[lk] = cfg
	}
	n.mu.Unlock()
}

// ClearLinkPacketConfig removes the exact directed link override. Panics if
// from or to is nil or invalid.
func (n *Net) ClearLinkPacketConfig(from, to net.Addr) {
	lk := linkKey{
		from: mustAddrSelector("ClearLinkPacketConfig", from),
		to:   mustAddrSelector("ClearLinkPacketConfig", to),
	}
	n.mu.Lock()
	delete(n.linkPktCfgs, lk)
	n.mu.Unlock()
}

// SetStreamConfig sets the switch-wide default [StreamConfig] and updates
// active listeners and live stream buffer sizes and physics while preserving
// more-specific per-link overrides. Panics if cfg is invalid.
func (n *Net) SetStreamConfig(cfg StreamConfig) {
	validateStreamConfig(cfg)
	n.mu.Lock()
	n.streamCfg = cfg
	for _, ln := range valuesByAddr(n.tcpListeners) {
		ln.setConfigLocked(cfg)
	}
	n.mu.Unlock()

	n.refreshActiveStreamConfigs(func(*activeStream, bool) bool { return true })
}

// StreamConfig returns the switch-wide default [StreamConfig].
func (n *Net) StreamConfig() StreamConfig {
	n.mu.Lock()
	cfg := n.streamCfg
	n.mu.Unlock()
	return cfg
}

// SetLinkStreamConfig overrides TCP [StreamConfig] for directed (from -> to)
// traffic and updates matching active stream halves live while preserving
// more-specific per-link overrides. Panics if cfg is invalid or from/to is nil
// or invalid.
func (n *Net) SetLinkStreamConfig(from, to net.Addr, cfg StreamConfig) {
	validateStreamConfig(cfg)
	lk := linkKey{
		from: mustAddrSelector("SetLinkStreamConfig", from),
		to:   mustAddrSelector("SetLinkStreamConfig", to),
	}
	n.mu.Lock()
	if n.closed {
		n.mu.Unlock()
		return
	}
	n.linkStreamCfgs[lk] = cfg
	n.mu.Unlock()

	n.refreshActiveStreamConfigs(func(st *activeStream, fromCli bool) bool {
		if fromCli {
			return selectorCovers(lk.from, st.cliAP) && selectorCoversDual(lk.to, st.srvAP, st.srvDualStack)
		}
		return selectorCoversDual(lk.from, st.srvAP, st.srvDualStack) && selectorCovers(lk.to, st.cliAP)
	})
}

// ClearLinkStreamConfig removes the exact directed TCP override and refreshes
// live physical parameters and buffer sizes on matching active stream halves
// while preserving dial-time one-shot fault draws. Panics if from or to is nil
// or invalid.
func (n *Net) ClearLinkStreamConfig(from, to net.Addr) {
	lk := linkKey{
		from: mustAddrSelector("ClearLinkStreamConfig", from),
		to:   mustAddrSelector("ClearLinkStreamConfig", to),
	}
	n.mu.Lock()
	delete(n.linkStreamCfgs, lk)
	n.mu.Unlock()

	n.refreshActiveStreamConfigs(func(st *activeStream, fromCli bool) bool {
		if fromCli {
			return selectorCovers(lk.from, st.cliAP) && selectorCoversDual(lk.to, st.srvAP, st.srvDualStack)
		}
		return selectorCoversDual(lk.from, st.srvAP, st.srvDualStack) && selectorCovers(lk.to, st.cliAP)
	})
}

func (n *Net) refreshActiveStreamConfigs(match func(st *activeStream, fromCli bool) bool) {
	type updateItem struct {
		conn *StreamConn
		peer *StreamConn
		cfg  StreamConfig
	}
	n.mu.Lock()
	var updates []updateItem
	var aborts []*StreamConn
	now := time.Now()
	for _, st := range n.sortedStreamsLocked() {
		if match(st, true) {
			cfg := n.effectiveStreamCfgForHalfLocked(st, true)
			updates = append(updates, updateItem{
				conn: st.cliConn,
				peer: st.srvConn,
				cfg:  cfg,
			})
			aborts = append(aborts, n.rescheduleBlackholeCheckLocked(st, true, cfg.BlackholeTimeout, now)...)
		}
		if match(st, false) {
			cfg := n.effectiveStreamCfgForHalfLocked(st, false)
			updates = append(updates, updateItem{
				conn: st.srvConn,
				peer: st.cliConn,
				cfg:  cfg,
			})
			aborts = append(aborts, n.rescheduleBlackholeCheckLocked(st, false, cfg.BlackholeTimeout, now)...)
		}
	}
	n.mu.Unlock()

	for _, u := range updates {
		u.peer.end.SetReadBufferSize(u.cfg.effectiveBufferSize())
		if p, ok := u.conn.ctrlPolicy().(*defaultStreamPolicy); ok {
			p.updateLiveConfig(u.cfg)
		}
	}
	n.finishPostUnlock(aborts)
}

func (c *StreamConn) ctrlPolicy() StreamOutboundPolicy {
	c.ctrlMu.Lock()
	p := c.policy
	c.ctrlMu.Unlock()
	return p
}

// onStreamWriteActivity records the oldest unacknowledged write epoch for a
// blocked stream direction and schedules a single blackhole timeout check per
// epoch when BlackholeTimeout > 0.
func (n *Net) onStreamWriteActivity(st *activeStream, fromCli bool, seq uint64, at time.Time) {
	n.mu.Lock()
	if n.closed {
		n.mu.Unlock()
		return
	}
	if fromCli && st.cliToSrvPartBlocked {
		st.dirty = true
	} else if !fromCli && st.srvToCliPartBlocked {
		st.dirty = true
	}
	if !(st.cliToSrvBlocked || st.srvToCliBlocked) {
		n.mu.Unlock()
		return
	}
	if fromCli {
		if st.cliUnackedSeq == 0 {
			st.cliUnackedSeq = seq
			st.cliUnackedSince = at
		}
	} else {
		if st.srvUnackedSeq == 0 {
			st.srvUnackedSeq = seq
			st.srvUnackedSince = at
		}
	}
	n.armBlackholeCheckLocked(st, fromCli)
	n.mu.Unlock()
}

func (n *Net) armBlackholeCheckLocked(st *activeStream, fromCli bool) {
	if n.closed {
		return
	}
	cfg := n.effectiveStreamCfgForHalfLocked(st, fromCli)
	if cfg.BlackholeTimeout <= 0 {
		return
	}
	var seq, gen uint64
	var since time.Time
	if fromCli {
		if st.cliUnackedSeq == 0 || (st.cliBlackholeSeq == st.cliUnackedSeq && st.cliBlackholeTimeout == cfg.BlackholeTimeout) {
			return
		}
		seq = st.cliUnackedSeq
		since = st.cliUnackedSince
		st.cliBlackholeSeq = seq
		st.cliBlackholeTimeout = cfg.BlackholeTimeout
		st.cliBlackholeGen++
		gen = st.cliBlackholeGen
	} else {
		if st.srvUnackedSeq == 0 || (st.srvBlackholeSeq == st.srvUnackedSeq && st.srvBlackholeTimeout == cfg.BlackholeTimeout) {
			return
		}
		seq = st.srvUnackedSeq
		since = st.srvUnackedSince
		st.srvBlackholeSeq = seq
		st.srvBlackholeTimeout = cfg.BlackholeTimeout
		st.srvBlackholeGen++
		gen = st.srvBlackholeGen
	}
	due := addDurationClamped(since, cfg.BlackholeTimeout)
	_, preempted := n.events.Push(due, scheduledEvent{
		kind:     evBlackholeCheck,
		stream:   st,
		fromCli:  fromCli,
		writeSeq: seq,
		bhGen:    gen,
	})
	n.sched.EnsureStartedLocked(n.events.Len() > 0, preempted)
}

func (n *Net) rescheduleBlackholeCheckLocked(st *activeStream, fromCli bool, timeout time.Duration, now time.Time) []*StreamConn {
	if n.closed || st.isTerminatedLocked() || !(st.cliToSrvBlocked || st.srvToCliBlocked) {
		return nil
	}
	var (
		unackedSeq uint64
		since      time.Time
		bhSeq      *uint64
		bhGen      *uint64
		bhTimeout  *time.Duration
	)
	if fromCli {
		unackedSeq = st.cliUnackedSeq
		since = st.cliUnackedSince
		bhSeq = &st.cliBlackholeSeq
		bhGen = &st.cliBlackholeGen
		bhTimeout = &st.cliBlackholeTimeout
	} else {
		unackedSeq = st.srvUnackedSeq
		since = st.srvUnackedSince
		bhSeq = &st.srvBlackholeSeq
		bhGen = &st.srvBlackholeGen
		bhTimeout = &st.srvBlackholeTimeout
	}
	if unackedSeq == 0 {
		return nil
	}
	if timeout <= 0 {
		if *bhSeq != 0 {
			*bhSeq = 0
			*bhTimeout = 0
			*bhGen++
		}
		return nil
	}
	if *bhSeq == unackedSeq && *bhTimeout == timeout {
		return nil
	}
	*bhSeq = unackedSeq
	*bhTimeout = timeout
	*bhGen++
	due := addDurationClamped(since, timeout)
	_, preempted := n.events.Push(due, scheduledEvent{
		kind:     evBlackholeCheck,
		stream:   st,
		fromCli:  fromCli,
		writeSeq: unackedSeq,
		bhGen:    *bhGen,
	})
	aborts := n.flushDueLocked(now)
	n.sched.EnsureStartedLocked(n.events.Len() > 0, preempted)
	return aborts
}

func (n *Net) handleBlackholeCheckLocked(now time.Time, ev scheduledEvent) (abortConn *StreamConn) {
	st := ev.stream
	if st == nil || ev.writeSeq == 0 {
		return nil
	}
	if _, ok := n.streams[st.srvConn]; !ok {
		return nil
	}
	if !(st.cliToSrvBlocked || st.srvToCliBlocked) {
		return nil
	}
	if ev.fromCli {
		if st.cliUnackedSeq != ev.writeSeq || st.cliBlackholeGen != ev.bhGen {
			return nil
		}
		st.cliUnackedSeq = 0
		st.cliUnackedSince = time.Time{}
		st.cliBlackholeSeq = 0
		st.cliBlackholeTimeout = 0
		abortConn = st.cliConn
		n.recordTraceLocked(TraceEvent{
			ConnSeq: st.seq,
			At:      now,
			Kind:    TraceConnTimedOut,
			From:    st.cliAP,
			To:      st.srvAP,
			Reason:  "blackhole",
		}, nil)
	} else {
		if st.srvUnackedSeq != ev.writeSeq || st.srvBlackholeGen != ev.bhGen {
			return nil
		}
		st.srvUnackedSeq = 0
		st.srvUnackedSince = time.Time{}
		st.srvBlackholeSeq = 0
		st.srvBlackholeTimeout = 0
		abortConn = st.srvConn
		n.recordTraceLocked(TraceEvent{
			ConnSeq: st.seq,
			At:      now,
			Kind:    TraceConnTimedOut,
			From:    st.srvAP,
			To:      st.cliAP,
			Reason:  "blackhole",
		}, nil)
	}
	return abortConn
}

func keepAliveTimeout(cfg net.KeepAliveConfig) time.Duration {
	idle := cfg.Idle
	if idle <= 0 {
		idle = 15 * time.Second
	}
	interval := cfg.Interval
	if interval <= 0 {
		interval = 15 * time.Second
	}
	count := cfg.Count
	if count <= 0 {
		count = 9
	}
	var probes time.Duration
	if int64(interval) > math.MaxInt64/int64(count) {
		probes = math.MaxInt64
	} else {
		probes = interval * time.Duration(count)
	}
	return addDurationDurClamped(idle, probes)
}

func (n *Net) armKeepAliveLocked(st *activeStream, fromCli bool) {
	if n.closed {
		return
	}
	if _, ok := n.streams[st.srvConn]; !ok {
		return
	}
	if !(st.cliToSrvBlocked || st.srvToCliBlocked) {
		return
	}
	var (
		on   bool
		cfg  net.KeepAliveConfig
		gen  uint64
		conn *StreamConn
	)
	if fromCli {
		on, cfg, conn = st.cliKeepAliveOn, st.cliKeepAliveCfg, st.cliConn
	} else {
		on, cfg, conn = st.srvKeepAliveOn, st.srvKeepAliveCfg, st.srvConn
	}
	if !on || conn.end.Snapshot().State != core.LifeOpen {
		return
	}
	if fromCli {
		st.cliKeepAliveGen++
		gen = st.cliKeepAliveGen
	} else {
		st.srvKeepAliveGen++
		gen = st.srvKeepAliveGen
	}
	due := addDurationClamped(time.Now(), keepAliveTimeout(cfg))
	_, preempted := n.events.Push(due, scheduledEvent{
		kind:    evKeepAliveCheck,
		stream:  st,
		fromCli: fromCli,
		kaGen:   gen,
	})
	n.sched.EnsureStartedLocked(n.events.Len() > 0, preempted)
}

func (n *Net) scheduleKeepAliveLocked(st *activeStream, fromCli bool, on bool, cfg net.KeepAliveConfig) {
	if fromCli {
		st.cliKeepAliveGen++
		st.cliKeepAliveOn = on
		st.cliKeepAliveCfg = cfg
	} else {
		st.srvKeepAliveGen++
		st.srvKeepAliveOn = on
		st.srvKeepAliveCfg = cfg
	}
	if !on || n.closed {
		return
	}
	n.armKeepAliveLocked(st, fromCli)
}

func (n *Net) handleKeepAliveCheckLocked(now time.Time, ev scheduledEvent) (abortConn *StreamConn) {
	st := ev.stream
	if st == nil {
		return nil
	}
	if _, ok := n.streams[st.srvConn]; !ok {
		return nil
	}
	var kaOn bool
	if ev.fromCli {
		if ev.kaGen != st.cliKeepAliveGen {
			return nil
		}
		kaOn = st.cliKeepAliveOn
	} else {
		if ev.kaGen != st.srvKeepAliveGen {
			return nil
		}
		kaOn = st.srvKeepAliveOn
	}
	if !kaOn || !(st.cliToSrvBlocked || st.srvToCliBlocked) {
		return nil
	}
	from, to := st.srvAP, st.cliAP
	if ev.fromCli {
		abortConn = st.cliConn
		from, to = st.cliAP, st.srvAP
	} else {
		abortConn = st.srvConn
	}
	if abortConn.end.Snapshot().State != core.LifeOpen {
		return nil
	}
	n.recordTraceLocked(TraceEvent{
		ConnSeq: st.seq,
		At:      now,
		Kind:    TraceConnTimedOut,
		From:    from,
		To:      to,
		Reason:  "keepalive",
	}, nil)
	return abortConn
}

func (n *Net) abortStreamLocalAfterUnlock(conns []*StreamConn) {
	for _, sc := range conns {
		_ = sc.abortLocal(syscall.ETIMEDOUT)
		sc.gate.NotifyDeadline(true)
		sc.gate.NotifyDeadline(false)
	}
}
