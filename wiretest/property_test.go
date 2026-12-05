package wiretest_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/amikai/testkit/wiretest"
)

type actionReader struct {
	data []byte
	pos  int
}

func (r *actionReader) remaining() int { return len(r.data) - r.pos }
func (r *actionReader) bool() bool     { return r.u8()&1 == 1 }

func (r *actionReader) u8() byte {
	if r.pos >= len(r.data) {
		return 0
	}
	b := r.data[r.pos]
	r.pos++
	return b
}

func (r *actionReader) u64() uint64 {
	var b [8]byte
	for i := range b {
		b[i] = r.u8()
	}
	return binary.LittleEndian.Uint64(b[:])
}

func (r *actionReader) intN(n int) int {
	if n <= 1 {
		return 0
	}
	if n <= 256 {
		return int(r.u8()) % n
	}
	return int(uint16(r.u8())|uint16(r.u8())<<8) % n
}

func (r *actionReader) ms(lo, hi int) time.Duration {
	return time.Duration(lo+r.intN(hi-lo+1)) * time.Millisecond
}

type deadlineMode uint8

const (
	dlClear deadlineMode = iota
	dlPast
	dlFuture
)

func (r *actionReader) deadlineMode() (deadlineMode, time.Duration) {
	switch r.intN(3) {
	case 1:
		return dlPast, r.ms(1, 10)
	case 2:
		return dlFuture, r.ms(1, 25)
	default:
		return dlClear, 0
	}
}

func resolveDeadline(mode deadlineMode, d time.Duration) time.Time {
	switch mode {
	case dlPast:
		return time.Now().Add(-d)
	case dlFuture:
		return time.Now().Add(d)
	default:
		return time.Time{}
	}
}

func dlExpiredAt(now, dl time.Time) bool { return !dl.IsZero() && !now.Before(dl) }
func dlExpired(dl time.Time) bool        { return dlExpiredAt(time.Now(), dl) }

type checkFail struct{ err error }

type reqFn func(bool, string, ...any)

func runCheck(fn func(req reqFn)) (err error) {
	defer func() {
		if r := recover(); r != nil {
			if cf, ok := r.(checkFail); ok {
				err = cf.err
				return
			}
			panic(r)
		}
	}()
	fn(func(ok bool, format string, args ...any) {
		if !ok {
			panic(checkFail{fmt.Errorf(format, args...)})
		}
	})
	return nil
}

func randomBytes(rng *rand.Rand, n int) []byte {
	b := make([]byte, n)
	for i := 0; i < n; i += 8 {
		v := rng.Uint64()
		for j := 0; j < 8 && i+j < n; j++ {
			b[i+j] = byte(v >> (8 * j))
		}
	}
	return b
}

func runProperty[A any](t *testing.T, trials int, baseSeed uint64, rawBytes int, decode func([]byte) []A, check func([]A) error) {
	t.Helper()
	runPropertyRaw(t, trials, baseSeed, rawBytes, decode, func(actions []A) error {
		var err error
		synctest.Test(t, func(t *testing.T) { err = check(actions) })
		return err
	})
}

func runPropertyRaw[A any](t *testing.T, trials int, baseSeed uint64, rawBytes int, decode func([]byte) []A, check func([]A) error) {
	t.Helper()
	for trial := range trials {
		rng := rand.New(rand.NewPCG(baseSeed, uint64(trial)))
		actions := decode(randomBytes(rng, rawBytes))
		if err := check(actions); err != nil {
			minimal, minErr := shrinkActions(actions, err, check)
			var sb strings.Builder
			for i, a := range minimal {
				fmt.Fprintf(&sb, "  [%d] %+v\n", i, a)
			}
			t.Fatalf("property failed (baseSeed=%d trial=%d, shrunk %d -> %d actions): %v\n%s",
				baseSeed, trial, len(actions), len(minimal), minErr, sb.String())
		}
	}
}

func shrinkActions[A any](actions []A, initialErr error, check func([]A) error) ([]A, error) {
	cur, curErr := slices.Clone(actions), initialErr
	if len(cur) == 0 {
		return cur, curErr
	}
	if err := check(nil); err != nil {
		return nil, err
	}
	for gran := 2; len(cur) >= 2; {
		gran = min(gran, len(cur))
		removed := false
		for i := range gran {
			s, e := i*len(cur)/gran, (i+1)*len(cur)/gran
			if s == e {
				continue
			}
			cand := append(slices.Clone(cur[:s]), cur[e:]...)
			if err := check(cand); err != nil {
				cur, curErr, gran, removed = cand, err, max(gran-1, 2), true
				break
			}
		}
		if !removed {
			if gran >= len(cur) {
				break
			}
			gran = min(gran*2, len(cur))
		}
	}
	for len(cur) > 0 {
		removed := false
		for i := range cur {
			cand := append(slices.Clone(cur[:i]), cur[i+1:]...)
			if err := check(cand); err != nil {
				cur, curErr, removed = cand, err, true
				break
			}
		}
		if !removed {
			break
		}
	}
	return cur, curErr
}

func classifyErr(err error) string {
	switch {
	case err == nil:
		return "nil"
	case errors.Is(err, wiretest.ErrDisconnected):
		return "ErrDisconnected"
	case errors.Is(err, net.ErrClosed):
		return "net.ErrClosed"
	case errors.Is(err, os.ErrDeadlineExceeded):
		return "os.ErrDeadlineExceeded"
	case errors.Is(err, io.EOF):
		return "io.EOF"
	case errors.Is(err, io.ErrClosedPipe):
		return "io.ErrClosedPipe"
	case errors.Is(err, context.Canceled):
		return "context.Canceled"
	case errors.Is(err, context.DeadlineExceeded):
		return "context.DeadlineExceeded"
	default:
		return fmt.Sprintf("%T:%v", err, err)
	}
}

func reqBlocked[T any](req reqFn, step int, label string, ch <-chan T) {
	synctest.Wait()
	select {
	case v := <-ch:
		req(false, "step %d: %s returned prematurely: %+v", step, label, v)
	default:
	}
}

type stepTrace struct {
	step    int
	n       int
	payload []byte
	errKind string
	elapsed time.Duration
}

func diffStepTraces(a, b []stepTrace) error {
	if len(a) != len(b) {
		return fmt.Errorf("step count mismatch: %d vs %d", len(a), len(b))
	}
	for i := range a {
		if a[i].step != b[i].step || a[i].n != b[i].n || a[i].errKind != b[i].errKind ||
			a[i].elapsed != b[i].elapsed || !bytes.Equal(a[i].payload, b[i].payload) {
			return fmt.Errorf("step[%d] mismatch: %+v vs %+v", i, a[i], b[i])
		}
	}
	return nil
}

func TestPropertyShrinkerFindsMinimalCounterexample(t *testing.T) {
	type symOp struct {
		tag string
		id  int
	}
	seq := make([]symOp, 60)
	for i := range seq {
		tag := "noise"
		if i == 7 {
			tag = "A"
		} else if i == 29 {
			tag = "B"
		} else if i == 51 {
			tag = "C"
		}
		seq[i] = symOp{tag: tag, id: i}
	}
	checkABC := func(ops []symOp) error {
		stage := 0
		for _, op := range ops {
			if stage == 0 && op.tag == "A" {
				stage = 1
			} else if stage == 1 && op.tag == "B" {
				stage = 2
			} else if stage == 2 && op.tag == "C" {
				return errors.New("saw A->B->C")
			}
		}
		return nil
	}
	initErr := checkABC(seq)
	if initErr == nil {
		t.Fatal("expected initial sequence to fail")
	}
	minSeq, minErr := shrinkActions(seq, initErr, checkABC)
	want := []symOp{{tag: "A", id: 7}, {tag: "B", id: 29}, {tag: "C", id: 51}}
	if minErr == nil || minErr.Error() != "saw A->B->C" || !slices.Equal(minSeq, want) {
		t.Fatalf("shrunk = (%+v, %v), want (%+v, saw A->B->C)", minSeq, minErr, want)
	}
	if minEmpty, errEmpty := shrinkActions(seq, errors.New("always"), func([]symOp) error { return errors.New("always") }); len(minEmpty) != 0 || errEmpty == nil {
		t.Fatalf("empty shrink = (%+v, %v), want ([], non-nil)", minEmpty, errEmpty)
	}
}

type closeSpyPacketConn struct {
	net.PacketConn
	closeErr   error
	closeCalls atomic.Int32
}

func (c *closeSpyPacketConn) Close() error {
	c.closeCalls.Add(1)
	_ = c.PacketConn.Close()
	return c.closeErr
}

type closeSpyConn struct {
	net.Conn
	closeErr   error
	closeCalls atomic.Int32
}

func (c *closeSpyConn) Close() error {
	c.closeCalls.Add(1)
	_ = c.Conn.Close()
	return c.closeErr
}

type closeSpyListener struct {
	net.Listener
	closeErr   error
	closeCalls atomic.Int32
}

func (l *closeSpyListener) Close() error {
	l.closeCalls.Add(1)
	_ = l.Listener.Close()
	return l.closeErr
}

func (l *closeSpyListener) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return l.Listener.(interface {
		DialContext(context.Context, string, string) (net.Conn, error)
	}).DialContext(ctx, network, address)
}

type modelGate uint8

const (
	mGateOpen modelGate = iota
	mGateDisconnected
	mGateClosed
)

func (g modelGate) err() error {
	if g == mGateDisconnected {
		return wiretest.ErrDisconnected
	}
	if g == mGateClosed {
		return net.ErrClosed
	}
	return nil
}

func dirInbound(d wiretest.Direction) bool { return d == wiretest.DirBoth || d == wiretest.DirInbound }
func dirOutbound(d wiretest.Direction) bool {
	return d == wiretest.DirBoth || d == wiretest.DirOutbound
}

const (
	packetQueueCap      = 64
	sentinelByte   byte = 0xFF
	maxTaggedByte       = 250
)

func makeTaggedPayload(seq, length int) []byte {
	if length <= 0 {
		return nil
	}
	b := make([]byte, length)
	b[0] = byte(1 + (seq % maxTaggedByte))
	for i := 1; i < length; i++ {
		b[i] = byte(1 + ((seq*31 + i*17) % maxTaggedByte))
	}
	return b
}

func wantCloseCalls(closed bool) int32 {
	if closed {
		return 1
	}
	return 0
}

type pktOpKind uint8

const (
	pktOpWrite pktOpKind = iota
	pktOpRead
	pktOpSetReadDL
	pktOpSetWriteDL
	pktOpSleep
	pktOpCloseSelf
	pktOpClosePeer
)

type pktAction struct {
	kind    pktOpKind
	payload []byte
	bufLen  int
	dlMode  deadlineMode
	dur     time.Duration
}

func decodePacketOps(data []byte) []pktAction {
	r := actionReader{data: data}
	if r.remaining() == 0 {
		return nil
	}
	const maxOps = 180
	actions := make([]pktAction, 0, maxOps)
	seq := 0
	nextPayload := func() []byte {
		seq++
		if r.intN(6) == 0 {
			return nil
		}
		return makeTaggedPayload(seq, 1+r.intN(20))
	}
	nextBufLen := func() int {
		switch r.intN(4) {
		case 0:
			return 0
		case 1:
			return 1 + r.intN(6)
		default:
			return 20 + r.intN(16)
		}
	}
	if r.bool() && r.remaining() >= 4 {
		fill, drain := 56+r.intN(14), 8+r.intN(20)
		for range fill {
			actions = append(actions, pktAction{kind: pktOpWrite, payload: nextPayload()})
		}
		for range drain {
			actions = append(actions, pktAction{kind: pktOpRead, bufLen: nextBufLen()})
		}
		for range min(drain+8+r.intN(12), maxOps-20-len(actions)) {
			actions = append(actions, pktAction{kind: pktOpWrite, payload: nextPayload()})
		}
	}
	for r.remaining() > 0 && len(actions) < maxOps {
		switch roll := r.intN(100); {
		case roll < 34:
			actions = append(actions, pktAction{kind: pktOpWrite, payload: nextPayload()})
		case roll < 68:
			actions = append(actions, pktAction{kind: pktOpRead, bufLen: nextBufLen()})
		case roll < 78:
			m, d := r.deadlineMode()
			actions = append(actions, pktAction{kind: pktOpSetReadDL, dlMode: m, dur: d})
		case roll < 88:
			m, d := r.deadlineMode()
			actions = append(actions, pktAction{kind: pktOpSetWriteDL, dlMode: m, dur: d})
		case roll < 94:
			actions = append(actions, pktAction{kind: pktOpSleep, dur: r.ms(1, 20)})
		case roll < 97:
			actions = append(actions, pktAction{kind: pktOpCloseSelf})
		default:
			actions = append(actions, pktAction{kind: pktOpClosePeer})
		}
	}
	return actions
}

func runPacketConnOracle(actions []pktAction) error {
	return runCheck(func(req reqFn) {
		srv, cli := wiretest.NewPacketPair(21001, 21002)
		wantFrom := cli.LocalAddr().String()

		type writeRes struct {
			n   int
			err error
		}
		type readRes struct {
			n    int
			addr net.Addr
			err  error
			buf  []byte
		}
		type pendingWrite struct {
			payload []byte
			done    chan writeRes
		}
		type pendingRead struct {
			bufLen int
			done   chan readRes
		}

		var (
			queue                [][]byte
			cliClosed, srvClosed bool
			readDL, writeDL      time.Time
			pendW                *pendingWrite
			pendR                *pendingRead
		)
		defer func() {
			_ = cli.Close()
			_ = srv.Close()
			if pendW != nil {
				<-pendW.done
			}
			if pendR != nil {
				<-pendR.done
			}
		}()

		verifyRead := func(step int, got readRes, bufLen int, want []byte) {
			wantN := min(bufLen, len(want))
			req(got.err == nil && got.n == wantN && got.addr != nil && got.addr.String() == wantFrom && bytes.Equal(got.buf[:got.n], want[:wantN]),
				"step %d: read = (%d, %x, %v, %v), want (%d, %x, %s, nil)",
				step, got.n, got.buf[:got.n], got.addr, got.err, wantN, want[:wantN], wantFrom)
		}
		drainPendR := func(step int, label string, want error) {
			synctest.Wait()
			res := <-pendR.done
			pendR = nil
			req(res.n == 0 && res.addr == nil && errors.Is(res.err, want), "step %d: %s = (%d, %v, %v), want (0, nil, %v)", step, label, res.n, res.addr, res.err, want)
		}
		drainPendW := func(step int, label string, want error) {
			synctest.Wait()
			res := <-pendW.done
			wantLen := len(pendW.payload)
			pendW = nil
			if want == nil {
				req(res.err == nil && res.n == wantLen, "step %d: %s = (%d, %v), want (%d, nil)", step, label, res.n, res.err, wantLen)
				return
			}
			req(res.n == 0 && errors.Is(res.err, want), "step %d: %s = (%d, %v), want (0, %v)", step, label, res.n, res.err, want)
		}

		for step, act := range actions {
			switch act.kind {
			case pktOpWrite:
				if pendW != nil {
					continue
				}
				if !cliClosed && !srvClosed && pendR == nil && len(queue) == packetQueueCap && writeDL.IsZero() {
					pw := &pendingWrite{payload: slices.Clone(act.payload), done: make(chan writeRes, 1)}
					go func() {
						n, err := cli.WriteTo(pw.payload, srv.LocalAddr())
						pw.done <- writeRes{n, err}
					}()
					reqBlocked(req, step, "full-queue write", pw.done)
					pendW = pw
					continue
				}
				n, err := cli.WriteTo(act.payload, srv.LocalAddr())
				switch {
				case cliClosed:
					req(n == 0 && errors.Is(err, net.ErrClosed), "step %d: write after close = (%d, %v)", step, n, err)
				case dlExpired(writeDL):
					req(n == 0 && errors.Is(err, os.ErrDeadlineExceeded), "step %d: write expired dl = (%d, %v)", step, n, err)
				case pendR != nil:
					req(err == nil && n == len(act.payload), "step %d: wake write = (%d, %v)", step, n, err)
					synctest.Wait()
					verifyRead(step, <-pendR.done, pendR.bufLen, act.payload)
					pendR = nil
				case srvClosed:
					req(err == nil && n == len(act.payload), "step %d: write closed peer = (%d, %v)", step, n, err)
				case len(queue) == packetQueueCap:
					req(n == 0 && errors.Is(err, os.ErrDeadlineExceeded) && !time.Now().Before(writeDL),
						"step %d: full-queue timed write = (%d, %v) at %v < %v", step, n, err, time.Now(), writeDL)
				default:
					req(err == nil && n == len(act.payload), "step %d: write = (%d, %v)", step, n, err)
					queue = append(queue, slices.Clone(act.payload))
				}

			case pktOpRead:
				if pendR != nil {
					continue
				}
				if !srvClosed && len(queue) == 0 && readDL.IsZero() {
					pr := &pendingRead{bufLen: act.bufLen, done: make(chan readRes, 1)}
					go func() {
						buf := make([]byte, pr.bufLen)
						n, addr, err := srv.ReadFrom(buf)
						pr.done <- readRes{n, addr, err, buf}
					}()
					reqBlocked(req, step, "empty read", pr.done)
					pendR = pr
					continue
				}
				buf := make([]byte, act.bufLen)
				n, addr, err := srv.ReadFrom(buf)
				res := readRes{n, addr, err, buf}
				switch {
				case srvClosed:
					req(n == 0 && addr == nil && errors.Is(err, net.ErrClosed), "step %d: read after close = (%d, %v, %v)", step, n, addr, err)
				case dlExpired(readDL):
					req(n == 0 && addr == nil && errors.Is(err, os.ErrDeadlineExceeded), "step %d: read expired dl = (%d, %v, %v)", step, n, addr, err)
				case len(queue) == 0:
					req(n == 0 && addr == nil && errors.Is(err, os.ErrDeadlineExceeded) && !time.Now().Before(readDL),
						"step %d: empty timed read = (%d, %v, %v) at %v < %v", step, n, addr, err, time.Now(), readDL)
				default:
					want := queue[0]
					queue = queue[1:]
					verifyRead(step, res, act.bufLen, want)
					if pendW != nil {
						payload := pendW.payload
						drainPendW(step, "unblocked write", nil)
						queue = append(queue, payload)
					}
				}

			case pktOpSetReadDL:
				readDL = resolveDeadline(act.dlMode, act.dur)
				req(srv.SetReadDeadline(readDL) == nil, "step %d: SetReadDeadline failed", step)
				if pendR != nil && dlExpired(readDL) {
					drainPendR(step, "dl-unblocked read", os.ErrDeadlineExceeded)
				}

			case pktOpSetWriteDL:
				writeDL = resolveDeadline(act.dlMode, act.dur)
				req(cli.SetWriteDeadline(writeDL) == nil, "step %d: SetWriteDeadline failed", step)
				if pendW != nil && dlExpired(writeDL) {
					drainPendW(step, "dl-unblocked write", os.ErrDeadlineExceeded)
				}

			case pktOpSleep:
				time.Sleep(act.dur)
				synctest.Wait()
				if pendR != nil && dlExpired(readDL) {
					drainPendR(step, "sleep-expired read", os.ErrDeadlineExceeded)
				}
				if pendW != nil && dlExpired(writeDL) {
					drainPendW(step, "sleep-expired write", os.ErrDeadlineExceeded)
				}

			case pktOpCloseSelf:
				req(cli.Close() == nil, "step %d: cli.Close failed", step)
				cliClosed = true
				if pendW != nil {
					drainPendW(step, "close-unblocked write", net.ErrClosed)
				}

			case pktOpClosePeer:
				req(srv.Close() == nil, "step %d: srv.Close failed", step)
				srvClosed, queue = true, nil
				if pendR != nil {
					drainPendR(step, "peer-close read", net.ErrClosed)
				}
				if pendW != nil {
					drainPendW(step, "peer-close write", nil)
				}
			}
		}
	})
}

type fpktOpKind uint8

const (
	fpktOpPeerSend fpktOpKind = iota
	fpktOpReadFrom
	fpktOpWriteTo
	fpktOpSetFault
	fpktOpSetReadDL
	fpktOpSetWriteDL
	fpktOpSleep
	fpktOpClose
)

type fpktAction struct {
	kind       fpktOpKind
	payloadLen int
	bufLen     int
	readWindow time.Duration
	fault      wiretest.PacketFault
	dlMode     deadlineMode
	dur        time.Duration
}

func decodePacketFault(r *actionReader, exact bool) wiretest.PacketFault {
	f := wiretest.PacketFault{Direction: wiretest.Direction(r.intN(3)), Seed: r.u64()}
	if r.intN(5) >= 2 {
		f.Delay = r.ms(1, 24)
	}
	if !exact && r.intN(10) >= 3 {
		f.Jitter = r.ms(1, 20)
	}
	if r.intN(5) < 2 {
		f.DropFirst = 1 + r.intN(3)
	}
	if exact {
		if r.intN(5) == 0 {
			f.DropRate = 1.0
		}
	} else {
		f.DropRate = float64(r.intN(5)) * 0.25
	}
	if r.bool() {
		f.TruncateAt = 1 + r.intN(12)
	}
	if r.intN(4) == 0 {
		f.DisconnectAfter = 1 + r.intN(6)
	}
	return f
}

func decodeFaultPacketOps(data []byte, exact bool) []fpktAction {
	r := actionReader{data: data}
	if r.remaining() == 0 {
		return nil
	}
	const maxOps = 64
	actions := make([]fpktAction, 0, maxOps)
	if r.remaining() >= 6 {
		actions = append(actions, fpktAction{kind: fpktOpSetFault, fault: decodePacketFault(&r, exact)})
	}
	for r.remaining() > 0 && len(actions) < maxOps {
		switch roll := r.intN(100); {
		case roll < 28:
			actions = append(actions, fpktAction{kind: fpktOpPeerSend, payloadLen: 1 + r.intN(20)})
		case roll < 58:
			bufLen := 1 + r.intN(24)
			if r.intN(8) == 0 {
				bufLen = 0
			}
			actions = append(actions, fpktAction{kind: fpktOpReadFrom, bufLen: bufLen, readWindow: r.ms(2, 30)})
		case roll < 76:
			actions = append(actions, fpktAction{kind: fpktOpWriteTo, payloadLen: 1 + r.intN(20)})
		case roll < 84:
			actions = append(actions, fpktAction{kind: fpktOpSetFault, fault: decodePacketFault(&r, exact)})
		case roll < 90:
			m, d := r.deadlineMode()
			actions = append(actions, fpktAction{kind: fpktOpSetReadDL, dlMode: m, dur: d})
		case roll < 95:
			m, d := r.deadlineMode()
			actions = append(actions, fpktAction{kind: fpktOpSetWriteDL, dlMode: m, dur: d})
		case roll < 98:
			actions = append(actions, fpktAction{kind: fpktOpSleep, dur: r.ms(1, 20)})
		default:
			actions = append(actions, fpktAction{kind: fpktOpClose})
		}
	}
	return actions
}

type fpktModel struct {
	gate                  modelGate
	underlyingClosed      bool
	fault                 wiretest.PacketFault
	gen                   uint64
	inDropped, outDropped int
	delivered             int
	readDL, writeDL       time.Time
	inQueue, outDelivered [][]byte
	hasPending            bool
	pendingData           []byte
	pendingTrunc          int
	deliverAt             time.Time
	pendingGen            uint64
}

func (m *fpktModel) recordDelivered(gen uint64) {
	if m.gen == gen && m.fault.DisconnectAfter > 0 {
		m.delivered++
		if m.delivered >= m.fault.DisconnectAfter && m.gate == mGateOpen {
			m.gate, m.inQueue, m.underlyingClosed = mGateDisconnected, nil, true
		}
	}
}

func (m *fpktModel) predictRead(now time.Time, bufLen int, effDL time.Time) ([]byte, error, time.Time, int, int) {
	cur, truncFrom, truncTo := now, -1, 0
	for {
		if err := m.gate.err(); err != nil {
			return nil, err, cur, truncFrom, truncTo
		}
		if dlExpiredAt(cur, effDL) {
			return nil, os.ErrDeadlineExceeded, cur, truncFrom, truncTo
		}
		if m.hasPending {
			if !effDL.IsZero() && !effDL.After(m.deliverAt) {
				if effDL.After(cur) {
					cur = effDL
				}
				return nil, os.ErrDeadlineExceeded, cur, truncFrom, truncTo
			}
			if m.deliverAt.After(cur) {
				cur = m.deliverAt
			}
			data, trunc, pGen := m.pendingData, m.pendingTrunc, m.pendingGen
			m.hasPending, m.pendingData, m.pendingTrunc, m.deliverAt, m.pendingGen = false, nil, 0, time.Time{}, 0
			if trunc > 0 && len(data) > trunc {
				data = data[:trunc]
			}
			outN := min(bufLen, len(data))
			m.recordDelivered(pGen)
			return slices.Clone(data[:outN]), nil, cur, truncFrom, truncTo
		}
		if len(m.inQueue) == 0 {
			if effDL.After(cur) {
				cur = effDL
			}
			return nil, os.ErrDeadlineExceeded, cur, truncFrom, truncTo
		}
		pkt := m.inQueue[0]
		m.inQueue = m.inQueue[1:]
		n := min(bufLen, len(pkt))
		if !dirInbound(m.fault.Direction) {
			return slices.Clone(pkt[:n]), nil, cur, truncFrom, truncTo
		}
		if m.inDropped < m.fault.DropFirst {
			m.inDropped++
			continue
		}
		if m.fault.DropRate >= 1.0 {
			continue
		}
		trunc := m.fault.TruncateAt
		if trunc > 0 && n > trunc {
			truncFrom, truncTo = trunc, n
		}
		if m.fault.Delay > 0 {
			m.hasPending, m.pendingData, m.pendingTrunc = true, slices.Clone(pkt[:n]), trunc
			m.deliverAt, m.pendingGen = cur.Add(m.fault.Delay), m.gen
			continue
		}
		outN := n
		if trunc > 0 && outN > trunc {
			outN = trunc
		}
		m.recordDelivered(m.gen)
		return slices.Clone(pkt[:outN]), nil, cur, truncFrom, truncTo
	}
}

func (m *fpktModel) predictWrite(now time.Time, pkt []byte) (int, error, time.Time) {
	cur := now
	if err := m.gate.err(); err != nil {
		return 0, err, cur
	}
	if dlExpiredAt(cur, m.writeDL) {
		return 0, os.ErrDeadlineExceeded, cur
	}
	enabled := dirOutbound(m.fault.Direction)
	var delay time.Duration
	var trunc int
	if enabled {
		if m.outDropped < m.fault.DropFirst {
			m.outDropped++
			return len(pkt), nil, cur
		}
		if m.fault.DropRate >= 1.0 {
			return len(pkt), nil, cur
		}
		delay, trunc = m.fault.Delay, m.fault.TruncateAt
	}
	if delay > 0 {
		target := cur.Add(delay)
		if !m.writeDL.IsZero() && !m.writeDL.After(target) {
			if m.writeDL.After(cur) {
				cur = m.writeDL
			}
			return 0, os.ErrDeadlineExceeded, cur
		}
		cur = target
	}
	sent := pkt
	if trunc > 0 && len(sent) > trunc {
		sent = sent[:trunc]
	}
	m.outDelivered = append(m.outDelivered, slices.Clone(sent))
	if enabled {
		m.recordDelivered(m.gen)
	}
	return len(pkt), nil, cur
}

type fpktTrace struct {
	steps        []stepTrace
	peerReceived [][]byte
}

func runFaultPacketConnOracle(actions []fpktAction, exact bool) (fpktTrace, error) {
	var trace fpktTrace
	err := runCheck(func(req reqFn) {
		srv, cli := wiretest.NewPacketPair(22001, 22002)
		closeSentinel := errors.New("fpkt-close-err")
		spy := &closeSpyPacketConn{PacketConn: cli, closeErr: closeSentinel}
		faulty := wiretest.WrapPacketConn(spy, wiretest.PacketFault{})
		epoch := time.Now()

		var peerMu sync.Mutex
		var peerRecv [][]byte
		drainerDone := make(chan struct{})
		go func() {
			defer close(drainerDone)
			buf := make([]byte, 64)
			for {
				n, _, err := srv.ReadFrom(buf)
				if err != nil {
					return
				}
				peerMu.Lock()
				peerRecv = append(peerRecv, slices.Clone(buf[:n]))
				peerMu.Unlock()
			}
		}()
		defer func() {
			_ = faulty.Close()
			_ = srv.Close()
			<-drainerDone
		}()

		var m fpktModel
		inSeq, outSeq := 0, 0
		for step, act := range actions {
			switch act.kind {
			case fpktOpPeerSend:
				if (exact && len(m.inQueue) >= packetQueueCap) || (!exact && inSeq >= packetQueueCap-1) {
					continue
				}
				inSeq++
				pkt := makeTaggedPayload(inSeq, act.payloadLen)
				n, err := srv.WriteTo(pkt, cli.LocalAddr())
				req(err == nil && n == len(pkt), "step %d: peer WriteTo = (%d, %v)", step, n, err)
				if !m.underlyingClosed {
					m.inQueue = append(m.inQueue, pkt)
				}

			case fpktOpReadFrom:
				effDL, tempDL := m.readDL, m.readDL.IsZero()
				if tempDL {
					effDL = time.Now().Add(max(act.readWindow, time.Millisecond))
					req(faulty.SetReadDeadline(effDL) == nil, "step %d: temp SetReadDeadline", step)
				}
				var wantBytes []byte
				var wantErr error
				var wantTime time.Time
				truncFrom, truncTo := -1, 0
				if exact {
					wantBytes, wantErr, wantTime, truncFrom, truncTo = m.predictRead(time.Now(), act.bufLen, effDL)
				}
				buf := make([]byte, act.bufLen)
				for i := range buf {
					buf[i] = sentinelByte
				}
				n, _, err := faulty.ReadFrom(buf)
				gotTime := time.Now()
				if tempDL {
					req(faulty.SetReadDeadline(time.Time{}) == nil, "step %d: clear temp SetReadDeadline", step)
				}
				trace.steps = append(trace.steps, stepTrace{step, n, slices.Clone(buf[:n]), classifyErr(err), gotTime.Sub(epoch)})
				if exact {
					req(classifyErr(err) == classifyErr(wantErr) && gotTime.Equal(wantTime) && n == len(wantBytes) && bytes.Equal(buf[:n], wantBytes),
						"step %d: ReadFrom = (%d, %x, %v, %v), want (%d, %x, %v, %v)",
						step, n, buf[:n], err, gotTime, len(wantBytes), wantBytes, wantErr, wantTime)
					for i := truncFrom; truncFrom >= 0 && i < truncTo; i++ {
						req(buf[i] == 0 || buf[i] == sentinelByte, "step %d: truncated tail leaked buf[%d]=0x%02x", step, i, buf[i])
					}
					req(spy.closeCalls.Load() == wantCloseCalls(m.underlyingClosed), "step %d: closeCalls=%d", step, spy.closeCalls.Load())
				}

			case fpktOpWriteTo:
				outSeq++
				pkt := makeTaggedPayload(outSeq, act.payloadLen)
				var wantN int
				var wantErr error
				var wantTime time.Time
				if exact {
					wantN, wantErr, wantTime = m.predictWrite(time.Now(), pkt)
				}
				n, err := faulty.WriteTo(pkt, srv.LocalAddr())
				gotTime := time.Now()
				synctest.Wait()
				trace.steps = append(trace.steps, stepTrace{step, n, nil, classifyErr(err), gotTime.Sub(epoch)})
				if exact {
					req(classifyErr(err) == classifyErr(wantErr) && n == wantN && gotTime.Equal(wantTime),
						"step %d: WriteTo = (%d, %v, %v), want (%d, %v, %v)", step, n, err, gotTime, wantN, wantErr, wantTime)
					peerMu.Lock()
					gotCount := len(peerRecv)
					var lastGot []byte
					if gotCount > 0 {
						lastGot = peerRecv[gotCount-1]
					}
					peerMu.Unlock()
					req(gotCount == len(m.outDelivered) && (gotCount == 0 || bytes.Equal(lastGot, m.outDelivered[gotCount-1])),
						"step %d: peer recv count=%d last=%x, want count=%d", step, gotCount, lastGot, len(m.outDelivered))
					req(spy.closeCalls.Load() == wantCloseCalls(m.underlyingClosed), "step %d: closeCalls=%d", step, spy.closeCalls.Load())
				}

			case fpktOpSetFault:
				faulty.SetFault(act.fault)
				m.fault, m.inDropped, m.outDropped, m.delivered = act.fault, 0, 0, 0
				m.gen++

			case fpktOpSetReadDL:
				m.readDL = resolveDeadline(act.dlMode, act.dur)
				req(faulty.SetReadDeadline(m.readDL) == nil, "step %d: SetReadDeadline", step)

			case fpktOpSetWriteDL:
				m.writeDL = resolveDeadline(act.dlMode, act.dur)
				req(faulty.SetWriteDeadline(m.writeDL) == nil, "step %d: SetWriteDeadline", step)

			case fpktOpSleep:
				time.Sleep(act.dur)

			case fpktOpClose:
				req(errors.Is(faulty.Close(), closeSentinel), "step %d: Close err mismatch", step)
				m.gate, m.hasPending, m.pendingData, m.pendingTrunc = mGateClosed, false, nil, 0
				m.deliverAt, m.pendingGen, m.inQueue, m.underlyingClosed = time.Time{}, 0, nil, true
				req(!exact || spy.closeCalls.Load() == 1, "step %d: closeCalls=%d, want 1", step, spy.closeCalls.Load())
			}
		}

		req(errors.Is(faulty.Close(), closeSentinel) && errors.Is(faulty.Close(), closeSentinel) && spy.closeCalls.Load() == 1,
			"final Close idempotency failed: calls=%d", spy.closeCalls.Load())
		_ = srv.Close()
		<-drainerDone
		peerMu.Lock()
		trace.peerReceived = slices.Clone(peerRecv)
		peerMu.Unlock()
	})
	return trace, err
}

type streamPeer struct {
	peer                    net.Conn
	feedCh                  chan []byte
	feederDone, drainerDone chan struct{}
	shutdownOnce            sync.Once
	mu                      sync.Mutex
	received                []byte
	chunkSizes              []int
	closed                  bool
}

func startStreamPeer(peer net.Conn, queueCap int) *streamPeer {
	p := &streamPeer{
		peer:        peer,
		feedCh:      make(chan []byte, queueCap),
		feederDone:  make(chan struct{}),
		drainerDone: make(chan struct{}),
	}
	go func() {
		defer close(p.feederDone)
		for chunk := range p.feedCh {
			if chunk == nil {
				_ = p.peer.Close()
				return
			}
			if _, err := p.peer.Write(chunk); err != nil {
				return
			}
		}
	}()
	go func() {
		defer close(p.drainerDone)
		buf := make([]byte, 256)
		for {
			n, err := p.peer.Read(buf)
			if n > 0 {
				p.mu.Lock()
				p.received = append(p.received, buf[:n]...)
				p.chunkSizes = append(p.chunkSizes, n)
				p.mu.Unlock()
			}
			if err != nil {
				return
			}
		}
	}()
	return p
}

func (p *streamPeer) send(data []byte) {
	if !p.closed {
		p.feedCh <- data
	}
}

func (p *streamPeer) closePeer() {
	if !p.closed {
		p.closed = true
		p.feedCh <- nil
	}
}

func (p *streamPeer) snapshot() ([]byte, []int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.received), slices.Clone(p.chunkSizes)
}

func (p *streamPeer) shutdown() {
	p.shutdownOnce.Do(func() {
		_ = p.peer.Close()
		close(p.feedCh)
		<-p.feederDone
		<-p.drainerDone
	})
}

type fconnOpKind uint8

const (
	fconnOpPeerWrite fconnOpKind = iota
	fconnOpRead
	fconnOpWrite
	fconnOpSetFault
	fconnOpSetReadDL
	fconnOpSetWriteDL
	fconnOpSleep
	fconnOpPeerClose
	fconnOpClose
)

type fconnAction struct {
	kind       fconnOpKind
	payloadLen int
	bufLen     int
	readWindow time.Duration
	fault      wiretest.StreamFault
	dlMode     deadlineMode
	dur        time.Duration
}

func decodeStreamFault(r *actionReader, exact bool) wiretest.StreamFault {
	f := wiretest.StreamFault{Direction: wiretest.Direction(r.intN(3)), Seed: r.u64()}
	if r.intN(5) >= 2 {
		f.Delay = r.ms(1, 20)
	}
	if !exact && r.intN(10) >= 3 {
		f.Jitter = r.ms(1, 20)
	}
	if r.intN(5) >= 2 {
		f.MaxSegment = 1 + r.intN(8)
	}
	if r.intN(4) == 0 {
		f.DisconnectAfterBytes = int64(1 + r.intN(24))
	}
	return f
}

func decodeFaultConnOps(data []byte, exact bool) []fconnAction {
	r := actionReader{data: data}
	if r.remaining() == 0 {
		return nil
	}
	const maxOps = 56
	actions := make([]fconnAction, 0, maxOps)
	if r.remaining() >= 5 {
		actions = append(actions, fconnAction{kind: fconnOpSetFault, fault: decodeStreamFault(&r, exact)})
	}
	for r.remaining() > 0 && len(actions) < maxOps {
		switch roll := r.intN(100); {
		case roll < 26:
			actions = append(actions, fconnAction{kind: fconnOpPeerWrite, payloadLen: 1 + r.intN(18)})
		case roll < 54:
			bufLen := 1 + r.intN(20)
			if r.intN(10) == 0 {
				bufLen = 0
			}
			actions = append(actions, fconnAction{kind: fconnOpRead, bufLen: bufLen, readWindow: r.ms(2, 28)})
		case roll < 72:
			pLen := 1 + r.intN(18)
			if r.intN(10) == 0 {
				pLen = 0
			}
			actions = append(actions, fconnAction{kind: fconnOpWrite, payloadLen: pLen})
		case roll < 80:
			actions = append(actions, fconnAction{kind: fconnOpSetFault, fault: decodeStreamFault(&r, exact)})
		case roll < 86:
			m, d := r.deadlineMode()
			actions = append(actions, fconnAction{kind: fconnOpSetReadDL, dlMode: m, dur: d})
		case roll < 92:
			m, d := r.deadlineMode()
			actions = append(actions, fconnAction{kind: fconnOpSetWriteDL, dlMode: m, dur: d})
		case roll < 95:
			actions = append(actions, fconnAction{kind: fconnOpSleep, dur: r.ms(1, 20)})
		case roll < 98:
			actions = append(actions, fconnAction{kind: fconnOpPeerClose})
		default:
			actions = append(actions, fconnAction{kind: fconnOpClose})
		}
	}
	return actions
}

type fconnModel struct {
	gate             modelGate
	underlyingClosed bool
	fault            wiretest.StreamFault
	transferred      int64
	gen              uint64
	readDL, writeDL  time.Time
	seg, rawBuf      []byte
	deliverAt        time.Time
	segGen           uint64
	inPipe           [][]byte
	peerCloseQueued  bool
	peerReallyClosed bool
	outBytes         []byte
	outChunks        []int
}

func (m *fconnModel) pipeClosed() bool { return m.underlyingClosed || m.peerReallyClosed }

func (m *fconnModel) clampLen(bufLen int) int {
	limit := bufLen
	if m.fault.MaxSegment > 0 && limit > m.fault.MaxSegment {
		limit = m.fault.MaxSegment
	}
	if m.fault.DisconnectAfterBytes > 0 {
		if rem := m.fault.DisconnectAfterBytes - m.transferred; int64(limit) > rem {
			limit = int(rem)
		}
	}
	return limit
}

func (m *fconnModel) recordTransferred(gen uint64, n int) {
	if m.gen == gen && m.fault.DisconnectAfterBytes > 0 {
		m.transferred += int64(n)
		if m.transferred >= m.fault.DisconnectAfterBytes && m.gate == mGateOpen {
			m.gate, m.underlyingClosed = mGateDisconnected, true
		}
	}
}

func (m *fconnModel) drainSeg(bufLen int) []byte {
	m.deliverAt = time.Time{}
	maxCopy, chargeGen := bufLen, m.segGen
	if chargeGen == m.gen && dirInbound(m.fault.Direction) && maxCopy > 0 {
		maxCopy = m.clampLen(maxCopy)
	}
	k := min(maxCopy, len(m.seg))
	out := slices.Clone(m.seg[:k])
	m.seg = m.seg[k:]
	if len(m.seg) == 0 {
		m.seg = nil
	}
	if k > 0 {
		m.recordTransferred(chargeGen, k)
	}
	return out
}

func (m *fconnModel) advancePeerClose() {
	if m.peerCloseQueued && len(m.inPipe) == 0 && !m.underlyingClosed {
		m.peerReallyClosed = true
	}
}

func (m *fconnModel) predictRead(now time.Time, bufLen int) ([]byte, error, time.Time) {
	cur := now
	for {
		if err := m.gate.err(); err != nil {
			return nil, err, cur
		}
		if dlExpiredAt(cur, m.readDL) {
			return nil, os.ErrDeadlineExceeded, cur
		}
		if len(m.seg) > 0 {
			if !m.deliverAt.IsZero() {
				if !m.readDL.IsZero() && !m.readDL.After(m.deliverAt) {
					if m.readDL.After(cur) {
						cur = m.readDL
					}
					return nil, os.ErrDeadlineExceeded, cur
				}
				if m.deliverAt.After(cur) {
					cur = m.deliverAt
				}
			}
			return m.drainSeg(bufLen), nil, cur
		}
		if len(m.rawBuf) > 0 {
			if bufLen == 0 {
				return nil, nil, cur
			}
			chunkLen, enabled := min(bufLen, len(m.rawBuf)), dirInbound(m.fault.Direction)
			var delay time.Duration
			if enabled {
				chunkLen, delay = m.clampLen(chunkLen), m.fault.Delay
			}
			chunk := slices.Clone(m.rawBuf[:chunkLen])
			m.rawBuf = m.rawBuf[chunkLen:]
			if len(m.rawBuf) == 0 {
				m.rawBuf = nil
			}
			if delay > 0 {
				m.seg, m.deliverAt, m.segGen = chunk, cur.Add(delay), m.gen
				continue
			}
			if enabled && len(chunk) > 0 {
				m.recordTransferred(m.gen, len(chunk))
			}
			return chunk, nil, cur
		}
		readCap := bufLen
		if dirInbound(m.fault.Direction) && readCap > 0 {
			readCap = m.clampLen(readCap)
		}
		if m.peerReallyClosed {
			return nil, io.EOF, cur
		}
		if len(m.inPipe) == 0 {
			if m.readDL.After(cur) {
				cur = m.readDL
			}
			return nil, os.ErrDeadlineExceeded, cur
		}
		var chunk []byte
		if readCap > 0 {
			k := min(readCap, len(m.inPipe[0]))
			chunk = slices.Clone(m.inPipe[0][:k])
			m.inPipe[0] = m.inPipe[0][k:]
			if len(m.inPipe[0]) == 0 {
				m.inPipe = m.inPipe[1:]
			}
			m.advancePeerClose()
		}
		enabled := dirInbound(m.fault.Direction)
		if enabled && len(chunk) > 0 && m.fault.Delay > 0 {
			m.rawBuf = chunk
			continue
		}
		if enabled && len(chunk) > 0 {
			m.recordTransferred(m.gen, len(chunk))
		}
		return chunk, nil, cur
	}
}

func (m *fconnModel) predictWrite(now time.Time, payload []byte) (int, error, time.Time) {
	cur, total := now, 0
	for {
		if err := m.gate.err(); err != nil {
			return total, err, cur
		}
		if dlExpiredAt(cur, m.writeDL) {
			return total, os.ErrDeadlineExceeded, cur
		}
		enabled, chunkLen := dirOutbound(m.fault.Direction), len(payload)-total
		var delay time.Duration
		if enabled && chunkLen > 0 {
			chunkLen, delay = m.clampLen(chunkLen), m.fault.Delay
		}
		if delay > 0 {
			target := cur.Add(delay)
			if !m.writeDL.IsZero() && !m.writeDL.After(target) {
				if m.writeDL.After(cur) {
					cur = m.writeDL
				}
				return total, os.ErrDeadlineExceeded, cur
			}
			cur = target
		}
		if m.peerReallyClosed {
			return total, io.ErrClosedPipe, cur
		}
		if chunkLen > 0 {
			m.outBytes = append(m.outBytes, payload[total:total+chunkLen]...)
			m.outChunks = append(m.outChunks, chunkLen)
			total += chunkLen
			if enabled {
				m.recordTransferred(m.gen, chunkLen)
			}
		}
		if total >= len(payload) {
			return total, nil, cur
		}
	}
}

type fconnTrace struct {
	steps      []stepTrace
	peerBytes  []byte
	peerChunks []int
}

func runFaultConnOracle(actions []fconnAction, exact bool) (fconnTrace, error) {
	var trace fconnTrace
	err := runCheck(func(req reqFn) {
		peer, local := net.Pipe()
		closeSentinel := errors.New("fconn-close-err")
		spy := &closeSpyConn{Conn: local, closeErr: closeSentinel}
		faulty := wiretest.WrapConn(spy, wiretest.StreamFault{})
		sp := startStreamPeer(peer, len(actions)+4)
		epoch := time.Now()
		defer func() {
			_ = faulty.Close()
			sp.shutdown()
		}()

		var m fconnModel
		var totalIn, readSeen []byte
		inSeq, outSeq := 0, 0
		applyDL := func(step int, isRead bool, dl time.Time) {
			var err error
			if isRead {
				err = faulty.SetReadDeadline(dl)
			} else {
				err = faulty.SetWriteDeadline(dl)
			}
			if exact {
				var want error
				if m.pipeClosed() {
					want = io.ErrClosedPipe
				}
				req(classifyErr(err) == classifyErr(want), "step %d: SetDeadline err=%v, want %v", step, err, want)
			}
			if err == nil {
				if isRead {
					m.readDL = dl
				} else {
					m.writeDL = dl
				}
			}
		}

		for step, act := range actions {
			switch act.kind {
			case fconnOpPeerWrite:
				if m.peerCloseQueued {
					continue
				}
				inSeq++
				chunk := makeTaggedPayload(inSeq, act.payloadLen)
				sp.send(chunk)
				synctest.Wait()
				if !m.underlyingClosed {
					m.inPipe = append(m.inPipe, chunk)
					totalIn = append(totalIn, chunk...)
				}

			case fconnOpRead:
				tempDL := m.readDL.IsZero() && (!exact || !m.pipeClosed())
				if tempDL {
					applyDL(step, true, time.Now().Add(max(act.readWindow, time.Millisecond)))
				}
				var wantBytes []byte
				var wantErr error
				var wantTime time.Time
				if exact {
					wantBytes, wantErr, wantTime = m.predictRead(time.Now(), act.bufLen)
				}
				buf := make([]byte, act.bufLen)
				n, err := faulty.Read(buf)
				gotTime := time.Now()
				synctest.Wait()
				if tempDL {
					applyDL(step, true, time.Time{})
				}
				trace.steps = append(trace.steps, stepTrace{step, n, slices.Clone(buf[:n]), classifyErr(err), gotTime.Sub(epoch)})
				if exact {
					req(classifyErr(err) == classifyErr(wantErr) && gotTime.Equal(wantTime) && n == len(wantBytes) && bytes.Equal(buf[:n], wantBytes),
						"step %d: Read = (%d, %x, %v, %v), want (%d, %x, %v, %v)",
						step, n, buf[:n], err, gotTime, len(wantBytes), wantBytes, wantErr, wantTime)
					readSeen = append(readSeen, buf[:n]...)
					req(bytes.HasPrefix(totalIn, readSeen), "step %d: read %x not prefix of %x", step, readSeen, totalIn)
					req(spy.closeCalls.Load() == wantCloseCalls(m.underlyingClosed), "step %d: closeCalls=%d", step, spy.closeCalls.Load())
				}

			case fconnOpWrite:
				outSeq++
				payload := makeTaggedPayload(outSeq, act.payloadLen)
				var wantN int
				var wantErr error
				var wantTime time.Time
				if exact {
					wantN, wantErr, wantTime = m.predictWrite(time.Now(), payload)
				}
				n, err := faulty.Write(payload)
				gotTime := time.Now()
				synctest.Wait()
				trace.steps = append(trace.steps, stepTrace{step, n, nil, classifyErr(err), gotTime.Sub(epoch)})
				if exact {
					req(classifyErr(err) == classifyErr(wantErr) && n == wantN && gotTime.Equal(wantTime),
						"step %d: Write = (%d, %v, %v), want (%d, %v, %v)", step, n, err, gotTime, wantN, wantErr, wantTime)
					gotBytes, gotChunks := sp.snapshot()
					req(bytes.Equal(gotBytes, m.outBytes) && slices.Equal(gotChunks, m.outChunks),
						"step %d: peer = (%x, %v), want (%x, %v)", step, gotBytes, gotChunks, m.outBytes, m.outChunks)
					req(spy.closeCalls.Load() == wantCloseCalls(m.underlyingClosed), "step %d: closeCalls=%d", step, spy.closeCalls.Load())
				}

			case fconnOpSetFault:
				faulty.SetFault(act.fault)
				m.fault, m.transferred = act.fault, 0
				m.gen++

			case fconnOpSetReadDL:
				applyDL(step, true, resolveDeadline(act.dlMode, act.dur))

			case fconnOpSetWriteDL:
				applyDL(step, false, resolveDeadline(act.dlMode, act.dur))

			case fconnOpSleep:
				time.Sleep(act.dur)

			case fconnOpPeerClose:
				if !m.peerCloseQueued {
					m.peerCloseQueued = true
					sp.closePeer()
					synctest.Wait()
					m.advancePeerClose()
				}

			case fconnOpClose:
				req(errors.Is(faulty.Close(), closeSentinel), "step %d: Close err mismatch", step)
				m.gate, m.seg, m.deliverAt, m.rawBuf, m.underlyingClosed = mGateClosed, nil, time.Time{}, nil, true
				synctest.Wait()
				req(!exact || spy.closeCalls.Load() == 1, "step %d: closeCalls=%d, want 1", step, spy.closeCalls.Load())
			}
		}

		if exact && m.gate == mGateOpen && m.peerCloseQueued && m.readDL.IsZero() && m.fault.DisconnectAfterBytes == 0 {
			buf := make([]byte, 32)
			for {
				wantBytes, wantErr, wantTime := m.predictRead(time.Now(), len(buf))
				n, err := faulty.Read(buf)
				gotTime := time.Now()
				synctest.Wait()
				req(classifyErr(err) == classifyErr(wantErr) && gotTime.Equal(wantTime) && n == len(wantBytes) && bytes.Equal(buf[:n], wantBytes),
					"eof drain: got (%d, %x, %v, %v), want (%d, %x, %v, %v)", n, buf[:n], err, gotTime, len(wantBytes), wantBytes, wantErr, wantTime)
				readSeen = append(readSeen, buf[:n]...)
				if errors.Is(err, io.EOF) {
					req(bytes.Equal(readSeen, totalIn), "eof drain mismatch: %x != %x", readSeen, totalIn)
					break
				}
			}
		}

		req(errors.Is(faulty.Close(), closeSentinel) && errors.Is(faulty.Close(), closeSentinel) && spy.closeCalls.Load() == 1,
			"final Close idempotency failed: calls=%d", spy.closeCalls.Load())
		sp.shutdown()
		trace.peerBytes, trace.peerChunks = sp.snapshot()
	})
	return trace, err
}

type lnOpKind uint8

const (
	lnOpDialNormal lnOpKind = iota
	lnOpDialPreCanceled
	lnOpDialTimeout
	lnOpAccept
	lnOpSetFault
	lnOpSleep
	lnOpClose
)

type lnAction struct {
	kind  lnOpKind
	dur   time.Duration
	fault wiretest.StreamFault
}

func decodeListenerFault(r *actionReader) wiretest.StreamFault {
	f := wiretest.StreamFault{Direction: wiretest.DirOutbound, Seed: r.u64()}
	if r.bool() {
		f.Delay = r.ms(1, 8)
	}
	if r.bool() {
		f.MaxSegment = 1 + r.intN(5)
	}
	if r.intN(3) != 0 {
		f.DisconnectAfterBytes = int64(4 + r.intN(10))
	}
	return f
}

func decodeListenerOps(data []byte) []lnAction {
	r := actionReader{data: data}
	if r.remaining() == 0 {
		return nil
	}
	const maxOps = 48
	actions := make([]lnAction, 0, maxOps)
	for r.remaining() > 0 && len(actions) < maxOps {
		switch roll := r.intN(100); {
		case roll < 26:
			actions = append(actions, lnAction{kind: lnOpDialNormal})
		case roll < 38:
			actions = append(actions, lnAction{kind: lnOpDialPreCanceled})
		case roll < 54:
			actions = append(actions, lnAction{kind: lnOpDialTimeout, dur: r.ms(2, 20)})
		case roll < 80:
			actions = append(actions, lnAction{kind: lnOpAccept})
		case roll < 88:
			actions = append(actions, lnAction{kind: lnOpSetFault, fault: decodeListenerFault(&r)})
		case roll < 95:
			actions = append(actions, lnAction{kind: lnOpSleep, dur: r.ms(1, 20)})
		default:
			actions = append(actions, lnAction{kind: lnOpClose})
		}
	}
	return actions
}

type connRes struct {
	conn net.Conn
	err  error
}

func verifyPairBijection(req reqFn, id int, cliConn, srvConn net.Conn) {
	var want, got [4]byte
	binary.BigEndian.PutUint32(want[:], uint32(id))
	wErr := make(chan error, 1)
	go func() {
		_, err := cliConn.Write(want[:])
		wErr <- err
	}()
	_, rErr := io.ReadFull(srvConn, got[:])
	err := <-wErr
	req(rErr == nil && err == nil && got == want, "pair %d: bijection token=%x want=%x rErr=%v wErr=%v", id, got, want, rErr, err)
}

func verifyConnIsolation(req reqFn, id int, cliConn, srvConn net.Conn, fault wiretest.StreamFault) {
	if fault.DisconnectAfterBytes <= 0 {
		verifyPairBijection(req, id+10000, cliConn, srvConn)
		return
	}
	limit := int(fault.DisconnectAfterBytes)
	payload := makeTaggedPayload(id, limit+6)
	type readAllRes struct {
		data []byte
		err  error
	}
	readDone := make(chan readAllRes, 1)
	go func() {
		data, err := io.ReadAll(cliConn)
		readDone <- readAllRes{data, err}
	}()
	n, err := srvConn.Write(payload)
	_, err2 := srvConn.Write([]byte("z"))
	if n != limit || !errors.Is(err, wiretest.ErrDisconnected) || !errors.Is(err2, wiretest.ErrDisconnected) {
		_ = srvConn.Close()
		<-readDone
		req(false, "pair %d: Write=(%d, %v), second=%v, want (%d, ErrDisconnected)", id, n, err, err2, limit)
	}
	res := <-readDone
	req(res.err == nil && bytes.Equal(res.data, payload[:limit]), "pair %d: peer ReadAll=(%x, %v), want %x", id, res.data, res.err, payload[:limit])
}

func takeOneReadyConn[T any](req reqFn, step int, label string, items *[]T, chOf func(T) <-chan connRes) (T, net.Conn) {
	synctest.Wait()
	idx := -1
	var got connRes
	for i, item := range *items {
		select {
		case res := <-chOf(item):
			if idx != -1 {
				if res.conn != nil {
					_ = res.conn.Close()
				}
				if got.conn != nil {
					_ = got.conn.Close()
				}
				req(false, "step %d: multiple %s woke", step, label)
			}
			idx, got = i, res
		default:
		}
	}
	req(idx != -1 && got.err == nil && got.conn != nil, "step %d: paired %s idx=%d res=(%v, %v)", step, label, idx, got.conn != nil, got.err)
	chosen := (*items)[idx]
	*items = slices.Delete(*items, idx, idx+1)
	return chosen, got.conn
}

func reqReadyConnErr(req reqFn, step int, label string, ch <-chan connRes, want error) {
	select {
	case res := <-ch:
		if res.conn != nil {
			_ = res.conn.Close()
		}
		req(res.conn == nil && errors.Is(res.err, want), "step %d: %s = (%v, %v), want (nil, %v)", step, label, res.conn != nil, res.err, want)
	default:
		req(false, "step %d: %s did not unblock", step, label)
	}
}

func runListenerOracle(actions []lnAction, wrapFault bool) error {
	return runCheck(func(req reqFn) {
		type dialerListener interface {
			net.Listener
			DialContext(context.Context, string, string) (net.Conn, error)
		}
		type pendingDial struct {
			id        int
			timeoutAt time.Time
			cancel    context.CancelFunc
			done      chan connRes
		}
		type acceptedPair struct {
			id               int
			cliConn, srvConn net.Conn
			fault            wiretest.StreamFault
		}

		raw := wiretest.NewPipeListener()
		closeSentinel := errors.New("ln-close-err")
		var spy *closeSpyListener
		var fl *wiretest.FaultListener
		var ln dialerListener = raw
		var curFault wiretest.StreamFault
		if wrapFault {
			curFault = wiretest.StreamFault{Direction: wiretest.DirOutbound, MaxSegment: 3, DisconnectAfterBytes: 6, Seed: 17}
			spy = &closeSpyListener{Listener: raw, closeErr: closeSentinel}
			fl = wiretest.WrapListener(spy, curFault)
			ln = fl
		}

		var (
			closed        bool
			nextDialID    int
			waitDialers   []*pendingDial
			waitAccepts   []chan connRes
			acceptedPairs []acceptedPair
		)
		defer func() {
			_ = ln.Close()
			for _, d := range waitDialers {
				if d.cancel != nil {
					d.cancel()
				}
				if res := <-d.done; res.conn != nil {
					_ = res.conn.Close()
				}
			}
			for _, ch := range waitAccepts {
				if res := <-ch; res.conn != nil {
					_ = res.conn.Close()
				}
			}
			for _, p := range acceptedPairs {
				_ = p.cliConn.Close()
				_ = p.srvConn.Close()
			}
		}()

		recordPair := func(id int, cliConn, srvConn net.Conn) {
			acceptedPairs = append(acceptedPairs, acceptedPair{id, cliConn, srvConn, curFault})
			verifyPairBijection(req, id, cliConn, srvConn)
		}
		checkClose := func(step int) {
			err := ln.Close()
			if wrapFault {
				req(errors.Is(err, closeSentinel) && spy.closeCalls.Load() == 1, "step %d: Close=(%v, calls=%d)", step, err, spy.closeCalls.Load())
			} else {
				req(err == nil, "step %d: Close=%v", step, err)
			}
		}
		startDial := func(step int, hasTimeout bool, dur time.Duration) {
			nextDialID++
			id := nextDialID
			ctx, cancel := context.Background(), context.CancelFunc(nil)
			var timeoutAt time.Time
			if hasTimeout {
				ctx, cancel = context.WithTimeout(ctx, dur)
				timeoutAt = time.Now().Add(dur)
			}
			if closed {
				c, err := ln.DialContext(ctx, "pipe", "localhost:0")
				if cancel != nil {
					cancel()
				}
				req(c == nil && errors.Is(err, net.ErrClosed), "step %d: Dial after Close=(%v, %v)", step, c != nil, err)
				return
			}
			if len(waitAccepts) > 0 {
				cliConn, err := ln.DialContext(ctx, "pipe", "localhost:0")
				if cancel != nil {
					cancel()
				}
				req(err == nil && cliConn != nil, "step %d: Dial with waiter=(%v, %v)", step, cliConn != nil, err)
				_, srvConn := takeOneReadyConn(req, step, "Accept", &waitAccepts, func(ch chan connRes) <-chan connRes { return ch })
				recordPair(id, cliConn, srvConn)
				return
			}
			pd := &pendingDial{id: id, timeoutAt: timeoutAt, cancel: cancel, done: make(chan connRes, 1)}
			go func() {
				c, err := ln.DialContext(ctx, "pipe", "localhost:0")
				pd.done <- connRes{c, err}
			}()
			waitDialers = append(waitDialers, pd)
			reqBlocked(req, step, "Dial", pd.done)
		}

		for step, act := range actions {
			switch act.kind {
			case lnOpDialNormal:
				startDial(step, false, 0)
			case lnOpDialTimeout:
				startDial(step, true, act.dur)
			case lnOpDialPreCanceled:
				ctx, cancel := context.WithCancel(context.Background())
				cancel()
				c, err := ln.DialContext(ctx, "pipe", "localhost:0")
				if c != nil {
					_ = c.Close()
				}
				want := context.Canceled
				if closed {
					want = net.ErrClosed
				}
				req(c == nil && errors.Is(err, want), "step %d: pre-canceled Dial=(%v, %v), want %v", step, c != nil, err, want)
				for _, ch := range waitAccepts {
					reqBlocked(req, step, "waiting Accept", ch)
				}
			case lnOpAccept:
				if closed {
					c, err := ln.Accept()
					req(c == nil && errors.Is(err, net.ErrClosed), "step %d: Accept after Close=(%v, %v)", step, c != nil, err)
					continue
				}
				if len(waitDialers) > 0 {
					srvConn, err := ln.Accept()
					req(err == nil && srvConn != nil, "step %d: Accept with dialer=(%v, %v)", step, srvConn != nil, err)
					d, cliConn := takeOneReadyConn(req, step, "Dial", &waitDialers, func(d *pendingDial) <-chan connRes { return d.done })
					if d.cancel != nil {
						d.cancel()
					}
					recordPair(d.id, cliConn, srvConn)
					continue
				}
				ch := make(chan connRes, 1)
				go func() {
					c, err := ln.Accept()
					ch <- connRes{c, err}
				}()
				waitAccepts = append(waitAccepts, ch)
				reqBlocked(req, step, "Accept", ch)
			case lnOpSetFault:
				if wrapFault {
					fl.SetFault(act.fault)
					curFault = act.fault
				}
			case lnOpSleep:
				time.Sleep(act.dur)
				synctest.Wait()
				now := time.Now()
				kept := waitDialers[:0]
				for _, d := range waitDialers {
					if dlExpiredAt(now, d.timeoutAt) {
						d.cancel()
						reqReadyConnErr(req, step, "timed-out Dial", d.done, context.DeadlineExceeded)
						continue
					}
					reqBlocked(req, step, "live Dial", d.done)
					kept = append(kept, d)
				}
				waitDialers = kept
				for _, ch := range waitAccepts {
					reqBlocked(req, step, "waiting Accept", ch)
				}
			case lnOpClose:
				checkClose(step)
				closed = true
				synctest.Wait()
				for _, d := range waitDialers {
					if d.cancel != nil {
						d.cancel()
					}
					reqReadyConnErr(req, step, "Close-unblocked Dial", d.done, net.ErrClosed)
				}
				waitDialers = nil
				for _, ch := range waitAccepts {
					reqReadyConnErr(req, step, "Close-unblocked Accept", ch, net.ErrClosed)
				}
				waitAccepts = nil
			}
		}

		checkClose(-1)
		checkClose(-2)
		for _, p := range acceptedPairs {
			if wrapFault {
				verifyConnIsolation(req, p.id, p.cliConn, p.srvConn, p.fault)
			} else {
				verifyPairBijection(req, p.id+10000, p.cliConn, p.srvConn)
			}
		}
	})
}

func runFaultListenerTiming(seed uint64, connCount int) ([][]time.Duration, error) {
	ln := wiretest.WrapListener(wiretest.NewPipeListener(), wiretest.StreamFault{
		Delay: 2 * time.Millisecond, Jitter: 50 * time.Millisecond, MaxSegment: 4, Direction: wiretest.DirOutbound, Seed: seed,
	})
	defer ln.Close()

	const chunks = 6
	payload := makeTaggedPayload(1, 4*chunks)
	timings := make([][]time.Duration, connCount)
	for i := range connCount {
		acc := make(chan connRes, 1)
		go func() {
			c, err := ln.Accept()
			acc <- connRes{c, err}
		}()
		cli, err := ln.DialContext(context.Background(), "pipe", "localhost:0")
		if err != nil {
			return nil, err
		}
		a := <-acc
		if a.err != nil {
			_ = cli.Close()
			return nil, a.err
		}
		srv := a.conn
		wErr := make(chan error, 1)
		go func() {
			_, err := srv.Write(payload)
			wErr <- err
		}()
		buf, seq, prev, total := make([]byte, 32), make([]time.Duration, 0, chunks), time.Now(), 0
		for total < len(payload) {
			n, err := cli.Read(buf)
			if err != nil {
				_ = cli.Close()
				_ = srv.Close()
				<-wErr
				return nil, err
			}
			now := time.Now()
			seq = append(seq, now.Sub(prev))
			prev, total = now, total+n
		}
		_ = cli.Close()
		_ = srv.Close()
		if err := <-wErr; err != nil {
			return nil, err
		}
		timings[i] = seq
	}
	return timings, nil
}

func TestPropertyPacketConn(t *testing.T) {
	runProperty(t, 80, 0xA11CE01, 256, decodePacketOps, runPacketConnOracle)
}

func TestPropertyFaultPacketConn(t *testing.T) {
	t.Run("Oracle", func(t *testing.T) {
		runProperty(t, 80, 0xF00101, 256, func(b []byte) []fpktAction { return decodeFaultPacketOps(b, true) }, func(actions []fpktAction) error {
			_, err := runFaultPacketConnOracle(actions, true)
			return err
		})
	})
	t.Run("Determinism", func(t *testing.T) {
		runPropertyRaw(t, 40, 0xF00105, 256, func(b []byte) []fpktAction { return decodeFaultPacketOps(b, false) }, func(actions []fpktAction) error {
			var t1, t2 fpktTrace
			var e1, e2 error
			synctest.Test(t, func(t *testing.T) { t1, e1 = runFaultPacketConnOracle(actions, false) })
			synctest.Test(t, func(t *testing.T) { t2, e2 = runFaultPacketConnOracle(actions, false) })
			if e1 != nil || e2 != nil {
				return fmt.Errorf("det runs failed: e1=%v e2=%v", e1, e2)
			}
			if err := diffStepTraces(t1.steps, t2.steps); err != nil {
				return err
			}
			if !slices.EqualFunc(t1.peerReceived, t2.peerReceived, bytes.Equal) {
				return fmt.Errorf("peerReceived mismatch: %d vs %d", len(t1.peerReceived), len(t2.peerReceived))
			}
			return nil
		})
	})
}

func TestPropertyFaultConn(t *testing.T) {
	t.Run("Oracle", func(t *testing.T) {
		runProperty(t, 80, 0xC01101, 256, func(b []byte) []fconnAction { return decodeFaultConnOps(b, true) }, func(actions []fconnAction) error {
			_, err := runFaultConnOracle(actions, true)
			return err
		})
	})
	t.Run("Determinism", func(t *testing.T) {
		runPropertyRaw(t, 40, 0xC01105, 256, func(b []byte) []fconnAction { return decodeFaultConnOps(b, false) }, func(actions []fconnAction) error {
			var t1, t2 fconnTrace
			var e1, e2 error
			synctest.Test(t, func(t *testing.T) { t1, e1 = runFaultConnOracle(actions, false) })
			synctest.Test(t, func(t *testing.T) { t2, e2 = runFaultConnOracle(actions, false) })
			if e1 != nil || e2 != nil {
				return fmt.Errorf("det runs failed: e1=%v e2=%v", e1, e2)
			}
			if err := diffStepTraces(t1.steps, t2.steps); err != nil {
				return err
			}
			if !bytes.Equal(t1.peerBytes, t2.peerBytes) || !slices.Equal(t1.peerChunks, t2.peerChunks) {
				return fmt.Errorf("peer mismatch: (%x, %v) vs (%x, %v)", t1.peerBytes, t1.peerChunks, t2.peerBytes, t2.peerChunks)
			}
			return nil
		})
	})
}

func TestPropertyPipeAndFaultListener(t *testing.T) {
	t.Run("PipeListener", func(t *testing.T) {
		runProperty(t, 80, 0x115701, 192, decodeListenerOps, func(actions []lnAction) error {
			return runListenerOracle(actions, false)
		})
	})
	t.Run("FaultListener", func(t *testing.T) {
		runProperty(t, 80, 0x115702, 192, decodeListenerOps, func(actions []lnAction) error {
			return runListenerOracle(actions, true)
		})
	})
	t.Run("Determinism", func(t *testing.T) {
		rng := rand.New(rand.NewPCG(0x115703, 1))
		for trial := range 20 {
			seed := rng.Uint64()
			var r1, r2 [][]time.Duration
			var e1, e2 error
			synctest.Test(t, func(t *testing.T) { r1, e1 = runFaultListenerTiming(seed, 3) })
			synctest.Test(t, func(t *testing.T) { r2, e2 = runFaultListenerTiming(seed, 3) })
			if e1 != nil || e2 != nil {
				t.Fatalf("trial %d failed: e1=%v e2=%v", trial, e1, e2)
			}
			for i := range r1 {
				if !slices.Equal(r1[i], r2[i]) {
					t.Fatalf("trial %d conn %d non-deterministic timings: %v vs %v", trial, i, r1[i], r2[i])
				}
			}
			if slices.Equal(r1[0], r1[1]) || slices.Equal(r1[1], r1[2]) || slices.Equal(r1[0], r1[2]) {
				t.Fatalf("trial %d seed %d reused identical jitter stream across connections: %v", trial, seed, r1)
			}
		}
	})
}

func fuzzOracle(f *testing.F, baseSeed uint64, run func([]byte) error) {
	f.Helper()
	f.Add([]byte{})
	rng := rand.New(rand.NewPCG(baseSeed, 0x5EED))
	for range 12 {
		f.Add(randomBytes(rng, 128))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		synctest.Test(t, func(t *testing.T) {
			if err := run(data); err != nil {
				t.Fatal(err)
			}
		})
	})
}

func FuzzPacketConnStateMachine(f *testing.F) {
	fuzzOracle(f, 0xA11CE01, func(data []byte) error {
		return runPacketConnOracle(decodePacketOps(data))
	})
}

func FuzzFaultPacketConnStateMachine(f *testing.F) {
	fuzzOracle(f, 0xF00101, func(data []byte) error {
		_, err := runFaultPacketConnOracle(decodeFaultPacketOps(data, true), true)
		return err
	})
}

func FuzzFaultConnStateMachine(f *testing.F) {
	fuzzOracle(f, 0xC01101, func(data []byte) error {
		_, err := runFaultConnOracle(decodeFaultConnOps(data, true), true)
		return err
	})
}

func FuzzPipeListenerStateMachine(f *testing.F) {
	fuzzOracle(f, 0x115701, func(data []byte) error {
		wrapFault := len(data) > 0 && data[0]&1 == 1
		var body []byte
		if len(data) > 1 {
			body = data[1:]
		}
		return runListenerOracle(decodeListenerOps(body), wrapFault)
	})
}
