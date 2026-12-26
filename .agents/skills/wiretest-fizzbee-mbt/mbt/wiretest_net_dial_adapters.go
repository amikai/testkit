package wiretestmbt

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/amikai/testkit/wiretest"
	mbt "github.com/fizzbee-io/fizzbee/mbt/lib/go"
)

const (
	clientAddrStr = "10.0.0.1:41001"
	serverAddrStr = "10.0.1.1:8080"
	dialTimeout   = 10 * time.Second
)

var (
	clientTCPAddr = &net.TCPAddr{IP: net.IPv4(10, 0, 0, 1), Port: 41001}
	serverTCPAddr = &net.TCPAddr{IP: net.IPv4(10, 0, 1, 1), Port: 8080}
)

var (
	_ WiretestNetDialModel    = (*WiretestNetDialModelAdapter)(nil)
	_ NetSwitchRole           = (*NetSwitchRoleAdapter)(nil)
	_ mbt.SnapshotStateGetter = (*NetSwitchRoleAdapter)(nil)
)

func GetTestOptions() map[string]any {
	return map[string]any{
		"max-seq-runs":      200,
		"max-parallel-runs": 50,
		"max-actions":       25,
	}
}

func NewWiretestNetDialModel() WiretestNetDialModel {
	return &WiretestNetDialModelAdapter{}
}

type WiretestNetDialModelAdapter struct {
	mu  sync.RWMutex
	net *NetSwitchRoleAdapter
}

func (m *WiretestNetDialModelAdapter) Init() error {
	if err := m.Cleanup(); err != nil {
		return err
	}
	ns, err := newNetSwitchRoleAdapter()
	if err != nil {
		return err
	}
	m.mu.Lock()
	m.net = ns
	m.mu.Unlock()
	return nil
}

func (m *WiretestNetDialModelAdapter) Cleanup() error {
	m.mu.Lock()
	ns := m.net
	m.net = nil
	m.mu.Unlock()
	if ns == nil {
		return nil
	}
	return ns.close()
}

func (m *WiretestNetDialModelAdapter) GetRoles() (map[mbt.RoleId]mbt.Role, error) {
	m.mu.RLock()
	ns := m.net
	m.mu.RUnlock()
	if ns == nil {
		return nil, errors.New("model not initialized")
	}
	return map[mbt.RoleId]mbt.Role{
		{RoleName: "NetSwitch", Index: 0}: ns,
	}, nil
}

func (m *WiretestNetDialModelAdapter) GetState() (map[string]any, error) {
	return nil, nil
}

type bubbleCmd struct {
	fn   func(*bubbleState) error
	done chan error
}

type dialOutcome struct {
	conn net.Conn
	err  error
}

type acceptOutcome struct {
	conn net.Conn
	err  error
}

type bubbleState struct {
	vnet *wiretest.Net
	ln   *wiretest.StreamListener

	partC2S     bool
	partS2C     bool
	isolatedCli bool
	holdC2S     bool
	holdS2C     bool

	listenerOpen bool
	dialsStarted int64
	lastErr      string

	dialInFlight  bool
	dialWaitStage string
	dialCancel    context.CancelFunc
	dialResCh     chan dialOutcome
	cliConn       net.Conn

	acceptInFlight bool
	acceptResCh    chan acceptOutcome
	srvConn        net.Conn
	unexpectedErr  error
}

func (s *bubbleState) init() error {
	s.vnet = wiretest.NewNet(1)
	ln, err := s.vnet.Listen("tcp", serverAddrStr)
	if err != nil {
		_ = s.vnet.Close()
		s.vnet = nil
		return fmt.Errorf("listen %s: %w", serverAddrStr, err)
	}
	s.ln = ln
	s.listenerOpen = true
	s.lastErr = "none"
	s.dialResCh = make(chan dialOutcome, 1)
	s.acceptResCh = make(chan acceptOutcome, 1)
	return nil
}

func (s *bubbleState) settle() error {
	synctest.Wait()
	if s.dialInFlight {
		select {
		case res := <-s.dialResCh:
			s.dialInFlight = false
			s.dialWaitStage = ""
			if s.dialCancel != nil {
				s.dialCancel()
				s.dialCancel = nil
			}
			if res.err != nil {
				s.lastErr = classifyDialErr(res.err)
			} else {
				s.cliConn = res.conn
				s.lastErr = "none"
			}
		default:
			if s.isBlocked() {
				if s.dialWaitStage == "await_accept" {
					s.dialWaitStage = "queued_blocked"
				}
			} else if s.dialWaitStage == "blocked" || s.dialWaitStage == "queued_blocked" {
				s.dialWaitStage = "await_accept"
			}
		}
	}
	if s.acceptInFlight {
		select {
		case res := <-s.acceptResCh:
			s.acceptInFlight = false
			if res.err == nil {
				s.srvConn = res.conn
			} else if s.listenerOpen || !errors.Is(res.err, net.ErrClosed) {
				if s.unexpectedErr == nil {
					s.unexpectedErr = fmt.Errorf("unexpected Accept error: %w", res.err)
				}
			}
		default:
		}
	}
	synctest.Wait()
	return s.unexpectedErr
}

func (s *bubbleState) closeConns() error {
	var closeErr error
	if s.cliConn != nil {
		if err := s.cliConn.Close(); err != nil {
			closeErr = err
		}
		s.cliConn = nil
	}
	if s.srvConn != nil {
		if err := s.srvConn.Close(); err != nil && closeErr == nil {
			closeErr = err
		}
		s.srvConn = nil
	}
	return closeErr
}

func (s *bubbleState) shutdown() {
	if s.dialCancel != nil {
		s.dialCancel()
		s.dialCancel = nil
	}
	_ = s.closeConns()
	if s.ln != nil {
		_ = s.ln.Close()
		s.listenerOpen = false
	}
	if s.vnet != nil {
		_ = s.vnet.Close()
	}
	_ = s.settle()
	_ = s.closeConns()
}

func (s *bubbleState) isBlocked() bool {
	return s.partC2S || s.partS2C || s.isolatedCli || s.holdC2S || s.holdS2C
}

func (s *bubbleState) snapshot() (map[string]any, error) {
	if s.unexpectedErr != nil {
		return nil, s.unexpectedErr
	}
	if (s.cliConn != nil) != (s.srvConn != nil) {
		return nil, fmt.Errorf("asymmetric connection state: cliConn=%v srvConn=%v", s.cliConn != nil, s.srvConn != nil)
	}
	var dialState string
	switch {
	case s.cliConn != nil:
		dialState = "open"
	case s.dialInFlight:
		dialState = s.dialWaitStage
	default:
		dialState = "idle"
	}

	netStats := s.vnet.StreamStats()
	lnStats := s.ln.Stats()
	if lnStats.Dialed != netStats.Dialed || lnStats.Accepted != netStats.Accepted {
		return nil, fmt.Errorf(
			"listener/net dialed-accepted mismatch: net=(dialed=%d accepted=%d) ln=(dialed=%d accepted=%d)",
			netStats.Dialed, netStats.Accepted, lnStats.Dialed, lnStats.Accepted,
		)
	}

	// Convert uint64 StreamStats counters to int64 because fizzbee/mbt/lib/go
	// calls reflect.Value.Int() on all integer kinds.
	return map[string]any{
		"part_c2s":        s.partC2S,
		"part_s2c":        s.partS2C,
		"isolated_cli":    s.isolatedCli,
		"hold_c2s":        s.holdC2S,
		"hold_s2c":        s.holdS2C,
		"listener_open":   s.listenerOpen,
		"accept_waiting":  s.acceptInFlight,
		"dial_state":      dialState,
		"last_err":        s.lastErr,
		"dials_started":   s.dialsStarted,
		"dialed":          int64(netStats.Dialed),
		"accepted":        int64(netStats.Accepted),
		"net_partitioned": int64(netStats.Partitioned),
		"ln_partitioned":  int64(lnStats.Partitioned),
		"net_held":        int64(netStats.Held),
		"ln_held":         int64(lnStats.Held),
	}, nil
}

func classifyDialErr(err error) string {
	switch {
	case err == nil:
		return "none"
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.Is(err, context.DeadlineExceeded):
		return "deadline"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "refused"
	case errors.Is(err, syscall.EADDRINUSE):
		return "addr_in_use"
	default:
		return "unexpected:" + err.Error()
	}
}

type NetSwitchRoleAdapter struct {
	mu           sync.Mutex
	closed       bool
	cmdCh        chan bubbleCmd
	bubbleExited chan struct{}
	bubbleErr    error
}

func newNetSwitchRoleAdapter() (*NetSwitchRoleAdapter, error) {
	a := &NetSwitchRoleAdapter{
		cmdCh:        make(chan bubbleCmd),
		bubbleExited: make(chan struct{}),
	}
	initDone := make(chan error, 1)
	fakeT := new(testing.T)

	go func() {
		var bubbleErr error
		defer func() {
			if r := recover(); r != nil {
				bubbleErr = fmt.Errorf("synctest bubble panic: %v", r)
			}
			if bubbleErr == nil && fakeT.Failed() {
				bubbleErr = errors.New("synctest bubble failed")
			}
			a.bubbleErr = bubbleErr
			close(a.bubbleExited)
		}()

		synctest.Test(fakeT, func(_ *testing.T) {
			defer func() {
				if r := recover(); r != nil && bubbleErr == nil {
					bubbleErr = fmt.Errorf("bubble callback panic: %v", r)
				}
			}()
			var state bubbleState
			var initErr error
			func() {
				defer func() {
					if r := recover(); r != nil {
						initErr = fmt.Errorf("bubble init panic: %v", r)
					}
				}()
				initErr = state.init()
			}()
			if initErr != nil {
				initDone <- initErr
				return
			}
			initDone <- nil

			for cmd := range a.cmdCh {
				var err error
				func() {
					defer func() {
						if r := recover(); r != nil {
							err = fmt.Errorf("bubble command panic: %v", r)
						}
					}()
					err = cmd.fn(&state)
				}()
				cmd.done <- err
			}

			func() {
				defer func() {
					if r := recover(); r != nil {
						bubbleErr = fmt.Errorf("bubble shutdown panic: %v", r)
					}
				}()
				state.shutdown()
			}()
		})
	}()

	select {
	case err := <-initDone:
		if err != nil {
			<-a.bubbleExited
			return nil, err
		}
	case <-a.bubbleExited:
		return nil, a.exitedErr()
	}
	return a, nil
}

func (a *NetSwitchRoleAdapter) exitedErr() error {
	if a.bubbleErr != nil {
		return a.bubbleErr
	}
	return errors.New("synctest bubble exited unexpectedly")
}

func (a *NetSwitchRoleAdapter) do(fn func(*bubbleState) error) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed {
		return errors.New("NetSwitch adapter is closed")
	}
	done := make(chan error, 1)
	select {
	case a.cmdCh <- bubbleCmd{fn: fn, done: done}:
	case <-a.bubbleExited:
		a.closed = true
		return a.exitedErr()
	}
	select {
	case err := <-done:
		return err
	case <-a.bubbleExited:
		a.closed = true
		return a.exitedErr()
	}
}

func (a *NetSwitchRoleAdapter) close() error {
	a.mu.Lock()
	if a.closed {
		a.mu.Unlock()
		select {
		case <-a.bubbleExited:
			return a.bubbleErr
		default:
			return nil
		}
	}
	a.closed = true
	close(a.cmdCh)
	a.mu.Unlock()
	<-a.bubbleExited
	return a.bubbleErr
}

func (a *NetSwitchRoleAdapter) SnapshotState() (map[string]any, error) {
	var snap map[string]any
	err := a.do(func(s *bubbleState) error {
		var err error
		snap, err = s.snapshot()
		return err
	})
	return snap, err
}

func (a *NetSwitchRoleAdapter) apply(fn func(*bubbleState)) (any, error) {
	return nil, a.do(func(s *bubbleState) error {
		fn(s)
		return s.settle()
	})
}

func (a *NetSwitchRoleAdapter) ActionSetPartC2S(_ []mbt.Arg) (any, error) {
	return a.apply(func(s *bubbleState) { s.vnet.SetPartition(clientTCPAddr, serverTCPAddr, true); s.partC2S = true })
}

func (a *NetSwitchRoleAdapter) ActionClearPartC2S(_ []mbt.Arg) (any, error) {
	return a.apply(func(s *bubbleState) { s.vnet.SetPartition(clientTCPAddr, serverTCPAddr, false); s.partC2S = false })
}

func (a *NetSwitchRoleAdapter) ActionSetPartS2C(_ []mbt.Arg) (any, error) {
	return a.apply(func(s *bubbleState) { s.vnet.SetPartition(serverTCPAddr, clientTCPAddr, true); s.partS2C = true })
}

func (a *NetSwitchRoleAdapter) ActionClearPartS2C(_ []mbt.Arg) (any, error) {
	return a.apply(func(s *bubbleState) { s.vnet.SetPartition(serverTCPAddr, clientTCPAddr, false); s.partS2C = false })
}

func (a *NetSwitchRoleAdapter) ActionIsolateCli(_ []mbt.Arg) (any, error) {
	return a.apply(func(s *bubbleState) { s.vnet.Isolate(clientTCPAddr); s.isolatedCli = true })
}

func (a *NetSwitchRoleAdapter) ActionRejoinCli(_ []mbt.Arg) (any, error) {
	return a.apply(func(s *bubbleState) { s.vnet.Rejoin(clientTCPAddr); s.isolatedCli = false })
}

func (a *NetSwitchRoleAdapter) ActionHealAll(_ []mbt.Arg) (any, error) {
	return a.apply(func(s *bubbleState) {
		s.vnet.HealAll()
		s.partC2S = false
		s.partS2C = false
		s.isolatedCli = false
	})
}

func (a *NetSwitchRoleAdapter) ActionHoldC2S(_ []mbt.Arg) (any, error) {
	return a.apply(func(s *bubbleState) { s.vnet.Hold(clientTCPAddr, serverTCPAddr); s.holdC2S = true })
}

func (a *NetSwitchRoleAdapter) ActionReleaseC2S(_ []mbt.Arg) (any, error) {
	return a.apply(func(s *bubbleState) { s.vnet.Release(clientTCPAddr, serverTCPAddr); s.holdC2S = false })
}

func (a *NetSwitchRoleAdapter) ActionHoldS2C(_ []mbt.Arg) (any, error) {
	return a.apply(func(s *bubbleState) { s.vnet.Hold(serverTCPAddr, clientTCPAddr); s.holdS2C = true })
}

func (a *NetSwitchRoleAdapter) ActionReleaseS2C(_ []mbt.Arg) (any, error) {
	return a.apply(func(s *bubbleState) { s.vnet.Release(serverTCPAddr, clientTCPAddr); s.holdS2C = false })
}

func (a *NetSwitchRoleAdapter) ActionReleaseAll(_ []mbt.Arg) (any, error) {
	return a.apply(func(s *bubbleState) {
		s.vnet.ReleaseAll()
		s.holdC2S = false
		s.holdS2C = false
	})
}

func (a *NetSwitchRoleAdapter) ActionStartDial(_ []mbt.Arg) (any, error) {
	return nil, a.do(func(s *bubbleState) error {
		if s.dialInFlight || s.cliConn != nil || s.dialsStarted >= 2 {
			return nil
		}
		s.dialsStarted++
		s.lastErr = "none"
		dialCtx, cancel := context.WithTimeout(context.Background(), dialTimeout)
		s.dialCancel = cancel
		s.dialInFlight = true
		if s.isBlocked() {
			s.dialWaitStage = "blocked"
		} else {
			s.dialWaitStage = "await_accept"
		}
		resCh := s.dialResCh
		vnet := s.vnet
		go func() {
			conn, err := vnet.DialFromContext(dialCtx, "tcp", clientAddrStr, serverAddrStr)
			resCh <- dialOutcome{conn: conn, err: err}
		}()
		return s.settle()
	})
}

func (a *NetSwitchRoleAdapter) ActionProbeDuplicatePort(_ []mbt.Arg) (any, error) {
	return nil, a.do(func(s *bubbleState) error {
		if !s.dialInFlight && s.cliConn == nil {
			return nil
		}
		probeCtx, cancel := context.WithCancel(context.Background())
		defer cancel()
		probeCh := make(chan dialOutcome, 1)
		vnet := s.vnet
		go func() {
			conn, err := vnet.DialFromContext(probeCtx, "tcp", clientAddrStr, serverAddrStr)
			probeCh <- dialOutcome{conn: conn, err: err}
		}()
		synctest.Wait()
		select {
		case res := <-probeCh:
			if res.conn != nil {
				_ = res.conn.Close()
				return errors.New("duplicate port dial unexpectedly succeeded")
			}
			s.lastErr = classifyDialErr(res.err)
			return nil
		default:
			cancel()
			synctest.Wait()
			res := <-probeCh
			if res.conn != nil {
				_ = res.conn.Close()
			}
			return fmt.Errorf("duplicate port dial blocked instead of returning EADDRINUSE (after cancel: %v)", res.err)
		}
	})
}

func (a *NetSwitchRoleAdapter) ActionStartAccept(_ []mbt.Arg) (any, error) {
	return nil, a.do(func(s *bubbleState) error {
		if !s.listenerOpen || s.acceptInFlight || s.cliConn != nil {
			return nil
		}
		s.acceptInFlight = true
		resCh := s.acceptResCh
		ln := s.ln
		go func() {
			conn, err := ln.Accept()
			resCh <- acceptOutcome{conn: conn, err: err}
		}()
		return s.settle()
	})
}

func (a *NetSwitchRoleAdapter) ActionCancelDial(_ []mbt.Arg) (any, error) {
	return nil, a.do(func(s *bubbleState) error {
		if !s.dialInFlight {
			return nil
		}
		if s.dialCancel != nil {
			s.dialCancel()
			s.dialCancel = nil
		}
		return s.settle()
	})
}

func (a *NetSwitchRoleAdapter) ActionTimeoutDial(_ []mbt.Arg) (any, error) {
	return nil, a.do(func(s *bubbleState) error {
		if !s.dialInFlight {
			return nil
		}
		time.Sleep(dialTimeout + time.Second)
		return s.settle()
	})
}

func (a *NetSwitchRoleAdapter) ActionCloseConn(_ []mbt.Arg) (any, error) {
	return nil, a.do(func(s *bubbleState) error {
		if s.cliConn == nil && s.srvConn == nil {
			return nil
		}
		closeErr := s.closeConns()
		settleErr := s.settle()
		if closeErr != nil {
			return closeErr
		}
		return settleErr
	})
}

func (a *NetSwitchRoleAdapter) ActionCloseListener(_ []mbt.Arg) (any, error) {
	return nil, a.do(func(s *bubbleState) error {
		err := s.ln.Close()
		s.listenerOpen = false
		settleErr := s.settle()
		if err != nil {
			return err
		}
		return settleErr
	})
}
