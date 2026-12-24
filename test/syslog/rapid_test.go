package syslog_test

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/crewjam/rfc5424"
	"pgregory.net/rapid"

	"github.com/amikai/testkit/syslogtest"
	"github.com/amikai/testkit/wiretest"
)

type expectedSyslogMsg struct {
	seq      int
	raw      []byte
	framing  syslogtest.Framing
	wantErr  bool
	format   syslogtest.Format
	facility syslogtest.Facility
	severity syslogtest.Severity
	hostname string
	appName  string
	procID   string
	msgID    string
	sd       []syslogtest.SDElement
	hasBOM   bool
	msg      string
}

type syslogCollectorMachine struct {
	useTCP  bool
	useSkip bool
	srv     *syslogtest.Server

	udpSrv *wiretest.PacketConn
	udpCli *wiretest.PacketConn

	fln    *wiretest.FaultListener
	tcpCli net.Conn

	totalSeq int
	window   []expectedSyslogMsg

	hookMu   sync.Mutex
	hookSeqs []int
}

func newSyslogCollectorMachine(rt *rapid.T, useSkip bool) *syslogCollectorMachine {
	useTCP := rapid.Bool().Draw(rt, "useTCP")
	srv := syslogtest.NewUnstartedServer(nil)
	m := &syslogCollectorMachine{
		useTCP:  useTCP,
		useSkip: useSkip,
		srv:     srv,
	}
	srv.SetOnMessage(func(msg syslogtest.Message) {
		m.hookMu.Lock()
		m.hookSeqs = append(m.hookSeqs, msg.Seq)
		m.hookMu.Unlock()
	})

	if useTCP {
		maxSeg := rapid.IntRange(1, 17).Draw(rt, "initMaxSegment")
		fln := wiretest.WrapListener(wiretest.NewPipeListener(), wiretest.StreamFault{
			MaxSegment: maxSeg,
		})
		srv.Listener = fln
		srv.Start()
		cli, err := fln.DialContext(context.Background(), "tcp", srv.Addr)
		if err != nil {
			rt.Fatalf("DialContext: %v", err)
		}
		m.fln = fln
		m.tcpCli = cli
	} else {
		srvConn, cliConn := wiretest.NewPacketPair(51410, 51411)
		srv.PacketConn = srvConn
		srv.Start()
		m.udpSrv = srvConn
		m.udpCli = cliConn
	}
	return m
}

func (m *syslogCollectorMachine) teardown() {
	if m.tcpCli != nil {
		_ = m.tcpCli.Close()
	}
	if m.udpCli != nil {
		_ = m.udpCli.Close()
	}
	m.srv.Close()
}

func (m *syslogCollectorMachine) transmitFrame(rt *rapid.T, raw []byte) syslogtest.Framing {
	if !m.useTCP {
		n, err := m.udpCli.Write(raw)
		if err != nil || n != len(raw) {
			rt.Fatalf("UDP write(%d): got (%d, %v)", len(raw), n, err)
		}
		return syslogtest.FramingNone
	}

	mustOctet := len(raw) == 0 ||
		(raw[0] >= '0' && raw[0] <= '9') ||
		bytes.IndexByte(raw, '\n') >= 0 ||
		bytes.IndexByte(raw, '\r') >= 0 ||
		bytes.IndexByte(raw, 0) >= 0

	mode := 0
	if !mustOctet {
		mode = rapid.IntRange(0, 3).Draw(rt, "tcpFramingMode")
	}

	var wire []byte
	var framing syslogtest.Framing
	switch mode {
	case 0:
		wire = fmt.Appendf(nil, "%d %s", len(raw), raw)
		framing = syslogtest.FramingOctetCounting
	case 1:
		wire = append(bytes.Clone(raw), '\n')
		framing = syslogtest.FramingNonTransparent
	case 2:
		wire = append(bytes.Clone(raw), '\r', '\n')
		framing = syslogtest.FramingNonTransparent
	default:
		wire = append(bytes.Clone(raw), 0)
		framing = syslogtest.FramingNonTransparent
	}

	n, err := m.tcpCli.Write(wire)
	if err != nil || n != len(wire) {
		rt.Fatalf("TCP write(%d): got (%d, %v)", len(wire), n, err)
	}
	return framing
}

func (m *syslogCollectorMachine) awaitWindow(rt *rapid.T) []syslogtest.Message {
	if len(m.window) == 0 {
		synctest.Wait()
		return m.srv.Messages()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	msgs, err := m.srv.Wait(ctx, len(m.window))
	if err != nil {
		rt.Fatalf("Wait(%d) failed: %v", len(m.window), err)
	}
	synctest.Wait()
	return msgs
}

func escapeSDValue(v string) string {
	var b strings.Builder
	for i := range len(v) {
		c := v[i]
		if c == '"' || c == '\\' || c == ']' {
			b.WriteByte('\\')
		}
		b.WriteByte(c)
	}
	return b.String()
}

func buildRFC5424Wire(
	rt *rapid.T,
	seq int,
	forceMsgID string,
) (raw []byte, exp expectedSyslogMsg) {
	fac := syslogtest.Facility(rapid.IntRange(0, 23).Draw(rt, "fac"))
	sev := syslogtest.Severity(rapid.IntRange(0, 7).Draw(rt, "sev"))
	pri := int(fac)*8 + int(sev)

	host := rapid.SampledFrom([]string{"", "app01.internal", "192.0.2.10", "fe80::1"}).Draw(rt, "host")
	app := rapid.SampledFrom([]string{"", "worker", "authd", "collector"}).Draw(rt, "app")
	proc := rapid.SampledFrom([]string{"", "1", "4201", "main.7"}).Draw(rt, "proc")
	msgID := forceMsgID
	if msgID == "" {
		if rapid.Bool().Draw(rt, "hasMsgID") {
			msgID = fmt.Sprintf("ID%d", seq)
		}
	}

	hasBOM := rapid.Bool().Draw(rt, "hasBOM")
	body := rapid.SampledFrom([]string{
		"",
		"login succeeded",
		"你好 syslog payload",
		"multi\nline\tbody",
		`symbols " \ ] end`,
	}).Draw(rt, "body")
	if body == "" {
		hasBOM = false
	}

	var sd []syslogtest.SDElement
	sdCount := rapid.IntRange(0, 2).Draw(rt, "sdCount")
	sdIDs := []string{"meta@32473", "audit@1"}
	for i := range sdCount {
		val1 := rapid.SampledFrom([]string{
			"plain",
			`quote="a" slash=\ bracket=]`,
			`nested \" \\ \] literal \x`,
			"utf8-參數",
		}).Draw(rt, fmt.Sprintf("sdVal_%d", i))
		sd = append(sd, syslogtest.SDElement{
			ID: sdIDs[i],
			Params: []syslogtest.SDParam{
				{Name: "k", Value: val1},
				{Name: "seq", Value: fmt.Sprintf("%d", seq)},
			},
		})
	}

	// Use crewjam/rfc5424 half the time when compatible (non-zero timestamp, no BOM) for differential wire coverage.
	useCrewjam := !hasBOM && body != "" && host != "" && app != "" && proc != "" && msgID != "" && rapid.Bool().Draw(rt, "useCrewjam")
	if useCrewjam {
		ts := time.Date(2026, 4, 5, 12, 34, 56, 789123000, time.UTC)
		cm := rfc5424.Message{
			Priority:  rfc5424.Priority(pri),
			Timestamp: ts,
			Hostname:  host,
			AppName:   app,
			ProcessID: proc,
			MessageID: msgID,
			Message:   []byte(body),
		}
		for _, el := range sd {
			for _, p := range el.Params {
				cm.AddDatum(el.ID, p.Name, p.Value)
			}
		}
		marshaled, err := cm.MarshalBinary()
		if err != nil {
			rt.Fatalf("crewjam MarshalBinary: %v", err)
		}
		raw = marshaled
	} else {
		tsTok := "-"
		if rapid.Bool().Draw(rt, "hasTS") {
			tsTok = rapid.SampledFrom([]string{
				"2026-12-02T19:40:00Z",
				"2026-12-02T19:40:00.123456Z",
				"2026-12-02T19:40:00.005+08:00",
			}).Draw(rt, "tsTok")
		}
		tokOrNil := func(s string) string {
			if s == "" {
				return "-"
			}
			return s
		}
		sdTok := "-"
		if len(sd) > 0 {
			var sb strings.Builder
			for _, el := range sd {
				sb.WriteByte('[')
				sb.WriteString(el.ID)
				for _, p := range el.Params {
					sb.WriteByte(' ')
					sb.WriteString(p.Name)
					sb.WriteString(`="`)
					sb.WriteString(escapeSDValue(p.Value))
					sb.WriteByte('"')
				}
				sb.WriteByte(']')
			}
			sdTok = sb.String()
		}

		var buf bytes.Buffer
		fmt.Fprintf(&buf, "<%d>1 %s %s %s %s %s %s",
			pri, tsTok, tokOrNil(host), tokOrNil(app), tokOrNil(proc), tokOrNil(msgID), sdTok)
		if hasBOM || body != "" {
			buf.WriteByte(' ')
			if hasBOM {
				buf.Write([]byte{0xef, 0xbb, 0xbf})
			}
			buf.WriteString(body)
		}
		raw = buf.Bytes()
	}

	return raw, expectedSyslogMsg{
		seq:      seq,
		raw:      raw,
		format:   syslogtest.FormatRFC5424,
		facility: fac,
		severity: sev,
		hostname: host,
		appName:  app,
		procID:   proc,
		msgID:    msgID,
		sd:       sd,
		hasBOM:   hasBOM,
		msg:      body,
	}
}

func (m *syslogCollectorMachine) SendRFC5424(rt *rapid.T) {
	m.totalSeq++
	raw, exp := buildRFC5424Wire(rt, m.totalSeq, "")
	exp.framing = m.transmitFrame(rt, raw)
	m.window = append(m.window, exp)
	_ = m.awaitWindow(rt)
}

func (m *syslogCollectorMachine) SendRFC3164(rt *rapid.T) {
	m.totalSeq++
	fac := syslogtest.Facility(rapid.IntRange(0, 23).Draw(rt, "fac"))
	sev := syslogtest.Severity(rapid.IntRange(0, 7).Draw(rt, "sev"))
	pri := int(fac)*8 + int(sev)

	stamp := rapid.SampledFrom([]string{
		"Oct  5 22:14:15",
		"Dec 18 09:05:01",
		"2026-12-02T19:40:00+08:00",
	}).Draw(rt, "stamp")
	host := rapid.SampledFrom([]string{"", "edge-gw", "fe80::1", "127.0.0.1:54321"}).Draw(rt, "host3164")
	app := rapid.SampledFrom([]string{"sshd", "su", "nginx"}).Draw(rt, "app3164")
	proc := rapid.SampledFrom([]string{"", "42", "9001"}).Draw(rt, "proc3164")
	body := fmt.Sprintf("bsd event %d", m.totalSeq)

	tag := app
	if proc != "" {
		tag = fmt.Sprintf("%s[%s]", app, proc)
	}
	var rawStr string
	if host == "" {
		rawStr = fmt.Sprintf("<%d>%s %s: %s", pri, stamp, tag, body)
	} else {
		rawStr = fmt.Sprintf("<%d>%s %s %s: %s", pri, stamp, host, tag, body)
	}
	raw := []byte(rawStr)
	framing := m.transmitFrame(rt, raw)

	m.window = append(m.window, expectedSyslogMsg{
		seq:      m.totalSeq,
		raw:      raw,
		framing:  framing,
		format:   syslogtest.FormatRFC3164,
		facility: fac,
		severity: sev,
		hostname: host,
		appName:  app,
		procID:   proc,
		msg:      body,
	})
	_ = m.awaitWindow(rt)
}

func (m *syslogCollectorMachine) SendMalformed(rt *rapid.T) {
	m.totalSeq++
	badSamples := []string{
		"not-a-syslog-frame",
		"<999>pri-out-of-range",
		"<01>leading-zero-pri",
		"<14>2 - host app - - - unsupported-version",
		"<14>1 - host-only",
		`<14>1 - host app - - [id@1 k="unterminated] body`,
		`<14>1 - host app - - [dup@1 a="1"][dup@1 b="2"] duplicate-sd-id`,
		"<14>1 2026-12-02T19:40:00.123456789Z host app - - - nanosecond-violation",
		"<14>Oct 05 22:14:15 host app: zero-padded-day",
		"<14>missing-timestamp-body",
	}
	raw := []byte(rapid.SampledFrom(badSamples).Draw(rt, "malformed"))
	framing := m.transmitFrame(rt, raw)

	m.window = append(m.window, expectedSyslogMsg{
		seq:     m.totalSeq,
		raw:     raw,
		framing: framing,
		wantErr: true,
	})
	_ = m.awaitWindow(rt)
}

func (m *syslogCollectorMachine) SendProbeOrRotateSegment(rt *rapid.T) {
	prevCount := len(m.window)
	if !m.useTCP {
		if _, err := m.udpCli.Write(nil); err != nil {
			rt.Fatalf("zero-length UDP probe write: %v", err)
		}
		synctest.Wait()
		if got := m.srv.Count(); got != prevCount {
			rt.Fatalf("zero-length UDP probe changed Count: got %d, want %d", got, prevCount)
		}
		return
	}

	if rapid.Bool().Draw(rt, "sendEmptyDelims") {
		if _, err := m.tcpCli.Write([]byte("\n\r\n\x00")); err != nil {
			rt.Fatalf("write empty delimiters: %v", err)
		}
		synctest.Wait()
		if got := m.srv.Count(); got != prevCount {
			rt.Fatalf("empty TCP delimiters changed Count: got %d, want %d", got, prevCount)
		}
		return
	}

	_ = m.awaitWindow(rt)
	_ = m.tcpCli.Close()
	synctest.Wait()

	newSeg := rapid.IntRange(1, 17).Draw(rt, "newMaxSegment")
	m.fln.SetFault(wiretest.StreamFault{MaxSegment: newSeg})
	cli, err := m.fln.DialContext(context.Background(), "tcp", m.srv.Addr)
	if err != nil {
		rt.Fatalf("reconnect DialContext: %v", err)
	}
	m.tcpCli = cli
}

func (m *syslogCollectorMachine) WaitAndWaitForWakeup(rt *rapid.T) {
	_ = m.awaitWindow(rt)

	resetMidWait := rapid.IntRange(0, 3).Draw(rt, "resetMidWait") == 0
	targetSeq := m.totalSeq + 1
	targetID := fmt.Sprintf("WAKE_%d", targetSeq)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	type waitForRes struct {
		msg syslogtest.Message
		err error
	}
	wfCh := make(chan waitForRes, 1)
	go func() {
		msg, err := m.srv.WaitFor(ctx, func(cand syslogtest.Message) bool {
			return cand.MsgID == targetID
		})
		wfCh <- waitForRes{msg: msg, err: err}
	}()

	type waitRes struct {
		msgs []syslogtest.Message
		err  error
	}
	var wCh chan waitRes
	wantWaitCount := len(m.window) + 1
	if !resetMidWait {
		wCh = make(chan waitRes, 1)
		go func(targetN int) {
			msgs, err := m.srv.Wait(ctx, targetN)
			wCh <- waitRes{msgs: msgs, err: err}
		}(wantWaitCount)
	}

	synctest.Wait()
	select {
	case r := <-wfCh:
		rt.Fatalf("WaitFor returned prematurely: %+v", r)
	default:
	}
	if wCh != nil {
		select {
		case r := <-wCh:
			rt.Fatalf("Wait(%d) returned prematurely: (%d, %v)", wantWaitCount, len(r.msgs), r.err)
		default:
		}
	}

	if resetMidWait {
		m.srv.Reset()
		m.window = nil
		synctest.Wait()
		select {
		case r := <-wfCh:
			rt.Fatalf("WaitFor exited on Reset before matching message arrived: %+v", r)
		default:
		}
	}

	m.totalSeq++
	raw, exp := buildRFC5424Wire(rt, m.totalSeq, targetID)
	exp.framing = m.transmitFrame(rt, raw)
	m.window = append(m.window, exp)

	gotWF := <-wfCh
	if gotWF.err != nil {
		rt.Fatalf("WaitFor(%q) error: %v", targetID, gotWF.err)
	}
	if gotWF.msg.Seq != targetSeq || gotWF.msg.MsgID != targetID || !bytes.Equal(gotWF.msg.Raw, raw) {
		rt.Fatalf("WaitFor result mismatch: got seq=%d id=%q, want seq=%d id=%q",
			gotWF.msg.Seq, gotWF.msg.MsgID, targetSeq, targetID)
	}

	if wCh != nil {
		gotW := <-wCh
		if gotW.err != nil || len(gotW.msgs) != wantWaitCount {
			rt.Fatalf("Wait(%d) = (len=%d, err=%v)", wantWaitCount, len(gotW.msgs), gotW.err)
		}
	}
}

func (m *syslogCollectorMachine) ResetCollector(rt *rapid.T) {
	_ = m.awaitWindow(rt)
	m.srv.Reset()
	m.window = nil
	if got := m.srv.Count(); got != 0 {
		rt.Fatalf("Count() after Reset() = %d, want 0", got)
	}
	if msgs := m.srv.Messages(); len(msgs) != 0 {
		rt.Fatalf("Messages() after Reset() len = %d, want 0", len(msgs))
	}
}

func (m *syslogCollectorMachine) Check(rt *rapid.T) {
	msgs := m.awaitWindow(rt)
	if got := m.srv.Count(); got != len(m.window) {
		rt.Fatalf("Count() = %d, want %d", got, len(m.window))
	}
	if len(msgs) != len(m.window) {
		rt.Fatalf("len(Messages()) = %d, want %d", len(msgs), len(m.window))
	}

	prevSeq := 0
	for i, exp := range m.window {
		got := msgs[i]
		if got.Seq <= prevSeq || got.Seq != exp.seq {
			rt.Fatalf("msg[%d].Seq = %d (prev=%d), want %d", i, got.Seq, prevSeq, exp.seq)
		}
		prevSeq = got.Seq

		if got.Framing != exp.framing {
			rt.Fatalf("msg[%d].Framing = %v, want %v", i, got.Framing, exp.framing)
		}
		if !bytes.Equal(got.Raw, exp.raw) {
			rt.Fatalf("msg[%d].Raw = %q, want %q", i, got.Raw, exp.raw)
		}
		if exp.wantErr {
			if got.ParseErr == nil {
				rt.Fatalf("msg[%d] (%q) expected ParseErr != nil, got nil", i, exp.raw)
			}
			continue
		}
		if got.ParseErr != nil {
			rt.Fatalf("msg[%d] (%q) unexpected ParseErr: %v", i, exp.raw, got.ParseErr)
		}
		if got.Format != exp.format || got.Facility != exp.facility || got.Severity != exp.severity {
			rt.Fatalf("msg[%d] header = (%v, %v, %v), want (%v, %v, %v)",
				i, got.Format, got.Facility, got.Severity, exp.format, exp.facility, exp.severity)
		}
		if got.HasBOM != exp.hasBOM || got.Msg != exp.msg {
			rt.Fatalf("msg[%d] HasBOM/Msg = (%v, %q), want (%v, %q)",
				i, got.HasBOM, got.Msg, exp.hasBOM, exp.msg)
		}
		if got.Hostname != exp.hostname || got.AppName != exp.appName || got.ProcID != exp.procID || got.MsgID != exp.msgID {
			rt.Fatalf("msg[%d] meta = (%q, %q, %q, %q), want (%q, %q, %q, %q)",
				i, got.Hostname, got.AppName, got.ProcID, got.MsgID,
				exp.hostname, exp.appName, exp.procID, exp.msgID)
		}
		if len(got.StructuredData) != len(exp.sd) {
			rt.Fatalf("msg[%d] len(SD) = %d, want %d", i, len(got.StructuredData), len(exp.sd))
		}
		for j := range exp.sd {
			if got.StructuredData[j].ID != exp.sd[j].ID || !slices.Equal(got.StructuredData[j].Params, exp.sd[j].Params) {
				rt.Fatalf("msg[%d] SD[%d] = %+v, want %+v", i, j, got.StructuredData[j], exp.sd[j])
			}
		}
	}

	m.hookMu.Lock()
	hookCount := len(m.hookSeqs)
	m.hookMu.Unlock()
	if hookCount != m.totalSeq {
		rt.Fatalf("OnMessage hook count = %d, want %d", hookCount, m.totalSeq)
	}
}

func runSyslogCollectorProp(useSkip bool) func(*rapid.T) {
	return func(rt *rapid.T) {
		rapid.SyncTest(rt, func(rt *rapid.T) {
			m := newSyslogCollectorMachine(rt, useSkip)
			defer m.teardown()
			rt.Repeat(rapid.StateMachineActions(m))
		})
	}
}

func TestRapidSyslogCollectorStateMachine(t *testing.T) {
	rapid.Check(t, runSyslogCollectorProp(true))
}

func FuzzRapidSyslogCollectorStateMachine(f *testing.F) {
	f.Fuzz(rapid.MakeFuzz(runSyslogCollectorProp(false)))
}
