package sshtest

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

var (
	_ ssh.Channel = (*formalSSHChannel)(nil)
	_ ssh.Conn    = (*formalSSHConn)(nil)
)

type formalChannelReq struct {
	name      string
	wantReply bool
	payload   []byte
}

type formalSSHChannel struct {
	chunks       [][]byte
	out          bytes.Buffer
	stderr       bytes.Buffer
	reqs         []formalChannelReq
	exitStatuses []uint32
	closes       int
}

func newFormalSSHChannel(chunks ...string) *formalSSHChannel {
	raw := make([][]byte, 0, len(chunks))
	for _, c := range chunks {
		raw = append(raw, []byte(c))
	}
	return &formalSSHChannel{chunks: raw}
}

func (c *formalSSHChannel) Read(p []byte) (int, error) {
	for len(c.chunks) > 0 && len(c.chunks[0]) == 0 {
		c.chunks = c.chunks[1:]
	}
	if len(c.chunks) == 0 {
		return 0, io.EOF
	}
	n := copy(p, c.chunks[0])
	c.chunks[0] = c.chunks[0][n:]
	if len(c.chunks[0]) == 0 {
		c.chunks = c.chunks[1:]
	}
	return n, nil
}

func (c *formalSSHChannel) Write(p []byte) (int, error) {
	return c.out.Write(p)
}

func (c *formalSSHChannel) Close() error {
	c.closes++
	return nil
}

func (c *formalSSHChannel) CloseWrite() error {
	return nil
}

func (c *formalSSHChannel) SendRequest(name string, wantReply bool, payload []byte) (bool, error) {
	cp := bytes.Clone(payload)
	c.reqs = append(c.reqs, formalChannelReq{
		name:      name,
		wantReply: wantReply,
		payload:   cp,
	})
	if name == "exit-status" {
		var msg struct{ Status uint32 }
		if err := ssh.Unmarshal(cp, &msg); err != nil {
			return false, err
		}
		c.exitStatuses = append(c.exitStatuses, msg.Status)
	}
	return true, nil
}

func (c *formalSSHChannel) Stderr() io.ReadWriter {
	return &c.stderr
}

type formalSSHConn struct {
	user   string
	closes int
}

func (c *formalSSHConn) User() string          { return c.user }
func (c *formalSSHConn) SessionID() []byte     { return nil }
func (c *formalSSHConn) ClientVersion() []byte { return nil }
func (c *formalSSHConn) ServerVersion() []byte { return nil }
func (c *formalSSHConn) RemoteAddr() net.Addr  { return nil }
func (c *formalSSHConn) LocalAddr() net.Addr   { return nil }
func (c *formalSSHConn) Wait() error           { return nil }
func (c *formalSSHConn) Close() error {
	c.closes++
	return nil
}
func (c *formalSSHConn) SendRequest(string, bool, []byte) (bool, []byte, error) {
	return false, nil, nil
}
func (c *formalSSHConn) OpenChannel(string, []byte) (ssh.Channel, <-chan *ssh.Request, error) {
	return nil, nil, errors.ErrUnsupported
}

type formalModeSpec struct {
	name     string
	rank     int
	prompt   string
	password string
	next     map[string]string
}

func formalHierarchy() ([]Mode, map[string]formalModeSpec) {
	specs := []formalModeSpec{
		{
			name:   "user",
			rank:   0,
			prompt: "r1>",
			next:   map[string]string{"enable": "priv", "jump": "conf"},
		},
		{
			name:     "priv",
			rank:     1,
			prompt:   "r1#",
			password: "sec1",
			next:     map[string]string{"conf t": "conf", "disable": "user"},
		},
		{
			name:     "conf",
			rank:     2,
			prompt:   "r1(cfg)#",
			password: "sec2",
			next:     map[string]string{"end": "priv", "exit": "user"},
		},
	}
	modes := make([]Mode, len(specs))
	byName := make(map[string]formalModeSpec, len(specs))
	for i, sp := range specs {
		modes[i] = Mode{
			Name:     sp.name,
			Prompt:   sp.prompt,
			Password: sp.password,
			Next:     sp.next,
		}
		byName[sp.name] = sp
	}
	return modes, byName
}

const formalUnknownOutput = "% Unknown command"

func newFormalSession(t *testing.T, modes []Mode, outputs map[string]string, chunks ...string) (*Server, *session, *formalSSHConn, *formalSSHChannel) {
	t.Helper()
	srv := &Server{
		t:             t,
		ctx:           context.Background(),
		modes:         newModeSet(modes),
		unknownOutput: formalUnknownOutput,
	}
	for line, out := range outputs {
		srv.SetOutput(line, out)
	}
	conn := &formalSSHConn{user: "alice"}
	ch := newFormalSSHChannel(chunks...)
	se := &session{
		srv:   srv,
		id:    1,
		conn:  conn,
		ch:    ch,
		ctx:   srv.ctx,
		modes: srv.modes,
		mode:  srv.modes.initial,
	}
	return srv, se, conn, ch
}

type modeOracle struct {
	mode    string
	pending string
}

func (s modeOracle) String() string {
	return fmt.Sprintf("{mode:%q pending:%q}", s.mode, s.pending)
}

type modeParentEdge struct {
	prev   modeOracle
	action string
	has    bool
}

type sshFormalAction struct {
	name        string
	line        string
	nextMode    string
	drop        bool
	closeConn   bool
	closeServer bool
}

type modeOracleOutcome struct {
	next       modeOracle
	dest       string
	alive      bool
	reply      string
	recorded   bool
	hookCalled bool
	connClosed bool
}

func oracleShellText(text string) string {
	if text == "" {
		return ""
	}
	norm := strings.ReplaceAll(text, "\r\n", "\n")
	if !strings.HasSuffix(norm, "\n") {
		norm += "\n"
	}
	return strings.ReplaceAll(norm, "\n", "\r\n")
}

func evalModeOracle(specs map[string]formalModeSpec, outputs map[string]string, st modeOracle, act sshFormalAction) modeOracleOutcome {
	cur := specs[st.mode]

	if st.pending != "" {
		pend := specs[st.pending]
		if act.line == pend.password {
			return modeOracleOutcome{
				next:  modeOracle{mode: pend.name},
				alive: true,
				reply: pend.prompt,
			}
		}
		return modeOracleOutcome{
			next:  modeOracle{mode: cur.name},
			alive: true,
			reply: "% Bad secrets\r\n" + cur.prompt,
		}
	}

	if act.line == "" {
		return modeOracleOutcome{
			next:  st,
			alive: true,
			reply: cur.prompt,
		}
	}

	if act.closeServer {
		return modeOracleOutcome{
			next:  st,
			alive: false,
		}
	}

	defaultNext := cur.next[act.line]
	out, known := outputs[act.line]
	if !known && defaultNext == "" {
		out = formalUnknownOutput
	}

	targetName := defaultNext
	if act.nextMode != "" {
		targetName = act.nextMode
	}
	dest := cur
	if targetName != "" {
		dest = specs[targetName]
	}

	var next modeOracle
	var prompt string
	if dest.rank > cur.rank && dest.password != "" {
		next = modeOracle{mode: cur.name, pending: dest.name}
		prompt = "Password: "
	} else {
		next = modeOracle{mode: dest.name}
		prompt = dest.prompt
	}

	reply := ""
	if !act.drop {
		reply = oracleShellText(out) + prompt
	}

	return modeOracleOutcome{
		next:       next,
		dest:       dest.name,
		alive:      !act.closeConn,
		reply:      reply,
		recorded:   true,
		hookCalled: true,
		connClosed: act.closeConn,
	}
}

func snapshotModeOracle(se *session) modeOracle {
	var pending string
	if se.pending != nil {
		pending = se.pending.Name
	}
	var cur string
	if se.mode != nil {
		cur = se.mode.Name
	}
	return modeOracle{mode: cur, pending: pending}
}

func reconstructModeTrace(parent map[modeOracle]modeParentEdge, st modeOracle, lastAction string) string {
	var steps []string
	cur := st
	for {
		edge, ok := parent[cur]
		if !ok || !edge.has {
			break
		}
		steps = append(steps, edge.action)
		cur = edge.prev
	}
	slices.Reverse(steps)
	steps = append(steps, lastAction)
	var b strings.Builder
	for i, step := range steps {
		if i > 0 {
			b.WriteString(" -> ")
		}
		fmt.Fprintf(&b, "[%d] %s", i+1, step)
	}
	return b.String()
}

func TestFormalSSHSessionModeBFS(t *testing.T) {
	t.Parallel()

	modes, specs := formalHierarchy()
	outputs := map[string]string{
		"show": "ok\nline2",
	}

	actions := []sshFormalAction{
		{name: "empty", line: ""},
		{name: "show", line: "show"},
		{name: "bogus", line: "bogus"},
		{name: "enable", line: "enable"},
		{name: "conf_t", line: "conf t"},
		{name: "jump", line: "jump"},
		{name: "disable", line: "disable"},
		{name: "end", line: "end"},
		{name: "exit", line: "exit"},
		{name: "pass_sec1", line: "sec1"},
		{name: "pass_sec2", line: "sec2"},
		{name: "pass_wrong", line: "wrong"},
		{name: "hook_next_priv", line: "show", nextMode: "priv"},
		{name: "hook_next_conf", line: "show", nextMode: "conf"},
		{name: "hook_next_user", line: "show", nextMode: "user"},
		{name: "hook_drop_enable", line: "enable", drop: true},
		{name: "hook_drop_to_priv", line: "show", nextMode: "priv", drop: true},
		{name: "hook_close_conn", line: "show", closeConn: true},
		{name: "hook_drop_close_conn", line: "show", drop: true, closeConn: true},
		{name: "closed_server_show", line: "show", closeServer: true},
	}

	type coverage struct {
		passwordPrompt        bool
		rightPassword         bool
		wrongPassword         bool
		downwardSkipPassword  bool
		equalRankSkipPassword bool
		emptyLine             bool
		unknownCommand        bool
		hookDropUpwardPending bool
		hookDropDownwardMode  bool
		hookCloseConn         bool
		closedServerNoRecord  bool
	}
	var cov coverage

	init := modeOracle{mode: "user"}
	visited := map[modeOracle]bool{init: true}
	parent := map[modeOracle]modeParentEdge{init: {}}
	queue := []modeOracle{init}
	transitions := 0

	for len(queue) > 0 {
		st := queue[0]
		queue = queue[1:]

		for _, act := range actions {
			transitions++
			srv, se, conn, ch := newFormalSession(t, modes, outputs)
			se.mode = srv.modes.byName[st.mode]
			if st.pending != "" {
				se.pending = srv.modes.byName[st.pending]
			}
			if got := snapshotModeOracle(se); got != st {
				t.Fatalf("hydration mismatch: got %s, want %s", got, st)
			}

			hookCalls := 0
			srv.SetOnCommand(func(e *Exchange) {
				hookCalls++
				if e.Mode != st.mode || e.Line != act.line {
					t.Errorf("hook saw Command{Mode:%q Line:%q}, want {Mode:%q Line:%q}", e.Mode, e.Line, st.mode, act.line)
				}
				if act.nextMode != "" {
					e.NextMode = act.nextMode
				}
				if act.drop {
					e.Drop()
				}
				if act.closeConn {
					e.CloseConn = true
				}
			})

			if act.closeServer {
				srv.mu.Lock()
				srv.closed = true
				srv.mu.Unlock()
			}

			alive := se.handleLine(act.line)
			gotState := snapshotModeOracle(se)
			gotReply := ch.out.String()
			cmds := srv.Commands()
			want := evalModeOracle(specs, outputs, st, act)

			fail := func(reason string) {
				t.Helper()
				t.Fatalf(
					"invariant violation: %s\ntrace: %s\npre-state:  %s\npost-state: %s (want %s)\nalive:      %v (want %v)\nreply:      %q (want %q)\ncmds:       %+v\nhookCalls:  %d\nconnCloses: %d",
					reason,
					reconstructModeTrace(parent, st, act.name),
					st, gotState, want.next,
					alive, want.alive,
					gotReply, want.reply,
					cmds, hookCalls, conn.closes,
				)
			}

			if gotState != want.next {
				fail("post-state mismatch")
			}
			if alive != want.alive {
				fail("handleLine alive return mismatch")
			}
			if gotReply != want.reply {
				fail("reply text mismatch")
			}
			if len(ch.exitStatuses) != 0 {
				fail(fmt.Sprintf("handleLine unexpectedly sent exit-status %v", ch.exitStatuses))
			}

			wantCloses := 0
			if want.connClosed {
				wantCloses = 1
			}
			if conn.closes != wantCloses {
				fail(fmt.Sprintf("conn.closes=%d, want %d", conn.closes, wantCloses))
			}

			wantHookCalls := 0
			if want.hookCalled {
				wantHookCalls = 1
			}
			if hookCalls != wantHookCalls {
				fail(fmt.Sprintf("hookCalls=%d, want %d", hookCalls, wantHookCalls))
			}

			if want.recorded {
				if len(cmds) != 1 {
					fail(fmt.Sprintf("recorded %d commands, want 1", len(cmds)))
				}
				cmd := cmds[0]
				if cmd.Seq != 1 || cmd.SessionID != 1 || cmd.User != "alice" || cmd.Mode != st.mode || cmd.Line != act.line || cmd.Exec {
					fail(fmt.Sprintf("recorded command mismatch: %+v", cmd))
				}
			} else if len(cmds) != 0 {
				fail(fmt.Sprintf("unexpectedly recorded %d command(s)", len(cmds)))
			}

			if gotState.pending != "" {
				curSp := specs[gotState.mode]
				pendSp := specs[gotState.pending]
				if pendSp.rank <= curSp.rank || pendSp.password == "" {
					fail("illegal pending state: destination is not a higher-rank passworded mode")
				}
			}

			if want.dest != "" {
				curSp := specs[st.mode]
				destSp := specs[want.dest]
				if destSp.rank <= curSp.rank {
					if gotState.pending != "" || strings.Contains(gotReply, "Password: ") {
						fail("equal/lower-rank transition requested a password")
					}
					if destSp.password != "" {
						if destSp.rank < curSp.rank {
							cov.downwardSkipPassword = true
						} else {
							cov.equalRankSkipPassword = true
						}
					}
				}
			}

			if st.pending == "" && gotState.pending != "" && !act.drop {
				cov.passwordPrompt = true
			}
			if st.pending != "" {
				if act.line == specs[st.pending].password {
					cov.rightPassword = true
				} else {
					cov.wrongPassword = true
				}
			}
			if st.pending == "" && act.line == "" {
				cov.emptyLine = true
			}
			if st.pending == "" && act.line == "bogus" {
				cov.unknownCommand = true
			}
			if st.pending == "" && act.drop && !act.closeConn {
				if gotState.pending != "" {
					cov.hookDropUpwardPending = true
				}
				if gotState.mode != st.mode {
					cov.hookDropDownwardMode = true
				}
			}
			if st.pending == "" && act.closeConn {
				cov.hookCloseConn = true
			}
			if st.pending == "" && act.closeServer {
				cov.closedServerNoRecord = true
			}

			if alive && !visited[gotState] {
				visited[gotState] = true
				parent[gotState] = modeParentEdge{prev: st, action: act.name, has: true}
				queue = append(queue, gotState)
			}
		}
	}

	if len(visited) != 6 {
		t.Fatalf("explored %d reachable states, want 6", len(visited))
	}
	if !cov.passwordPrompt || !cov.rightPassword || !cov.wrongPassword ||
		!cov.downwardSkipPassword || !cov.equalRankSkipPassword ||
		!cov.emptyLine || !cov.unknownCommand ||
		!cov.hookDropUpwardPending || !cov.hookDropDownwardMode ||
		!cov.hookCloseConn || !cov.closedServerNoRecord {
		t.Fatalf("incomplete formal coverage: %+v", cov)
	}

	t.Logf("BFS complete: states=%d transitions=%d", len(visited), transitions)
}

func TestFormalSSHLineEndingAndEchoMatrix(t *testing.T) {
	t.Parallel()

	modes, _ := formalHierarchy()
	outputs := map[string]string{
		"show": "ok",
	}

	type wantCmd struct {
		mode string
		line string
	}
	type matrixCase struct {
		name          string
		chunks        []string
		wantEchoOn    string
		wantEchoOff   string
		wantFinalMode string
		wantCmds      []wantCmd
		secrets       []string
	}

	cases := []matrixCase{
		{
			name:          "CR_empty",
			chunks:        []string{"\r"},
			wantEchoOn:    "r1>\r\nr1>",
			wantEchoOff:   "r1>\r\nr1>",
			wantFinalMode: "user",
		},
		{
			name:          "LF_empty",
			chunks:        []string{"\n"},
			wantEchoOn:    "r1>\r\nr1>",
			wantEchoOff:   "r1>\r\nr1>",
			wantFinalMode: "user",
		},
		{
			name:          "CRLF_empty",
			chunks:        []string{"\r\n"},
			wantEchoOn:    "r1>\r\nr1>",
			wantEchoOff:   "r1>\r\nr1>",
			wantFinalMode: "user",
		},
		{
			name:          "split_CR_then_LF_empty",
			chunks:        []string{"\r", "\n"},
			wantEchoOn:    "r1>\r\nr1>",
			wantEchoOff:   "r1>\r\nr1>",
			wantFinalMode: "user",
		},
		{
			name:          "enable_CRLF_password_CRLF",
			chunks:        []string{"enable\r\nsec1\r\n"},
			wantEchoOn:    "r1>enable\r\nPassword: \r\nr1#",
			wantEchoOff:   "r1>\r\nPassword: \r\nr1#",
			wantFinalMode: "priv",
			wantCmds:      []wantCmd{{mode: "user", line: "enable"}},
			secrets:       []string{"sec1"},
		},
		{
			name:          "enable_split_CR_then_LF_password",
			chunks:        []string{"enable\r", "\nsec1\r\n"},
			wantEchoOn:    "r1>enable\r\nPassword: \r\nr1#",
			wantEchoOff:   "r1>\r\nPassword: \r\nr1#",
			wantFinalMode: "priv",
			wantCmds:      []wantCmd{{mode: "user", line: "enable"}},
			secrets:       []string{"sec1"},
		},
		{
			name:          "double_CRLF_keeps_empty_line",
			chunks:        []string{"show\r\n\r\n"},
			wantEchoOn:    "r1>show\r\nok\r\nr1>\r\nr1>",
			wantEchoOff:   "r1>\r\nok\r\nr1>\r\nr1>",
			wantFinalMode: "user",
			wantCmds:      []wantCmd{{mode: "user", line: "show"}},
		},
		{
			name:          "CR_then_CRLF_keeps_empty_line",
			chunks:        []string{"show\r\r\n"},
			wantEchoOn:    "r1>show\r\nok\r\nr1>\r\nr1>",
			wantEchoOff:   "r1>\r\nok\r\nr1>\r\nr1>",
			wantFinalMode: "user",
			wantCmds:      []wantCmd{{mode: "user", line: "show"}},
		},
		{
			name:          "chunked_command_and_password_mid_read_echo_hidden",
			chunks:        []string{"en", "able\r", "\nsec", "1\r", "\nshow\r\n"},
			wantEchoOn:    "r1>enable\r\nPassword: \r\nr1#show\r\nok\r\nr1#",
			wantEchoOff:   "r1>\r\nPassword: \r\nr1#\r\nok\r\nr1#",
			wantFinalMode: "priv",
			wantCmds: []wantCmd{
				{mode: "user", line: "enable"},
				{mode: "priv", line: "show"},
			},
			secrets: []string{"sec1", "sec"},
		},
		{
			name:          "chunked_wrong_password_hidden_and_recovers",
			chunks:        []string{"enable\r", "\nwro", "ng\r\nshow\r\n"},
			wantEchoOn:    "r1>enable\r\nPassword: \r\n% Bad secrets\r\nr1>show\r\nok\r\nr1>",
			wantEchoOff:   "r1>\r\nPassword: \r\n% Bad secrets\r\nr1>\r\nok\r\nr1>",
			wantFinalMode: "user",
			wantCmds: []wantCmd{
				{mode: "user", line: "enable"},
				{mode: "user", line: "show"},
			},
			secrets: []string{"wrong", "wro"},
		},
	}

	runs := 0
	for _, echoOn := range []bool{true, false} {
		for _, tc := range cases {
			runs++
			name := fmt.Sprintf("echo=%v/%s", echoOn, tc.name)
			t.Run(name, func(t *testing.T) {
				srv, se, conn, ch := newFormalSession(t, modes, outputs, tc.chunks...)
				srv.SetEcho(echoOn)

				se.runShell()

				wantOut := tc.wantEchoOn
				if !echoOn {
					wantOut = tc.wantEchoOff
				}
				gotOut := ch.out.String()
				if gotOut != wantOut {
					t.Fatalf("output = %q, want %q", gotOut, wantOut)
				}

				for _, secret := range tc.secrets {
					if strings.Contains(gotOut, secret) {
						t.Fatalf("password fragment %q leaked into output %q", secret, gotOut)
					}
				}

				if se.mode == nil || se.mode.Name != tc.wantFinalMode {
					t.Fatalf("final mode = %v, want %q", se.mode, tc.wantFinalMode)
				}
				if se.pending != nil {
					t.Fatalf("final pending = %q, want nil", se.pending.Name)
				}
				if conn.closes != 0 {
					t.Fatalf("conn.closes = %d, want 0", conn.closes)
				}
				if !slices.Equal(ch.exitStatuses, []uint32{0}) {
					t.Fatalf("exit-status requests = %v, want [0]", ch.exitStatuses)
				}

				cmds := srv.Commands()
				if len(cmds) != len(tc.wantCmds) {
					t.Fatalf("recorded %d commands (%+v), want %d (%+v)", len(cmds), cmds, len(tc.wantCmds), tc.wantCmds)
				}
				for i, want := range tc.wantCmds {
					got := cmds[i]
					if got.Seq != i+1 || got.SessionID != 1 || got.User != "alice" || got.Mode != want.mode || got.Line != want.line || got.Exec {
						t.Fatalf("cmd[%d] = %+v, want seq=%d mode=%q line=%q", i, got, i+1, want.mode, want.line)
					}
				}
			})
		}
	}

	t.Logf("matrix complete: cases=%d echo_modes=2 total_runs=%d", len(cases), runs)
}
