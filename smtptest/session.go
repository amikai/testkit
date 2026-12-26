package smtptest

import (
	"bufio"
	"bytes"
	"context"
	"crypto/fips140"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/amikai/testkit/internal/tlstest"
)

type phase uint8

const (
	phaseInit phase = iota
	phaseReady
	phaseMail
	phaseRcpt
)

type session struct {
	srv    *Server
	id     int
	ctx    context.Context
	raw    net.Conn
	br     *bufio.Reader
	bw     *bufio.Writer
	remote string
	tls    *tls.Conn

	phase       phase
	helo        string
	esmtp       bool
	authUser    string
	authOffered bool
	// quarantine names the event, a rejected AUTH or DATA, a malformed BDAT,
	// or an over-long line, after which client lines are logged by length
	// only. A client that misses the rejection keeps sending credentials or
	// message content, which can parse as commands.
	quarantine string

	from       string
	mailParams []string
	smtputf8   bool
	to         []string
	inBDAT     bool
	bdatFailed bool
	bdatTooBig bool
	bdatData   []byte
	bdatSize   int64
}

type step struct {
	valid  bool
	reply  Reply
	expect []int
	apply  func()
	then   func() (open bool)
}

type tlsGate uint8

const (
	// gateBeforeDispatch rejects the command with 530 before its handler runs
	// while the server requires TLS and the connection is plaintext.
	gateBeforeDispatch tlsGate = iota
	// gateExempt runs regardless of TLS: the commands RFC 3207 §4 permits
	// before STARTTLS, plus HELO and RSET.
	gateExempt
	// gateInHandler leaves the check to the handler, so its own sequencing
	// replies take precedence over the 530.
	gateInHandler
)

type command struct {
	handler func(*session, string) step
	gate    tlsGate
}

var commands = map[string]command{
	"EHLO":     {(*session).cmdEHLO, gateExempt},
	"HELO":     {(*session).cmdHELO, gateExempt},
	"MAIL":     {(*session).cmdMAIL, gateBeforeDispatch},
	"RCPT":     {(*session).cmdRCPT, gateBeforeDispatch},
	"DATA":     {(*session).cmdDATA, gateBeforeDispatch},
	"BDAT":     {nil, gateInHandler},
	"RSET":     {(*session).cmdRSET, gateExempt},
	"NOOP":     {(*session).cmdNOOP, gateExempt},
	"QUIT":     {(*session).cmdQUIT, gateExempt},
	"VRFY":     {(*session).cmdVRFY, gateBeforeDispatch},
	"HELP":     {(*session).cmdHELP, gateBeforeDispatch},
	"STARTTLS": {(*session).cmdSTARTTLS, gateExempt},
	"AUTH":     {(*session).cmdAUTH, gateInHandler},
}

var unimplemented = map[string]bool{
	"EXPN": true, "TURN": true, "ETRN": true,
	"SEND": true, "SOML": true, "SAML": true,
}

var (
	expect220  = []int{220}
	expect221  = []int{221}
	expect235  = []int{235}
	expect250  = []int{250}
	expect334  = []int{334}
	expect354  = []int{354}
	expectRcpt = []int{250, 251}
	expectVrfy = []int{250, 251, 252}
	expectHelp = []int{211, 214}
)

func newSession(ctx context.Context, srv *Server, raw net.Conn, id int) *session {
	return &session{
		srv:    srv,
		id:     id,
		ctx:    ctx,
		raw:    raw,
		br:     bufio.NewReader(raw),
		bw:     bufio.NewWriter(raw),
		remote: formatRemoteAddr(raw.RemoteAddr()),
	}
}

func reply(code int, text string) Reply { return Reply{Code: code, Lines: []string{text}} }

func reject(code int, text string) step { return step{reply: reply(code, text)} }

func (c *session) serve() {
	defer c.note("[connection closed]")
	if c.srv.implicitTLS && !c.handshake() {
		return
	}
	greeting := step{
		valid:  true,
		reply:  reply(220, c.srv.hostname+" ESMTP smtptest ready"),
		expect: expect220,
	}
	if !c.finish(c.exchange(StageGreeting, "", "", ""), greeting, "") {
		return
	}
	for {
		line, n, err := readLine(c.br, maxReadLine)
		switch {
		case errors.Is(err, errLineTooLong):
			if !c.rejectOverlong(n, "5.5.2 Line too long") {
				return
			}
			continue
		case errors.Is(err, errBareNewline):
			c.note("C: [bare CR or LF]")
			c.srv.logInfo("closing connection %d from %s: bare CR or LF in command", c.id, c.remote)
			c.write(reply(500, "5.5.2 Bare CR or LF not allowed"))
			c.closeNotify()
			return
		case err != nil:
			return
		}
		if !c.command(string(line)) {
			return
		}
	}
}

func (c *session) command(line string) (open bool) {
	verbText, arg := splitCommand(line)
	verb := strings.ToUpper(verbText)
	if len(line)+2 > commandLimit(verb, arg) {
		return c.rejectOverlong(len(line)+2, "5.5.2 Line too long")
	}

	quarantine := quarantineReason(line)
	c.noteCommand(verb, arg, line)
	if verb == "BDAT" {
		return c.handleBDAT(arg, line, quarantine)
	}
	st := c.dispatch(verb, arg)
	if verb == "STARTTLS" && st.valid && c.br.Buffered() > 0 {
		// CVE-2011-0411: plaintext pipelined behind STARTTLS would otherwise
		// be executed as if it arrived over TLS.
		c.srv.logInfo("closing connection %d from %s: pipelined data after STARTTLS", c.id, c.remote)
		c.write(reply(554, "5.5.1 Pipelined data after STARTTLS"))
		return false
	}

	if fields := authFields(arg); verb == "AUTH" && len(fields) > 1 {
		arg = fields[0] + " <redacted>"
		line = verbText + " " + arg
	}
	return c.finish(c.exchange(StageCommand, verb, arg, line), st, quarantine)
}

// quarantineReason names the transcript quarantine that a rejection of the
// raw command line starts. It matches a prefix after leading whitespace,
// not the parsed verb: " DATA", "DATA\t", and " BDAT" are unknown verbs, yet a
// client that meant DATA, BDAT, or AUTH still sends its body or credentials
// next.
func quarantineReason(line string) string {
	trimmed := strings.TrimLeftFunc(line, unicode.IsSpace)
	switch {
	case len(trimmed) >= 4 && strings.EqualFold(trimmed[:4], "AUTH"):
		return "rejected AUTH"
	case len(trimmed) >= 4 && strings.EqualFold(trimmed[:4], "DATA"):
		return "rejected DATA"
	case len(trimmed) >= 4 && strings.EqualFold(trimmed[:4], "BDAT"):
		return "rejected BDAT"
	}
	return ""
}

// splitCommand ends the verb at the first space. AUTH alone also ends at
// any whitespace, because cmdAUTH and redaction tokenize its argument with
// authFields, and a separator they accept must not hide a payload inside the
// verb.
func splitCommand(line string) (verbText, arg string) {
	if len(line) > 4 && strings.EqualFold(line[:4], "AUTH") {
		if r, _ := utf8.DecodeRuneInString(line[4:]); unicode.IsSpace(r) {
			return line[:4], strings.TrimFunc(line[4:], unicode.IsSpace)
		}
	}
	verbText, arg, _ = strings.Cut(line, " ")
	return verbText, strings.Trim(arg, " ")
}

func (c *session) dispatch(verb, arg string) step {
	cmd, known := commands[verb]
	switch {
	case !known && unimplemented[verb]:
		return reject(502, "5.5.1 Command not implemented")
	case !known:
		return reject(500, "5.5.2 Command not recognized")
	case cmd.gate == gateBeforeDispatch && c.tls == nil && c.srv.tlsRequired():
		return reject(530, "5.7.0 Must issue a STARTTLS command first")
	}
	return cmd.handler(c, arg)
}

// commandLimit grants the MAIL parameter allowances only for parameter tokens
// after the path, so text inside a quoted local part earns nothing and a
// malformed path gets none.
func commandLimit(verb, arg string) int {
	limit := maxCommandLine
	if verb != "MAIL" {
		return limit
	}
	_, params, ok := parsePath(arg, "FROM:")
	if !ok {
		return limit
	}
	var size, auth, utf8Param bool
	for _, p := range params {
		size = size || hasPrefixFold(p, "SIZE=")
		auth = auth || hasPrefixFold(p, "AUTH=")
		utf8Param = utf8Param || strings.EqualFold(p, "SMTPUTF8")
	}
	if size {
		limit += sizeParamAllowance
	}
	if auth {
		limit += authParamAllowance
	}
	if utf8Param {
		limit += smtputf8ParamAllowance
	}
	return limit
}

func hasPrefixFold(s, prefix string) bool {
	return len(s) >= len(prefix) && strings.EqualFold(s[:len(prefix)], prefix)
}

func (c *session) exchange(stage Stage, verb, arg, line string) *Exchange {
	return &Exchange{
		ConnID:     c.id,
		Stage:      stage,
		Verb:       verb,
		Arg:        arg,
		Line:       line,
		RemoteAddr: c.remote,
		Helo:       c.helo,
		AuthUser:   c.authUser,
		From:       c.from,
		To:         c.to,
	}
}

// rejectOverlong quarantines the session, because the discarded line may
// have been an AUTH or DATA command whose payload follows.
func (c *session) rejectOverlong(n int, text string) (open bool) {
	c.notef("C: [line too long, %d bytes]", n)
	open = c.write(reply(500, text))
	c.quarantine = "over-long line"
	return open
}

// finish replies to ex. quarantine is the reason a rejection starts the
// transcript quarantine, classified by the caller before the hook can
// rewrite ex.
func (c *session) finish(ex *Exchange, st step, quarantine string) (open bool) {
	seq, hook := c.srv.nextExchange()
	ex.Seq = seq
	ex.Reply = st.reply
	if hook != nil {
		// Snapshot only for a hook: copying per RCPT or re-parsing peer
		// certificates on every command is unnecessary without a hook.
		if c.tls != nil {
			st := c.tls.ConnectionState()
			ex.TLS = tlstest.CloneConnectionState(&st)
		}
		ex.To = cloneStrings(ex.To)
		ex.Data = append([]byte(nil), ex.Data...)
		if !c.srv.invokeHook(hook, ex) {
			return false
		}
	}
	if !sleepContext(c.ctx, ex.Delay) {
		return false
	}
	switch ex.action {
	case actDisconnect:
		c.note("[hook disconnect]")
		return false
	case actRaw:
		_, _ = c.bw.Write(ex.raw)
		_ = c.bw.Flush()
		c.notef("S: [raw %d bytes]", len(ex.raw))
		return false
	}
	if err := ex.Reply.validate(); err != nil {
		c.srv.reportError("%v", err)
		return false
	}

	code := ex.Reply.Code
	accepted := st.valid && slices.Contains(st.expect, code)
	if accepted && st.apply != nil {
		st.apply()
	}
	if !c.write(ex.Reply) {
		return false
	}
	if !accepted && quarantine != "" {
		c.quarantine = quarantine
	}
	switch {
	case accepted:
		return st.then == nil || st.then()
	case code == 421, code < 400, ex.Stage == StageGreeting:
		c.closeNotify()
		return false
	}
	return true
}

func (c *session) write(r Reply) (open bool) {
	b := r.render()
	_, err := c.bw.Write(b)
	if err == nil {
		err = c.bw.Flush()
	}
	switch {
	case c.srv.transcripts == nil:
		return err == nil
	case c.quarantine != "":
		// Reply text can echo client input, such as the EHLO domain.
		c.notef("S: %d [text redacted]", r.Code)
	default:
		for line := range strings.SplitSeq(strings.TrimSuffix(string(b), "\r\n"), "\r\n") {
			c.note("S: " + escapeNonPrintable(line))
		}
	}
	if err != nil {
		c.notef("[write failed: %v]", err)
	}
	return err == nil
}

func (c *session) note(entry string) {
	c.srv.transcripts.add(c.id, entry)
}

func (c *session) notef(format string, args ...any) {
	if c.srv.transcripts != nil {
		c.note(fmt.Sprintf(format, args...))
	}
}

func (c *session) noteCommand(verb, arg, line string) {
	if c.srv.transcripts == nil {
		return
	}
	_, known := commands[verb]
	switch {
	case c.quarantine != "":
		c.notef("C: [%d bytes, redacted after %s]", len(line), c.quarantine)
	case verb == "AUTH":
		c.note("C: " + authEntry(arg))
	case !known:
		c.notef("C: [unrecognized command, %d bytes]", len(line))
	case verb == "MAIL":
		c.note("C: " + escapeNonPrintable(maskAuthValues(line)))
	default:
		c.note("C: " + escapeNonPrintable(line))
	}
}

func (c *session) handshake() (ok bool) {
	conn := tls.Server(c.raw, c.srv.tlsConfig)
	if err := conn.HandshakeContext(c.ctx); err != nil {
		c.notef("[TLS handshake failed: %v]", err)
		if c.ctx.Err() == nil {
			c.srv.logInfo("TLS handshake failed on connection %d from %s: %v", c.id, c.remote, err)
		}
		return false
	}
	c.notef("[TLS handshake complete: %s]", tls.VersionName(conn.ConnectionState().Version))
	c.tls = conn
	c.br = bufio.NewReader(conn)
	c.bw = bufio.NewWriter(conn)
	return true
}

func (c *session) greet(helo string, esmtp, authOffered bool) {
	c.phase = phaseReady
	c.helo = helo
	c.esmtp = esmtp
	c.authOffered = authOffered
	c.resetTransaction()
}

func (c *session) resetTransaction() {
	c.from, c.mailParams, c.smtputf8, c.to = "", nil, false, nil
	c.inBDAT, c.bdatFailed, c.bdatTooBig, c.bdatData, c.bdatSize = false, false, false, nil, 0
	if c.phase > phaseReady {
		c.phase = phaseReady
	}
}

func (c *session) cmdEHLO(arg string) step {
	if !printableToken(arg) {
		return reject(501, "5.5.4 Syntax: EHLO domain")
	}
	offer := c.srv.authEligible(c.tls != nil)
	lines := []string{
		c.srv.hostname + " greets " + arg,
		"PIPELINING",
		"SIZE " + strconv.FormatInt(c.srv.maxSize, 10),
		"8BITMIME",
		"SMTPUTF8",
		"CHUNKING",
	}
	if c.srv.tlsConfig != nil && !c.srv.implicitTLS && c.tls == nil {
		lines = append(lines, "STARTTLS")
	}
	if offer {
		lines = append(lines, "AUTH "+strings.Join(offeredMechanisms(fips140.Enforced()), " "))
	}
	return step{
		valid:  true,
		reply:  Reply{Code: 250, Lines: lines},
		expect: expect250,
		apply:  func() { c.greet(arg, true, offer) },
	}
}

func (c *session) cmdHELO(arg string) step {
	if !printableToken(arg) {
		return reject(501, "5.5.4 Syntax: HELO domain")
	}
	return step{
		valid:  true,
		reply:  reply(250, c.srv.hostname),
		expect: expect250,
		apply:  func() { c.greet(arg, false, false) },
	}
}

func (c *session) cmdMAIL(arg string) step {
	switch c.phase {
	case phaseInit:
		return reject(503, "5.5.1 Send HELO/EHLO first")
	case phaseMail, phaseRcpt:
		return reject(503, "5.5.1 Nested MAIL command")
	}
	if c.authUser == "" && c.srv.authRequired() {
		return reject(530, "5.7.0 Authentication required")
	}
	from, params, ok := parsePath(arg, "FROM:")
	if !ok {
		return reject(501, "5.5.4 Syntax: MAIL FROM:<address>")
	}
	var fromNonASCII bool
	if from != "" {
		validAddr, nonASCII := looksLikeUTF8Mailbox(from)
		if !validAddr {
			return reject(501, "5.1.7 Bad sender address syntax")
		}
		fromNonASCII = nonASCII
	}
	if len(params) > 0 && !c.esmtp {
		return reject(555, "5.5.4 MAIL parameters require EHLO")
	}
	r, smtputf8, ok := c.checkMailParams(params)
	if !ok {
		return step{reply: r}
	}
	if fromNonASCII && !smtputf8 {
		return reject(553, "5.6.7 Non-ASCII sender address requires SMTPUTF8")
	}
	return step{
		valid:  true,
		reply:  reply(250, "2.1.0 OK"),
		expect: expect250,
		apply: func() {
			c.from, c.mailParams, c.smtputf8 = from, params, smtputf8
			c.phase = phaseMail
		},
	}
}

func (c *session) checkMailParams(params []string) (Reply, bool, bool) {
	seen := make(map[string]bool, len(params))
	var smtputf8 bool
	for _, p := range params {
		key, val, hasVal := strings.Cut(p, "=")
		key = strings.ToUpper(key)
		if seen[key] {
			return reply(501, "5.5.4 Duplicate MAIL parameter "+key), false, false
		}
		seen[key] = true
		switch key {
		case "SIZE":
			if !hasVal || len(val) > 20 || !allDigits(val) {
				return reply(501, "5.5.4 Syntax: SIZE=<octets>"), false, false
			}
			if n, err := strconv.ParseUint(val, 10, 64); err != nil || n > uint64(c.srv.maxSize) {
				return reply(552, "5.3.4 Message size exceeds fixed limit"), false, false
			}
		case "BODY":
			v := strings.ToUpper(val)
			if !hasVal || (v != "7BIT" && v != "8BITMIME") {
				return reply(501, "5.5.4 Syntax: BODY=7BIT|8BITMIME"), false, false
			}
		case "AUTH":
			if !c.authOffered {
				return reply(555, "5.5.4 AUTH parameter not supported"), false, false
			}
			if !hasVal || (val != "<>" && (val == "" || !validXtext(val))) {
				return reply(501, "5.5.4 Syntax: AUTH=<xtext>"), false, false
			}
		case "SMTPUTF8":
			if hasVal {
				return reply(501, "5.5.4 Syntax: SMTPUTF8 takes no value"), false, false
			}
			smtputf8 = true
		default:
			return reply(555, "5.5.4 Unsupported MAIL parameter "+key), false, false
		}
	}
	return Reply{}, smtputf8, true
}

func (c *session) cmdRCPT(arg string) step {
	if c.phase != phaseMail && c.phase != phaseRcpt {
		return reject(503, "5.5.1 Need MAIL command")
	}
	if c.inBDAT {
		return reject(503, "5.5.1 RCPT not permitted after BDAT")
	}
	to, params, ok := parsePath(arg, "TO:")
	if !ok {
		return reject(501, "5.5.4 Syntax: RCPT TO:<address>")
	}
	if len(params) > 0 {
		return reject(555, "5.5.4 RCPT parameters not supported")
	}
	if !strings.EqualFold(to, "postmaster") {
		validAddr, nonASCII := looksLikeUTF8Mailbox(to)
		if !validAddr {
			return reject(501, "5.1.3 Bad recipient address syntax")
		}
		if nonASCII && !c.smtputf8 {
			return reject(553, "5.6.7 Non-ASCII recipient address requires SMTPUTF8")
		}
	}
	if len(c.to) >= maxRecipients {
		return reject(452, "4.5.3 Too many recipients")
	}
	return step{
		valid:  true,
		reply:  reply(250, "2.1.5 OK"),
		expect: expectRcpt,
		apply: func() {
			c.to = append(c.to, to)
			c.phase = phaseRcpt
		},
	}
}

func (c *session) cmdDATA(arg string) step {
	if arg != "" {
		return reject(501, "5.5.4 Syntax: DATA")
	}
	if c.inBDAT {
		return reject(503, "5.5.1 Cannot mix DATA and BDAT")
	}
	switch c.phase {
	case phaseInit, phaseReady:
		return reject(503, "5.5.1 Need MAIL command")
	case phaseMail:
		return reject(503, "5.5.1 Need RCPT command")
	}
	return step{
		valid:  true,
		reply:  reply(354, "Start mail input; end with <CRLF>.<CRLF>"),
		expect: expect354,
		then:   c.receiveData,
	}
}

func (c *session) handleBDAT(arg, line, quarantine string) bool {
	chunkSize, last, ok := parseBDATArg(arg)
	if !ok {
		st := reject(501, "5.5.4 Syntax: BDAT <chunk-size> [LAST]")
		if c.tls == nil && c.srv.tlsRequired() {
			st = reject(530, "5.7.0 Must issue a STARTTLS command first")
		}
		return c.finish(c.exchange(StageCommand, "BDAT", arg, line), st, quarantine)
	}

	var preErr step
	hasPreErr := true
	switch {
	case c.tls == nil && c.srv.tlsRequired():
		preErr = reject(530, "5.7.0 Must issue a STARTTLS command first")
	case c.phase == phaseInit:
		preErr = reject(503, "5.5.1 Need MAIL command")
	case !c.esmtp:
		preErr = reject(503, "5.5.1 BDAT requires EHLO")
	case c.phase == phaseReady:
		preErr = reject(503, "5.5.1 Need MAIL command")
	case c.phase == phaseMail:
		preErr = reject(503, "5.5.1 Need RCPT command")
	default:
		hasPreErr = false
	}

	tooBig := !hasPreErr && !c.bdatFailed && (c.bdatTooBig || chunkSize > c.srv.maxSize-c.bdatSize)
	willBuffer := !hasPreErr && !c.bdatFailed && !tooBig

	var chunk []byte
	if willBuffer {
		var buf bytes.Buffer
		if chunkSize > 0 {
			buf.Grow(int(min(chunkSize, 64<<10)))
			n, err := io.CopyN(&buf, c.br, chunkSize)
			if err != nil {
				c.notef("C: [bdat chunk aborted: %d of %d bytes]", n, chunkSize)
				return false
			}
		}
		chunk = buf.Bytes()
	} else if chunkSize > 0 {
		n, err := io.CopyN(io.Discard, c.br, chunkSize)
		if err != nil {
			c.notef("C: [bdat chunk aborted: %d of %d bytes]", n, chunkSize)
			return false
		}
	}
	c.notef("C: [bdat chunk: %d bytes]", chunkSize)

	if hasPreErr {
		return c.finish(c.exchange(StageCommand, "BDAT", arg, line), preErr, "")
	}

	if !last {
		if c.bdatFailed {
			return c.finish(c.exchange(StageCommand, "BDAT", arg, line), reject(503, "5.5.1 Previous BDAT command failed"), "")
		}
		if tooBig {
			c.inBDAT = true
			c.bdatTooBig = true
			c.bdatData = nil
			return c.finish(c.exchange(StageCommand, "BDAT", arg, line), reject(552, "5.3.4 Message size exceeds fixed limit"), "")
		}
		applied := false
		st := step{
			valid:  true,
			reply:  reply(250, fmt.Sprintf("2.0.0 %d octets received", chunkSize)),
			expect: expect250,
			apply: func() {
				applied = true
				c.inBDAT = true
				c.bdatData = append(c.bdatData, chunk...)
				c.bdatSize += chunkSize
			},
		}
		open := c.finish(c.exchange(StageCommand, "BDAT", arg, line), st, "")
		if !applied {
			c.inBDAT = true
			c.bdatFailed = true
			c.bdatData = nil
			c.bdatSize = 0
		}
		return open
	}

	ex := c.exchange(StageDataEnd, "BDAT", arg, line)
	var st step
	switch {
	case c.bdatFailed:
		st = reject(503, "5.5.1 Previous BDAT command failed")
	case tooBig:
		st = reject(552, "5.3.4 Message size exceeds fixed limit")
	default:
		var data []byte
		if len(c.bdatData) == 0 {
			data = chunk
		} else {
			data = append(c.bdatData, chunk...)
		}
		c.bdatData = nil
		ex.Data = data
		st = step{
			valid:  true,
			reply:  reply(250, "2.0.0 Ok: queued"),
			expect: expect250,
			apply:  func() { c.srv.record(c.message(data)) },
		}
	}
	open := c.finish(ex, st, "")
	c.resetTransaction()
	return open
}

func (c *session) receiveData() bool {
	var data []byte
	var lineTooLong, tooBig bool
	var lines, size int
	for {
		line, n, err := readLine(c.br, maxTextLine+1)
		switch {
		case errors.Is(err, errLineTooLong):
			lines, size = lines+1, size+n
			lineTooLong = true
			continue
		case errors.Is(err, errBareNewline):
			c.notef("C: [message data: %d lines, %d bytes, then a bare CR or LF]", lines, size+n)
			c.srv.logInfo("closing connection %d from %s: bare CR or LF in message", c.id, c.remote)
			c.write(reply(554, "5.6.0 Bare CR or LF in message"))
			c.closeNotify()
			return false
		case err != nil:
			c.notef("C: [message data aborted: %d lines, %d bytes]", lines, size+n)
			return false
		}
		if len(line) == 1 && line[0] == '.' {
			break
		}
		lines, size = lines+1, size+n
		if len(line) > 0 && line[0] == '.' {
			line = line[1:]
		}
		if len(line)+2 > maxTextLine {
			lineTooLong = true
			continue
		}
		if tooBig || int64(len(data)+len(line)+2) > c.srv.maxSize {
			tooBig = true
			continue
		}
		data = append(data, line...)
		data = append(data, '\r', '\n')
	}

	st := step{
		valid:  true,
		reply:  reply(250, "2.0.0 Ok: queued"),
		expect: expect250,
		apply:  func() { c.srv.record(c.message(data)) },
	}
	switch {
	case lineTooLong:
		st = reject(554, "5.6.0 Message line too long")
	case tooBig:
		st = reject(552, "5.3.4 Message size exceeds fixed limit")
	}
	c.notef("C: [message data: %d lines, %d bytes]", lines, size)
	ex := c.exchange(StageDataEnd, "", "", "")
	ex.Data = data
	open := c.finish(ex, st, "")
	if lineTooLong {
		// Discarded line content may have been a command or credential.
		c.quarantine = "over-long line"
	}
	c.resetTransaction()
	return open
}

func (c *session) message(data []byte) Message {
	m := Message{
		ConnID:     c.id,
		ReceivedAt: time.Now().UTC(),
		RemoteAddr: c.remote,
		Helo:       c.helo,
		ESMTP:      c.esmtp,
		AuthUser:   c.authUser,
		From:       c.from,
		MailParams: cloneStrings(c.mailParams),
		To:         cloneStrings(c.to),
		Data:       data,
	}
	if c.tls != nil {
		st := c.tls.ConnectionState()
		m.TLS = tlstest.CloneConnectionState(&st)
	}
	return m
}

func (c *session) cmdRSET(arg string) step {
	if arg != "" {
		return reject(501, "5.5.4 Syntax: RSET")
	}
	return step{valid: true, reply: reply(250, "2.0.0 OK"), expect: expect250, apply: c.resetTransaction}
}

func (c *session) cmdNOOP(string) step {
	return step{valid: true, reply: reply(250, "2.0.0 OK"), expect: expect250}
}

func (c *session) cmdVRFY(arg string) step {
	if arg == "" {
		return reject(501, "5.5.4 Syntax: VRFY address")
	}
	return step{valid: true, reply: reply(252, "2.5.0 Cannot VRFY user, but will accept message"), expect: expectVrfy}
}

func (c *session) cmdHELP(string) step {
	return step{valid: true, reply: reply(214, "2.0.0 See RFC 5321"), expect: expectHelp}
}

func (c *session) cmdQUIT(string) step {
	return step{
		valid:  true,
		reply:  reply(221, "2.0.0 Bye"),
		expect: expect221,
		then:   c.closeTLS,
	}
}

// closeNotify marks a server-side close as orderly on a TLS connection
// (RFC 8446 §6.1). Hook faults skip it, so they look like a truncation.
func (c *session) closeNotify() {
	if c.tls != nil {
		_ = c.tls.CloseWrite()
	}
}

// closeTLS sends close_notify and, when the transport supports read deadlines,
// drains until the client's close_notify (up to tlsQuitLinger) so clients such
// as net/smtp.Client.Quit can write their own close_notify before the server
// closes the underlying connection.
func (c *session) closeTLS() (open bool) {
	if c.tls == nil {
		return false
	}
	c.closeNotify()
	if err := c.raw.SetReadDeadline(time.Now().Add(tlsQuitLinger)); err == nil {
		_, _ = io.Copy(io.Discard, c.br)
	}
	return false
}

func (c *session) cmdSTARTTLS(arg string) step {
	switch {
	case arg != "":
		return reject(501, "5.5.4 Syntax: STARTTLS")
	case c.srv.tlsConfig == nil || c.srv.implicitTLS:
		return reject(502, "5.5.1 STARTTLS not available")
	case c.tls != nil:
		return reject(503, "5.5.1 TLS already active")
	case c.phase == phaseMail || c.phase == phaseRcpt:
		return reject(503, "5.5.1 STARTTLS not permitted during a mail transaction")
	}
	return step{
		valid:  true,
		reply:  reply(220, "2.0.0 Ready to start TLS"),
		expect: expect220,
		then:   c.upgrade,
	}
}

// upgrade runs the STARTTLS handshake and discards all session knowledge
// gained over plaintext (RFC 3207 §4.2). No new greeting is sent.
func (c *session) upgrade() bool {
	if !c.handshake() {
		return false
	}
	c.phase = phaseInit
	c.helo, c.esmtp = "", false
	c.authUser, c.authOffered = "", false
	c.resetTransaction()
	return true
}

func (c *session) cmdAUTH(arg string) step {
	switch {
	case c.authUser != "":
		return reject(503, "5.5.1 Already authenticated")
	case c.phase == phaseMail || c.phase == phaseRcpt:
		return reject(503, "5.5.1 AUTH not permitted during a mail transaction")
	case c.tls == nil && c.srv.tlsRequired():
		return reject(530, "5.7.0 Must issue a STARTTLS command first")
	case c.tls == nil && c.srv.tlsConfig != nil:
		// RFC 4954 §4: the mechanisms require an encryption layer.
		return reject(504, "5.5.4 Must issue a STARTTLS command first")
	case c.phase == phaseInit:
		return reject(503, "5.5.1 Send EHLO first")
	case !c.authOffered:
		return reject(502, "5.5.1 AUTH not available")
	}
	fields := authFields(arg)
	if len(fields) == 0 || len(fields) > 2 {
		return reject(501, "5.5.4 Syntax: AUTH mechanism [initial-response]")
	}
	mech := newMechanism(strings.ToUpper(fields[0]), c.srv.hostname, c.srv.password)
	if mech == nil {
		return reject(504, "5.5.4 Unrecognized authentication type")
	}
	hasIR := len(fields) == 2
	var ir []byte
	if hasIR && fields[1] != "=" {
		var err error
		if ir, err = base64.StdEncoding.DecodeString(fields[1]); err != nil {
			return reject(501, "5.5.2 Invalid base64 data")
		}
	}
	return c.saslStep(mech, mech.start(ir, hasIR))
}

func (c *session) saslStep(mech saslMechanism, r saslResult) step {
	switch r.status {
	case saslChallenge:
		return step{
			valid:  true,
			reply:  reply(334, base64.StdEncoding.EncodeToString(r.challenge)),
			expect: expect334,
			then:   func() bool { return c.authContinue(mech) },
		}
	case saslSuccess:
		return step{
			valid:  true,
			reply:  reply(235, "2.7.0 Authentication successful"),
			expect: expect235,
			apply:  func() { c.authUser = r.user },
		}
	case saslInvalid:
		return reject(535, "5.7.8 Authentication credentials invalid")
	}
	return reject(501, "5.5.2 Malformed authentication response")
}

func (c *session) authContinue(mech saslMechanism) bool {
	line, n, err := readLine(c.br, maxAuthLine+2)
	switch {
	case errors.Is(err, errLineTooLong):
		return c.rejectOverlong(n, "5.5.6 Authentication exchange line is too long")
	case errors.Is(err, errBareNewline):
		c.note("C: [bare CR or LF]")
		c.srv.logInfo("closing connection %d from %s: bare CR or LF in AUTH response", c.id, c.remote)
		c.write(reply(500, "5.5.2 Bare CR or LF not allowed"))
		c.closeNotify()
		return false
	case err != nil:
		return false
	}
	c.note("C: <redacted>")
	var st step
	if string(line) == "*" {
		st = reject(501, "5.0.0 Authentication canceled")
	} else if resp, err := base64.StdEncoding.DecodeString(string(line)); err != nil {
		st = reject(501, "5.5.2 Invalid base64 data")
	} else {
		st = c.saslStep(mech, mech.next(resp))
	}
	return c.finish(c.exchange(StageAuth, "AUTH", "<redacted>", "<redacted>"), st, "rejected AUTH")
}
