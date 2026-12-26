package smtptest

import (
	"crypto/tls"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Stage identifies the protocol point at which an [Exchange] is offered to the
// hook set by [Server.SetOnExchange].
type Stage uint8

const (
	// StageGreeting is the 220 service-ready greeting sent when a connection
	// opens (after the TLS handshake for implicit TLS).
	StageGreeting Stage = iota + 1
	// StageCommand is the reply to one complete command line.
	StageCommand
	// StageAuth is the reply to one AUTH continuation response line.
	StageAuth
	// StageDataEnd is the final reply after the DATA terminator or a BDAT LAST
	// chunk.
	StageDataEnd
)

// String returns the human-readable name of s.
func (s Stage) String() string {
	switch s {
	case StageGreeting:
		return "Greeting"
	case StageCommand:
		return "Command"
	case StageAuth:
		return "Auth"
	case StageDataEnd:
		return "DataEnd"
	}
	return "Stage(" + strconv.Itoa(int(s)) + ")"
}

// Reply is a structured SMTP reply. The server renders Lines as a single-line
// or multi-line reply (RFC 5321 §4.2.1) sharing Code. An empty Lines renders
// one line of generic text for Code.
type Reply struct {
	Code  int
	Lines []string
}

func (r Reply) validate() error {
	if r.Code < 200 || r.Code > 599 {
		return fmt.Errorf("smtptest: invalid reply code %d (want 200-599)", r.Code)
	}
	for _, l := range r.Lines {
		if strings.ContainsAny(l, "\r\n") {
			return fmt.Errorf("smtptest: reply line %q contains CR or LF; use SendRaw for malformed framing", l)
		}
	}
	return nil
}

func (r Reply) render() []byte {
	lines := r.Lines
	if len(lines) == 0 {
		lines = []string{genericText(r.Code)}
	}
	var b []byte
	for i, l := range lines {
		b = strconv.AppendInt(b, int64(r.Code), 10)
		if i < len(lines)-1 {
			b = append(b, '-')
		} else {
			b = append(b, ' ')
		}
		b = append(b, l...)
		b = append(b, '\r', '\n')
	}
	return b
}

func genericText(code int) string {
	switch code / 100 {
	case 2:
		return "OK"
	case 3:
		return "Continue"
	case 4:
		return "Temporary failure"
	}
	return "Permanent failure"
}

type exchangeAction uint8

const (
	actReply exchangeAction = iota
	actDisconnect
	actRaw
)

// Exchange describes one pending server reply passed to the hook set by
// [Server.SetOnExchange]. Reply holds the reply the server would send; the
// hook may replace it or choose a wire fault.
//
// Session fields (Helo, AuthUser, TLS, From, To) describe the state before
// the command takes effect. AUTH payloads are redacted from Line and Arg.
//
// Hooks run synchronously on the connection's goroutine and concurrently
// across connections. Do not block, do not call [Server.Close] or t.Fatal, and
// do not retain [*Exchange] after the hook returns.
type Exchange struct {
	Seq        int    // 1-based server-wide exchange sequence
	ConnID     int    // 1-based connection sequence
	Stage      Stage  // protocol point of this reply
	Verb       string // upper-cased command verb; "AUTH" for StageAuth; "BDAT" or "" for StageDataEnd
	Arg        string // command argument text after the verb
	Line       string // command line without CRLF
	RemoteAddr string // client address

	Helo     string               // accepted EHLO/HELO argument
	AuthUser string               // authenticated user, if any
	TLS      *tls.ConnectionState // TLS connection state; nil on plaintext
	From     string               // reverse-path of the open transaction
	To       []string             // recipients accepted so far

	Data []byte // StageDataEnd only: message content (dot-unstuffed for DATA, raw octets for BDAT)

	// Reply is the structured reply to send. A 4xx or 5xx code vetoes the
	// pending state change, and a 421 reply closes the connection after it is
	// sent. A positive code outside the codes the command expects is sent and
	// then the connection is closed. The same applies to every positive code
	// when the server itself would have rejected the command, because it has no
	// state change to apply: answering 250 to an unsupported RCPT parameter or
	// to an unknown verb therefore ends the session.
	//
	// Any greeting other than 220, including 554, also closes the connection at
	// once. The server does not wait for QUIT as RFC 5321 §3.1 describes.
	Reply Reply

	// Delay postpones the reply (and any fault) for this exchange.
	// [Server.Close] interrupts the delay.
	Delay time.Duration

	action exchangeAction
	raw    []byte
}

// Respond replaces Reply with code and lines. With no lines the server sends
// generic text for code. The last call among Respond, [Exchange.Disconnect],
// and [Exchange.SendRaw] wins.
func (e *Exchange) Respond(code int, lines ...string) {
	e.action = actReply
	e.Reply = Reply{Code: code, Lines: append([]string(nil), lines...)}
}

// Disconnect closes the connection without replying. The last call among
// [Exchange.Respond], Disconnect, and [Exchange.SendRaw] wins.
func (e *Exchange) Disconnect() {
	e.action = actDisconnect
}

// SendRaw writes a copy of b verbatim instead of Reply and then closes the
// connection. The last call among [Exchange.Respond], [Exchange.Disconnect],
// and SendRaw wins.
func (e *Exchange) SendRaw(b []byte) {
	e.action = actRaw
	e.raw = append([]byte(nil), b...)
}
