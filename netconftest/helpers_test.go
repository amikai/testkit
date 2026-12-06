package netconftest_test

import (
	"bufio"
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/amikai/testkit/netconftest"
)

const baseNS = "urn:ietf:params:xml:ns:netconf:base:1.0"

// client is a deliberately small NETCONF client with its own framing code, so
// the server's framer is checked against an independent implementation.
type client struct {
	t       testing.TB
	conn    *ssh.Client
	w       io.WriteCloser
	r       *bufio.Reader
	chunked bool
	nextID  int

	serverHello helloDoc
}

type helloDoc struct {
	XMLName      xml.Name
	Capabilities []string `xml:"capabilities>capability"`
	SessionID    string   `xml:"session-id"`
}

func dial(t testing.TB, srv *netconftest.Server) *client {
	t.Helper()
	return dialConfig(t, srv, srv.ClientConfig("admin", "admin"))
}

func dialConfig(t testing.TB, srv *netconftest.Server, cfg *ssh.ClientConfig) *client {
	t.Helper()
	conn, err := ssh.Dial("tcp", srv.Addr, cfg)
	if err != nil {
		t.Fatalf("ssh dial: %v", err)
	}
	return newClient(t, conn)
}

func dialConn(t testing.TB, srv *netconftest.Server, c net.Conn) *client {
	t.Helper()
	sc, chans, reqs, err := ssh.NewClientConn(c, srv.Addr, srv.ClientConfig("admin", "admin"))
	if err != nil {
		t.Fatalf("ssh handshake: %v", err)
	}
	return newClient(t, ssh.NewClient(sc, chans, reqs))
}

func newClient(t testing.TB, conn *ssh.Client) *client {
	t.Helper()
	t.Cleanup(func() { _ = conn.Close() })
	sess, err := conn.NewSession()
	if err != nil {
		t.Fatalf("ssh session: %v", err)
	}
	stdin, err := sess.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := sess.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := sess.RequestSubsystem("netconf"); err != nil {
		t.Fatalf("netconf subsystem: %v", err)
	}
	return &client{t: t, conn: conn, w: stdin, r: bufio.NewReader(stdout), nextID: 101}
}

// hello reads the server hello, sends one with caps, and switches to chunked
// framing when both sides advertise base:1.1.
func (c *client) hello(caps ...string) {
	c.t.Helper()
	raw, err := c.recvErr()
	if err != nil {
		c.t.Fatalf("read server hello: %v", err)
	}
	if err := xml.Unmarshal([]byte(raw), &c.serverHello); err != nil {
		c.t.Fatalf("parse server hello %q: %v", raw, err)
	}
	var b strings.Builder
	b.WriteString(`<hello xmlns="` + baseNS + `"><capabilities>`)
	for _, cp := range caps {
		b.WriteString("<capability>" + cp + "</capability>")
	}
	b.WriteString("</capabilities></hello>")
	c.send(b.String())
	c.chunked = slices.Contains(caps, netconftest.CapBase11) && slices.Contains(c.serverHello.Capabilities, netconftest.CapBase11)
}

func (c *client) send(msg string) {
	c.t.Helper()
	var err error
	if c.chunked {
		_, err = fmt.Fprintf(c.w, "\n#%d\n%s\n##\n", len(msg), msg)
	} else {
		_, err = io.WriteString(c.w, msg+"]]>]]>")
	}
	if err != nil {
		c.t.Fatalf("send: %v", err)
	}
}

func (c *client) sendRaw(b string) {
	c.t.Helper()
	if _, err := io.WriteString(c.w, b); err != nil {
		c.t.Fatalf("send raw: %v", err)
	}
}

func (c *client) recv() string {
	c.t.Helper()
	msg, err := c.recvErr()
	if err != nil {
		c.t.Fatalf("recv: %v", err)
	}
	return msg
}

func (c *client) recvErr() (string, error) {
	if !c.chunked {
		var buf []byte
		for {
			b, err := c.r.ReadByte()
			if err != nil {
				return string(buf), err
			}
			buf = append(buf, b)
			if bytes.HasSuffix(buf, []byte("]]>]]>")) {
				return string(buf[:len(buf)-6]), nil
			}
		}
	}
	var msg []byte
	for {
		hdr, err := c.r.ReadString('\n')
		if err != nil {
			return string(msg), err
		}
		if hdr != "\n" {
			return "", fmt.Errorf("chunk header starts with %q", hdr)
		}
		hdr, err = c.r.ReadString('\n')
		if err != nil {
			return "", err
		}
		if hdr == "##\n" {
			return string(msg), nil
		}
		n, err := strconv.Atoi(strings.TrimSuffix(strings.TrimPrefix(hdr, "#"), "\n"))
		if err != nil {
			return "", fmt.Errorf("chunk size %q: %v", hdr, err)
		}
		chunk := make([]byte, n)
		if _, err := io.ReadFull(c.r, chunk); err != nil {
			return "", err
		}
		msg = append(msg, chunk...)
	}
}

// rpc sends op inside <rpc message-id="N"> and returns the parsed reply after
// checking that the message-id was echoed.
func (c *client) rpc(op string) replyDoc {
	c.t.Helper()
	id := strconv.Itoa(c.nextID)
	c.nextID++
	c.send(`<rpc xmlns="` + baseNS + `" message-id="` + id + `">` + op + `</rpc>`)
	r := parseReply(c.t, c.recv())
	if got := r.attr("message-id"); got != id {
		c.t.Fatalf("reply message-id = %q, want %q", got, id)
	}
	return r
}

// expectClosed asserts that the server closes the channel.
func (c *client) expectClosed() {
	c.t.Helper()
	msg, err := c.recvErr()
	if !errors.Is(err, io.EOF) {
		c.t.Fatalf("read after close = %q, %v; want EOF", msg, err)
	}
}

type replyDoc struct {
	XMLName xml.Name
	Attrs   []xml.Attr `xml:",any,attr"`
	OK      *struct{}  `xml:"ok"`
	Data    *struct {
		Inner string `xml:",innerxml"`
	} `xml:"data"`
	Errors []rpcErrorDoc `xml:"rpc-error"`
	raw    string
}

type rpcErrorDoc struct {
	Type     string `xml:"error-type"`
	Tag      string `xml:"error-tag"`
	Severity string `xml:"error-severity"`
	AppTag   string `xml:"error-app-tag"`
	Path     string `xml:"error-path"`
	Message  string `xml:"error-message"`
	Info     struct {
		Inner string `xml:",innerxml"`
	} `xml:"error-info"`
}

func parseReply(t testing.TB, raw string) replyDoc {
	t.Helper()
	var r replyDoc
	if err := xml.Unmarshal([]byte(raw), &r); err != nil {
		t.Fatalf("parse reply %q: %v", raw, err)
	}
	if r.XMLName.Space != baseNS || r.XMLName.Local != "rpc-reply" {
		t.Fatalf("reply root = %v in %q", r.XMLName, raw)
	}
	r.raw = raw
	return r
}

func (r replyDoc) attr(local string) string {
	for _, a := range r.Attrs {
		if a.Name.Local == local {
			return a.Value
		}
	}
	return ""
}

func (r replyDoc) data(t testing.TB) string {
	t.Helper()
	if r.Data == nil || len(r.Errors) > 0 {
		t.Fatalf("want <data> reply, got %s", r.raw)
	}
	return r.Data.Inner
}

func (r replyDoc) ok(t testing.TB) {
	t.Helper()
	if r.OK == nil || len(r.Errors) > 0 {
		t.Fatalf("want <ok/> reply, got %s", r.raw)
	}
}

func (r replyDoc) err(t testing.TB, tag string) rpcErrorDoc {
	t.Helper()
	if len(r.Errors) != 1 || r.Errors[0].Tag != tag {
		t.Fatalf("want one rpc-error with tag %q, got %s", tag, r.raw)
	}
	return r.Errors[0]
}

var bothBases = []string{netconftest.CapBase10, netconftest.CapBase11}

// open dials srv and completes the hello with both base versions.
func open(t testing.TB, srv *netconftest.Server) *client {
	t.Helper()
	c := dial(t, srv)
	c.hello(bothBases...)
	return c
}
