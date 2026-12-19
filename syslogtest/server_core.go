package syslogtest

import (
	"crypto/tls"
	"time"
)

type serverCore struct {
	msgs      []Message
	seq       int
	gen       uint64
	onMessage func(Message)
}

func buildSyslogMessage(now time.Time, raw []byte, remote string, framing Framing, tlsState *tls.ConnectionState) Message {
	msg, _ := ParseMessage(raw)
	msg.ReceivedAt = now.UTC()
	msg.RemoteAddr = remote
	msg.Framing = framing
	msg.TLS = tlsState
	return msg
}

func (c *serverCore) record(msg Message) (Message, func(Message)) {
	c.seq++
	msg.Seq = c.seq
	c.msgs = append(c.msgs, msg)
	return msg, c.onMessage
}

func (c *serverCore) snapshot() []Message {
	if len(c.msgs) == 0 {
		return nil
	}
	out := make([]Message, len(c.msgs))
	for i, m := range c.msgs {
		out[i] = cloneMessage(m)
	}
	return out
}

func (c *serverCore) reset() {
	c.msgs = nil
	c.gen++
}

func (c *serverCore) step(now time.Time, raw []byte, remote string, framing Framing, tlsState *tls.ConnectionState) (Message, bool) {
	if framing == FramingNone && len(raw) == 0 {
		return Message{}, false
	}
	msg := buildSyslogMessage(now, raw, remote, framing, tlsState)
	recorded, fn := c.record(msg)
	if fn != nil {
		fn(cloneMessage(recorded))
	}
	return cloneMessage(recorded), true
}
