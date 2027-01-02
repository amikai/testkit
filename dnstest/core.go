package dnstest

import (
	"bytes"
	"cmp"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/amikai/antlion/internal/tlstest"
)

const (
	defaultServerTTL     uint32 = 60
	defaultServerUDPSize uint16 = 4096
	maxCNAMEHops                = 8

	// maxStreamMessageSize is the largest message that the 2-byte TCP length
	// prefix can frame (RFC 1035 §4.2.2) and that RFC 8484 §6 allows over DoH.
	maxStreamMessageSize = 65535
)

// RecordedQuery captures one DNS query received by a [Server].
type RecordedQuery struct {
	Seq           int
	ReceivedAt    time.Time
	RemoteAddr    string
	Network       string               // "udp", "tcp", "tls", or "doh"
	TLS           *tls.ConnectionState // non-nil on DoT and HTTPS DoH queries
	Message       Message
	ResponseRCode RCode
	Truncated     bool
	Dropped       bool
}

func cloneRecordedQuery(q RecordedQuery) RecordedQuery {
	q.TLS = tlstest.CloneConnectionState(q.TLS)
	q.Message = cloneMessage(q.Message)
	return q
}

// Exchange describes a received DNS query and its mutable response plan passed
// to the hook set by [Server.SetOnQuery].
type Exchange struct {
	Seq        int
	RemoteAddr string
	Network    string
	TLS        *tls.ConnectionState // non-nil on DoT and HTTPS DoH queries
	Query      Message
	Question   Question

	Response Message
	// Delay is the close-aware wait before sending the reply. It is
	// pre-populated from [Server.SetDelay] before the [Server.SetOnQuery] hook
	// runs; hooks may add to it (ex.Delay += d), override it (ex.Delay = d), or
	// clear it (ex.Delay = 0). Negative values clamp to 0, and [Exchange.Drop]
	// skips the delay.
	Delay time.Duration

	dropConn bool
	rawSet   bool
	rawWire  []byte
}

// Drop suppresses the response and skips any configured delay. On TCP, DoT,
// and DoH connections, the connection or stream is aborted. The last call
// between Drop and [Exchange.SendRaw] wins.
func (e *Exchange) Drop() {
	e.dropConn = true
	e.rawSet = false
	e.rawWire = nil
}

// SendRaw replaces the encoded DNS response with a defensive copy of wire.
// Passing nil or an empty slice sends a 0-byte UDP datagram on UDP, a 0-length
// (\x00\x00) frame on TCP and DoT, or a 200 OK empty body on DoH, with
// [RecordedQuery.Dropped] set to false. Over TCP and DoT, a wire longer than
// 65535 bytes cannot be framed: it is reported as an error and the connection
// is closed. The last call between [Exchange.Drop] and SendRaw wins.
func (e *Exchange) SendRaw(wire []byte) {
	e.dropConn = false
	e.rawSet = true
	e.rawWire = bytes.Clone(wire)
}

// SetRCode replaces the response RCode and clears any answer records. SetRCode
// does not clear a prior [Exchange.Drop] or [Exchange.SendRaw] selection, which
// still takes precedence over Response. An extended code (above 15) needs an
// EDNS0 OPT record, which the default response has only when the query has one;
// without it, the response is reported as an encoding error and dropped.
func (e *Exchange) SetRCode(rc RCode) {
	e.Response.Header.RCode = rc
	e.Response.Answers = nil
	if rc <= 0x0F {
		for i := range e.Response.Additionals {
			if e.Response.Additionals[i].Type == TypeOPT {
				e.Response.Additionals[i].TTL &^= 0xFF000000
			}
		}
	}
}

type coreQuery struct {
	Wire       []byte
	RemoteAddr string
	Network    string // "udp", "tcp", "tls", or "doh"
	TLS        *tls.ConnectionState
}

type coreReply struct {
	Wire      []byte
	Delay     time.Duration
	Drop      bool
	Truncated bool
	RCode     RCode
}

type serverCore struct {
	records  map[string][]Record
	delay    time.Duration
	udpLimit int
	onQuery  func(*Exchange)

	seq     int
	reqGen  uint64
	queries []RecordedQuery
}

func newServerCore() serverCore {
	return serverCore{}
}

func (c *serverCore) addRecord(r Record) {
	if c.records == nil {
		c.records = make(map[string][]Record)
	}
	r = cloneRecord(r)
	r.Name = NormalizeName(r.Name)
	if r.Class == 0 {
		r.Class = ClassIN
	}
	if r.TTL == 0 {
		r.TTL = defaultServerTTL
	}
	c.records[r.Name] = append(c.records[r.Name], r)
}

func (c *serverCore) setRecords(name string, recs []Record) {
	if c.records == nil {
		c.records = make(map[string][]Record)
	}
	key := NormalizeName(name)
	if len(recs) == 0 {
		delete(c.records, key)
		return
	}
	stored := make([]Record, len(recs))
	for i, r := range recs {
		r = cloneRecord(r)
		r.Name = key
		if r.Class == 0 {
			r.Class = ClassIN
		}
		if r.TTL == 0 {
			r.TTL = defaultServerTTL
		}
		stored[i] = r
	}
	c.records[key] = stored
}

func (c *serverCore) deleteRecords(name string) {
	delete(c.records, NormalizeName(name))
}

func (c *serverCore) queriesSnapshot() []RecordedQuery {
	if len(c.queries) == 0 {
		return nil
	}
	out := make([]RecordedQuery, len(c.queries))
	for i, q := range c.queries {
		out[i] = cloneRecordedQuery(q)
	}
	return out
}

func (c *serverCore) resetQueries() {
	c.queries = nil
	c.reqGen++
}

type preparedDNS struct {
	seq        int
	receivedAt time.Time
	ex         *Exchange
	remoteAddr string
	network    string
	origQuery  Message
	reqTLS     *tls.ConnectionState
	udpLimit   int
	onQuery    func(*Exchange)
	malformed  bool
}

func shouldIgnoreWire(wire []byte) bool {
	return len(wire) < dnsHeaderSize || wire[2]&0x80 != 0
}

// prepare assigns the next Seq and builds the default response, so callers must
// invoke it in arrival order. It does not retain req.Wire.
func (c *serverCore) prepare(now time.Time, req coreQuery) preparedDNS {
	c.seq++
	var exTLS *tls.ConnectionState
	if c.onQuery != nil {
		exTLS = tlstest.CloneConnectionState(req.TLS)
	}
	ex := &Exchange{
		Seq:        c.seq,
		RemoteAddr: req.RemoteAddr,
		Network:    req.Network,
		TLS:        exTLS,
		Delay:      max(c.delay, 0),
	}
	prep := preparedDNS{
		seq:        c.seq,
		receivedAt: now,
		ex:         ex,
		remoteAddr: req.RemoteAddr,
		network:    req.Network,
		reqTLS:     tlstest.CloneConnectionState(req.TLS),
		udpLimit:   c.udpLimit,
		onQuery:    c.onQuery,
	}

	msg, err := ParseMessage(req.Wire)
	if err != nil {
		prep.malformed = true
		ex.Response = Message{
			Header: Header{
				ID:       binary.BigEndian.Uint16(req.Wire[0:2]),
				Response: true,
				RCode:    RCodeFormErr,
			},
		}
		return prep
	}

	prep.origQuery = msg
	if c.onQuery != nil {
		ex.Query = cloneMessage(msg)
	} else {
		ex.Query = msg
	}
	optCount := 0
	badOPT := false
	var ednsVersion uint8
	for _, r := range msg.Answers {
		if r.Type == TypeOPT {
			badOPT = true
		}
	}
	for _, r := range msg.Authorities {
		if r.Type == TypeOPT {
			badOPT = true
		}
	}
	for _, r := range msg.Additionals {
		if r.Type == TypeOPT {
			optCount++
			ednsVersion = uint8(r.TTL >> 16)
			if r.Name != "." {
				badOPT = true
			}
		}
	}

	resp := Message{
		Header: Header{
			ID:                 msg.Header.ID,
			Response:           true,
			Opcode:             msg.Header.Opcode,
			Authoritative:      true,
			RecursionDesired:   msg.Header.RecursionDesired,
			RecursionAvailable: true,
			CheckingDisabled:   msg.Header.CheckingDisabled,
			RCode:              RCodeNoError,
		},
		Questions: slices.Clone(msg.Questions),
	}
	if optCount > 1 || badOPT {
		resp.Header.RCode = RCodeFormErr
		ex.Response = resp
		return prep
	}
	if msg.EDNS {
		resp.EDNS = true
		resp.UDPSize = defaultServerUDPSize
		resp.Additionals = []Record{makeOPTRecord(defaultServerUDPSize)}
	}
	if ednsVersion != 0 {
		if len(msg.Questions) > 0 {
			ex.Question = msg.Questions[0]
		}
		resp.Header.RCode = rcodeBadVers
		ex.Response = resp
		return prep
	}

	if msg.Header.Opcode != OpcodeQuery {
		resp.Header.RCode = RCodeNotImp
		ex.Response = resp
		return prep
	}
	if len(msg.Questions) == 0 {
		resp.Header.RCode = RCodeFormErr
		ex.Response = resp
		return prep
	}

	q := msg.Questions[0]
	ex.Question = q
	answers, rcode := c.lookup(q)
	resp.Answers = answers
	resp.Header.RCode = rcode
	ex.Response = resp
	return prep
}

func (c *serverCore) lookup(q Question) ([]Record, RCode) {
	curName := NormalizeName(q.Name)
	var answers []Record
	seen := make(map[string]struct{}, 4)

	for hop := 0; hop < maxCNAMEHops; hop++ {
		if _, dup := seen[curName]; dup {
			break
		}
		seen[curName] = struct{}{}

		recs, exists := c.records[curName]
		if !exists {
			if len(answers) > 0 || c.isEmptyNonTerminal(curName) {
				return answers, RCodeNoError
			}
			return nil, RCodeNXDomain
		}

		var matched []Record
		var cname *Record
		for i := range recs {
			r := &recs[i]
			if q.Class != ClassANY && r.Class != q.Class {
				continue
			}
			if q.Type == TypeANY || r.Type == q.Type {
				matched = append(matched, cloneRecord(*r))
			} else if r.Type == TypeCNAME && cname == nil {
				cp := cloneRecord(*r)
				cname = &cp
			}
		}

		if len(matched) > 0 {
			answers = append(answers, matched...)
			return answers, RCodeNoError
		}
		if cname == nil || q.Type == TypeCNAME {
			// Name exists, no matching record type -> NODATA (RFC 1034).
			return answers, RCodeNoError
		}
		answers = append(answers, *cname)
		target, _, err := decodeName(cname.Data, 0)
		if err != nil {
			return answers, RCodeNoError
		}
		curName = NormalizeName(target)
	}
	return answers, RCodeNoError
}

// isEmptyNonTerminal reports whether name, which has no records itself, is an
// ancestor of a name that has some. Such a name exists (RFC 8020 §3.1).
func (c *serverCore) isEmptyNonTerminal(name string) bool {
	if name == "." {
		return len(c.records) > 0
	}
	for owner := range c.records {
		// The dot before name must separate labels, not be an escaped byte.
		if prefix, ok := strings.CutSuffix(owner, name); ok && hasUnescapedTrailingDot(prefix) {
			return true
		}
	}
	return false
}

func encodeDNSReply(prep preparedDNS) (coreReply, error) {
	ex := prep.ex
	if ex.dropConn {
		return coreReply{Drop: true}, nil
	}
	delay := max(ex.Delay, 0)
	if ex.rawSet {
		// HTTP can carry an oversized body, so DoH sends it as the hook asked.
		if ex.Network == "tcp" || ex.Network == "tls" {
			if err := checkStreamSize(ex.rawWire); err != nil {
				return coreReply{Drop: true}, err
			}
		}
		rc := ex.Response.Header.RCode
		trunc := ex.Response.Header.Truncated
		if parsed, err := ParseMessage(ex.rawWire); err == nil {
			rc = parsed.Header.RCode
			trunc = parsed.Header.Truncated
		}
		return coreReply{
			Wire:      bytes.Clone(ex.rawWire),
			Delay:     delay,
			Truncated: trunc,
			RCode:     rc,
		}, nil
	}

	maxBytes := 0
	if ex.Network == "udp" {
		if prep.udpLimit > 0 {
			maxBytes = prep.udpLimit
		} else if ex.Query.EDNS && ex.Query.UDPSize > defaultUDPSize {
			maxBytes = int(ex.Query.UDPSize)
		} else {
			maxBytes = defaultUDPSize
		}
	}

	wire, truncated, err := marshalWithLimit(ex.Response, maxBytes)
	if err != nil {
		return coreReply{Drop: true}, err
	}
	if ex.Network != "udp" {
		if err := checkStreamSize(wire); err != nil {
			return coreReply{Drop: true}, err
		}
	}
	return coreReply{
		Wire:      wire,
		Delay:     delay,
		Truncated: truncated,
		RCode:     ex.Response.Header.RCode,
	}, nil
}

func checkStreamSize(wire []byte) error {
	if len(wire) > maxStreamMessageSize {
		return fmt.Errorf("dnstest: DNS message length %d exceeds %d", len(wire), maxStreamMessageSize)
	}
	return nil
}

// recordQuery inserts the completed query by Seq, because concurrent queries can
// complete in a different order than they arrived.
func (c *serverCore) recordQuery(prep preparedDNS, reply coreReply) {
	rec := RecordedQuery{
		Seq:           prep.seq,
		ReceivedAt:    prep.receivedAt.UTC(),
		RemoteAddr:    prep.remoteAddr,
		Network:       prep.network,
		TLS:           prep.reqTLS,
		Message:       prep.origQuery,
		ResponseRCode: reply.RCode,
		Truncated:     reply.Truncated,
		Dropped:       reply.Drop,
	}
	idx, _ := slices.BinarySearchFunc(c.queries, rec.Seq, func(q RecordedQuery, seq int) int {
		return cmp.Compare(q.Seq, seq)
	})
	c.queries = slices.Insert(c.queries, idx, rec)
}

func (c *serverCore) step(now time.Time, req coreQuery) coreReply {
	if shouldIgnoreWire(req.Wire) {
		return coreReply{Drop: true}
	}
	prep := c.prepare(now, req)
	if prep.onQuery != nil && !prep.malformed {
		prep.onQuery(prep.ex)
	}
	reply, _ := encodeDNSReply(prep) // on error reply.Drop is set
	c.recordQuery(prep, reply)
	return reply
}
