package netconftest

import (
	"encoding/xml"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// builtinEffect is what happens to the session after a built-in reply.
type builtinEffect uint8

const (
	effectNone      builtinEffect = iota
	effectClose                   // close-session: end the session after the reply
	effectSubscribe               // create-subscription: subscribe with the reply
)

// builtinLocked answers p with the server's default behavior. The caller
// holds srv.mu and has checked that the session is alive.
func (se *session) builtinLocked(p *parsedRPC) (reply, builtinEffect) {
	s := se.srv
	if rerr := s.supportedLocked(p.op); rerr != nil {
		return errorReply(*rerr), effectNone
	}
	if p.text {
		return errorReply(RPCError{
			Type: ErrorTypeProtocol, Tag: ErrorTagBadElement,
			Message: "<" + p.op.Local + "> must not contain text",
			Info:    badElementInfo(p.op),
		}), effectNone
	}
	unknown, duplicate := checkParameters(p.op, p.children, s.parametersLocked(p.op))
	if unknown.Local != "" {
		return errorReply(RPCError{
			Type: ErrorTypeProtocol, Tag: ErrorTagUnknownElement,
			Message: "<" + p.op.Local + "> has no parameter <" + unknown.Local + ">",
			Info:    badElementInfo(unknown),
		}), effectNone
	}
	if duplicate.Local != "" {
		return errorReply(RPCError{
			Type: ErrorTypeProtocol, Tag: ErrorTagBadElement,
			Message: "parameter <" + duplicate.Local + "> appears more than once",
			Info:    badElementInfo(duplicate),
		}), effectNone
	}
	if p.op.Space == notifNS {
		return se.createSubscriptionLocked(p.params)
	}

	switch p.op.Local {
	case "get":
		return dataReply(joinContent(s.running, s.state)), effectNone

	case "get-config":
		ds, rerr := s.readableLocked(p.params.Source, "source")
		if rerr != nil {
			return errorReply(*rerr), effectNone
		}
		return dataReply(s.configLocked(ds)), effectNone

	case "edit-config":
		// Applying an edit needs the YANG schema (list keys, operations), so
		// the built-in only checks the target. Use SetRPCHandler and
		// SetConfig to model the resulting datastore.
		if rerr := p.params.Target.check("target"); rerr != nil {
			return errorReply(*rerr), effectNone
		}
		if rerr := s.checkEditOptionsLocked(p.params); rerr != nil {
			return errorReply(*rerr), effectNone
		}
		if p.params.URL != nil {
			return errorReply(urlNotSupported()), effectNone
		}
		if p.params.Config == nil {
			return errorReply(RPCError{
				Type: ErrorTypeProtocol, Tag: ErrorTagMissingElement,
				Message: "edit-config needs config or url",
				Info:    "<bad-element>config</bad-element>",
			}), effectNone
		}
		if _, rerr := se.writableLocked(p.params.Target, Running, Candidate); rerr != nil {
			return errorReply(*rerr), effectNone
		}
		return okReply(), effectNone

	case "copy-config":
		// Shape errors come first, then unsupported :url, then the
		// same-datastore rule, and only then access and locks.
		if rerr := p.params.Target.check("target"); rerr != nil {
			return errorReply(*rerr), effectNone
		}
		if rerr := p.params.Source.check("source"); rerr != nil {
			return errorReply(*rerr), effectNone
		}
		src, _, srcOK := p.params.Source.name()
		dst, _, dstOK := p.params.Target.name()
		if src == "url" || dst == "url" {
			return errorReply(urlNotSupported()), effectNone
		}
		if srcOK && dstOK && src == dst && isDatastoreName(src) {
			// RFC 6241 §7.3: checked before access and locks.
			return errorReply(RPCError{
				Type: ErrorTypeProtocol, Tag: ErrorTagInvalidValue,
				Message: "copy-config source and target are the same datastore",
			}), effectNone
		}
		target, rerr := se.writableLocked(p.params.Target, Running, Candidate, Startup)
		if rerr != nil {
			return errorReply(*rerr), effectNone
		}
		content, rerr := s.copySourceLocked(p)
		if rerr != nil {
			return errorReply(*rerr), effectNone
		}
		s.setConfigLocked(target, content)
		return okReply(), effectNone

	case "delete-config":
		if rerr := p.params.Target.check("target"); rerr != nil {
			return errorReply(*rerr), effectNone
		}
		name, _, ok := p.params.Target.name()
		if name == "url" {
			return errorReply(urlNotSupported()), effectNone
		}
		if ok && name == string(Running) {
			return errorReply(RPCError{
				Type: ErrorTypeProtocol, Tag: ErrorTagOperationNotSupported,
				Message: "the running datastore cannot be deleted",
			}), effectNone
		}
		// RFC 6241 Appendix C: delete-config targets startup (or a :url);
		// discard-changes is how a client resets the candidate.
		target, rerr := se.writableLocked(p.params.Target, Startup)
		if rerr != nil {
			return errorReply(*rerr), effectNone
		}
		s.setConfigLocked(target, "")
		return okReply(), effectNone

	case "lock":
		ds, rerr := s.readableLocked(p.params.Target, "target")
		if rerr != nil {
			return errorReply(*rerr), effectNone
		}
		if owner, held := s.locks[ds]; held {
			return errorReply(lockDenied(owner)), effectNone
		}
		if ds == Candidate && s.candidate != nil {
			// RFC 6241 §7.5: a modified candidate cannot be locked; session-id
			// 0 means no session holds a lock.
			return errorReply(lockDenied(0)), effectNone
		}
		s.locks[ds] = se.id
		return okReply(), effectNone

	case "unlock":
		ds, rerr := s.readableLocked(p.params.Target, "target")
		if rerr != nil {
			return errorReply(*rerr), effectNone
		}
		if s.locks[ds] != se.id {
			return errorReply(RPCError{
				Type: ErrorTypeProtocol, Tag: ErrorTagOperationFailed,
				Message: "the " + string(ds) + " datastore is not locked by this session",
			}), effectNone
		}
		s.unlockLocked(ds)
		return okReply(), effectNone

	case "commit":
		// RFC 6241 §8.3.4.1: commit fails if either datastore is locked by
		// another session.
		if rerr := se.notLockedByOtherLocked(Running); rerr != nil {
			return errorReply(*rerr), effectNone
		}
		if rerr := se.notLockedByOtherLocked(Candidate); rerr != nil {
			return errorReply(*rerr), effectNone
		}
		if s.candidate != nil {
			s.running = *s.candidate
			s.candidate = nil
		}
		return okReply(), effectNone

	case "discard-changes":
		if rerr := se.notLockedByOtherLocked(Candidate); rerr != nil {
			return errorReply(*rerr), effectNone
		}
		s.candidate = nil
		return okReply(), effectNone

	case "validate":
		if rerr := p.params.Source.check("source"); rerr != nil {
			return errorReply(*rerr), effectNone
		}
		switch name, _, _ := p.params.Source.name(); name {
		case "config":
			return okReply(), effectNone
		case "url":
			return errorReply(urlNotSupported()), effectNone
		}
		if _, rerr := s.readableLocked(p.params.Source, "source"); rerr != nil {
			return errorReply(*rerr), effectNone
		}
		return okReply(), effectNone

	case "close-session":
		return okReply(), effectClose

	case "kill-session":
		return se.killSessionLocked(p.params.SessionID), effectNone
	}
	return notSupported(p.op.Local), effectNone // unreachable: supportedLocked
}

// joinContent concatenates two well-formed fragments. Character data at the
// seam could spell "]]>", which XML forbids in text, so that '>' is escaped.
func joinContent(a, b string) string {
	joined := a + b
	for i := max(len(a)-2, 0); i < len(a) && i+3 <= len(joined); i++ {
		if joined[i:i+3] == "]]>" {
			return joined[:i+2] + "&gt;" + joined[i+3:]
		}
	}
	return joined
}

func (se *session) createSubscriptionLocked(params opParams) (reply, builtinEffect) {
	stream := "NETCONF"
	if params.Stream != nil {
		// streamNameType is xs:string, so white space is significant.
		v, rerr := params.Stream.raw(notifName("stream"))
		if rerr != nil {
			return errorReply(*rerr), effectNone
		}
		stream = v
	}
	for _, l := range []struct {
		leaf *leaf
		name string
	}{{params.StartTime, "startTime"}, {params.StopTime, "stopTime"}} {
		if l.leaf == nil {
			continue
		}
		if _, rerr := l.leaf.value(notifName(l.name)); rerr != nil {
			return errorReply(*rerr), effectNone
		}
	}
	if params.StopTime != nil && params.StartTime == nil {
		return errorReply(RPCError{
			Type: ErrorTypeProtocol, Tag: ErrorTagMissingElement,
			Message: "stopTime requires startTime (RFC 5277 §2.1.1)",
			Info:    badElementInfo(notifName("startTime")),
		}), effectNone
	}
	if rerr := checkReplayRange(params); rerr != nil {
		return errorReply(*rerr), effectNone
	}
	if params.StartTime != nil {
		// RFC 5277 §2.1.1: a valid startTime without replay support is an
		// operation-failed error.
		return errorReply(RPCError{
			Type: ErrorTypeProtocol, Tag: ErrorTagOperationFailed,
			Message: "notification replay is not supported",
		}), effectNone
	}
	// An omitted stream means NETCONF; an explicit one, even empty, must
	// name it (RFC 5277 §2.1.1).
	if stream != "NETCONF" {
		return errorReply(RPCError{
			Type: ErrorTypeApplication, Tag: ErrorTagInvalidValue,
			Message: "unknown stream " + strconv.Quote(stream),
		}), effectNone
	}
	if se.subscribed {
		return errorReply(RPCError{
			Type: ErrorTypeProtocol, Tag: ErrorTagOperationFailed,
			Message: "a subscription is already active on this session",
		}), effectNone
	}
	return okReply(), effectSubscribe
}

func (se *session) killSessionLocked(param *leaf) reply {
	s := se.srv
	if param == nil {
		return errorReply(RPCError{
			Type: ErrorTypeProtocol, Tag: ErrorTagMissingElement,
			Message: "kill-session needs a session-id",
			Info:    "<bad-element>session-id</bad-element>",
		})
	}
	text, rerr := param.value(baseName("session-id"))
	if rerr != nil {
		return errorReply(*rerr)
	}
	// xs:unsignedInt collapses XML white space and allows a leading plus.
	id, err := strconv.ParseUint(strings.TrimPrefix(text, "+"), 10, 32)
	if err != nil || id == 0 {
		return errorReply(RPCError{
			Type: ErrorTypeProtocol, Tag: ErrorTagInvalidValue,
			Message: "kill-session needs a valid session-id",
		})
	}
	if uint32(id) == se.id {
		return errorReply(RPCError{
			Type: ErrorTypeProtocol, Tag: ErrorTagInvalidValue,
			Message: "a session cannot kill itself; use close-session",
		})
	}
	victim, ok := s.live[uint32(id)]
	if !ok {
		return errorReply(RPCError{
			Type: ErrorTypeProtocol, Tag: ErrorTagInvalidValue,
			Message: "no session " + strconv.FormatUint(id, 10),
		})
	}
	// RFC 6241 §7.9: abort the victim's pending work and release its locks
	// before replying. The channel closes off the lock because SSH I/O can
	// block.
	victim.teardownLocked()
	s.wg.Go(func() { _ = victim.ch.Close() })
	return okReply()
}

// readableLocked resolves a <source> or <target> to a datastore that exists
// under the advertised capabilities.
func (s *Server) readableLocked(ref *datastoreRef, elem string) (Datastore, *RPCError) {
	if rerr := ref.check(elem); rerr != nil {
		return "", rerr
	}
	name, _, ok := ref.name()
	if !ok {
		return "", &RPCError{
			Type: ErrorTypeProtocol, Tag: ErrorTagMissingElement,
			Message: elem + " must name exactly one datastore",
			Info:    "<bad-element>" + elem + "</bad-element>",
		}
	}
	ds := Datastore(name)
	switch {
	case ds == Running:
	case ds == Candidate && slices.Contains(s.caps, CapCandidate):
	case ds == Startup && slices.Contains(s.caps, CapStartup):
	default:
		return "", &RPCError{
			Type: ErrorTypeProtocol, Tag: ErrorTagInvalidValue,
			Message: "unsupported datastore " + strconv.Quote(name),
			Info:    "<bad-element>" + elem + "</bad-element>",
		}
	}
	return ds, nil
}

// writableLocked resolves <target> to one of allowed and checks that no other
// session holds its lock.
func (se *session) writableLocked(ref *datastoreRef, allowed ...Datastore) (Datastore, *RPCError) {
	s := se.srv
	ds, rerr := s.readableLocked(ref, "target")
	if rerr != nil {
		return "", rerr
	}
	if !slices.Contains(allowed, ds) || (ds == Running && !slices.Contains(s.caps, CapWritableRunning)) {
		return "", &RPCError{
			Type: ErrorTypeProtocol, Tag: ErrorTagInvalidValue,
			Message: "the " + string(ds) + " datastore is not a valid target here",
			Info:    "<bad-element>target</bad-element>",
		}
	}
	if rerr := se.notLockedByOtherLocked(ds); rerr != nil {
		return "", rerr
	}
	return ds, nil
}

func (se *session) notLockedByOtherLocked(ds Datastore) *RPCError {
	if owner, held := se.srv.locks[ds]; held && owner != se.id {
		return &RPCError{
			Type: ErrorTypeProtocol, Tag: ErrorTagInUse,
			Message: "the " + string(ds) + " datastore is locked by session " + strconv.FormatUint(uint64(owner), 10),
			Info:    "<session-id>" + strconv.FormatUint(uint64(owner), 10) + "</session-id>",
		}
	}
	return nil
}

func (s *Server) copySourceLocked(p *parsedRPC) (string, *RPCError) {
	ref := p.params.Source
	if rerr := ref.check("source"); rerr != nil {
		return "", rerr
	}
	if name, inner, ok := ref.name(); ok {
		switch name {
		case "config":
			scope := namespaceScope(p.raw,
				xml.Name{Space: baseNS, Local: "rpc"}, p.op,
				xml.Name{Space: baseNS, Local: "source"}, xml.Name{Space: baseNS, Local: "config"})
			return string(withNamespaces(inner, scope)), nil
		}
	}
	ds, rerr := s.readableLocked(ref, "source")
	if rerr != nil {
		return "", rerr
	}
	return s.configLocked(ds), nil
}

func (s *Server) needCapLocked(capability, op string) *RPCError {
	if slices.Contains(s.caps, capability) {
		return nil
	}
	return &RPCError{
		Type: ErrorTypeProtocol, Tag: ErrorTagOperationNotSupported,
		Message: op + " needs " + capability,
	}
}

func lockDenied(owner uint32) RPCError {
	id := strconv.FormatUint(uint64(owner), 10)
	return RPCError{
		Type: ErrorTypeProtocol, Tag: ErrorTagLockDenied,
		Message: "lock is held by session " + id,
		Info:    "<session-id>" + id + "</session-id>",
	}
}

func notSupported(op string) reply {
	return errorReply(RPCError{
		Type: ErrorTypeProtocol, Tag: ErrorTagOperationNotSupported,
		Message: "operation " + strconv.Quote(op) + " is not supported",
	})
}

func isDatastoreName(name string) bool {
	switch Datastore(name) {
	case Running, Candidate, Startup:
		return true
	}
	return false
}

func urlNotSupported() RPCError {
	return RPCError{
		Type: ErrorTypeProtocol, Tag: ErrorTagOperationNotSupported,
		Message: "the :url capability is not supported",
	}
}

// supportedLocked reports operation-not-supported for an operation the server
// does not implement or whose capability is not advertised, before any
// parameter is examined.
func (s *Server) supportedLocked(op xml.Name) *RPCError {
	if op.Space == notifNS && op.Local == "create-subscription" {
		return s.needCapLocked(CapNotification, "create-subscription")
	}
	if op.Space == baseNS {
		switch op.Local {
		case "get", "get-config", "edit-config", "copy-config", "delete-config",
			"lock", "unlock", "close-session", "kill-session":
			return nil
		case "commit", "discard-changes":
			return s.needCapLocked(CapCandidate, op.Local)
		case "validate":
			return s.needCapLocked(CapValidate, op.Local)
		}
	}
	rerr := notSupported(op.Local).errors[0]
	return &rerr
}

// parametersLocked returns the parameters op accepts under the advertised
// capabilities: test-option exists only with :validate (RFC 6241
// Appendix C).
func (s *Server) parametersLocked(op xml.Name) []string {
	params := opParameters[op]
	if op == baseName("edit-config") && !slices.Contains(s.caps, CapValidate) {
		return slices.DeleteFunc(slices.Clone(params), func(p string) bool { return p == "test-option" })
	}
	return params
}

// checkEditOptionsLocked validates the edit-config option leaves against
// their RFC 6241 §7.2 enumerations. rollback-on-error needs its capability.
func (s *Server) checkEditOptionsLocked(params opParams) *RPCError {
	for _, o := range []struct {
		leaf    *leaf
		name    string
		allowed []string
	}{
		{params.DefaultOp, "default-operation", []string{"merge", "replace", "none"}},
		{params.TestOption, "test-option", []string{"test-then-set", "set", "test-only"}},
		{params.ErrorOpt, "error-option", []string{"stop-on-error", "continue-on-error", "rollback-on-error"}},
	} {
		if o.leaf == nil {
			continue
		}
		v, rerr := o.leaf.enumValue(baseName(o.name), o.allowed...)
		if rerr != nil {
			return rerr
		}
		if v == "rollback-on-error" && !slices.Contains(s.caps, CapRollbackOnError) {
			return &RPCError{
				Type: ErrorTypeProtocol, Tag: ErrorTagInvalidValue,
				Message: "rollback-on-error needs " + CapRollbackOnError,
				Info:    badElementInfo(baseName("error-option")),
			}
		}
	}
	return nil
}

// checkReplayRange applies the RFC 5277 §2.1.1 rules for replay times: each
// must be an RFC 3339 date-time, startTime may not be in the future, and
// stopTime must be later than startTime. Time errors get bad-element naming
// the parameter; values that are not date-times get invalid-value.
func checkReplayRange(params opParams) *RPCError {
	var start instant
	for _, l := range []struct {
		leaf *leaf
		name string
	}{{params.StartTime, "startTime"}, {params.StopTime, "stopTime"}} {
		if l.leaf == nil {
			continue
		}
		name := notifName(l.name)
		v, _ := l.leaf.value(name)
		t, ok := parseDateTime(v)
		bad := func(tag ErrorTag, msg string) *RPCError {
			return &RPCError{Type: ErrorTypeProtocol, Tag: tag, Message: msg, Info: badElementInfo(name)}
		}
		switch {
		case !ok:
			return bad(ErrorTagInvalidValue, l.name+" is not an RFC 3339 date-time: "+strconv.Quote(v))
		case l.name == "startTime" && t.after(instantOf(time.Now())):
			return bad(ErrorTagBadElement, "startTime is in the future")
		case l.name == "stopTime" && params.StartTime != nil && !t.after(start):
			return bad(ErrorTagBadElement, "stopTime is not later than startTime")
		}
		if l.name == "startTime" {
			start = t
		}
	}
	return nil
}

// instant is a point in time with arbitrary fractional precision. A leap
// second shares sec with the :59 second before it and sorts after it, so
// 23:59:59.9 < 23:59:60 < 23:59:60.5 < 00:00:00.
type instant struct {
	sec  int64 // seconds since the epoch in UTC
	leap bool  // the second is the leap second :60
	frac string
}

func instantOf(t time.Time) instant {
	return instant{sec: t.Unix(), frac: strings.TrimRight(fmt.Sprintf("%09d", t.Nanosecond()), "0")}
}

func (a instant) after(b instant) bool {
	if a.sec != b.sec {
		return a.sec > b.sec
	}
	if a.leap != b.leap {
		return a.leap
	}
	// Digit strings without trailing zeros compare correctly as text.
	return a.frac > b.frac
}

// leapSeconds lists the UTC dates whose last minute had a positive leap
// second (IERS Bulletin C). None was added after 2016, and leap seconds are
// to be discontinued by 2035.
var leapSeconds = map[string]bool{
	"1972-06-30": true, "1972-12-31": true, "1973-12-31": true, "1974-12-31": true,
	"1975-12-31": true, "1976-12-31": true, "1977-12-31": true, "1978-12-31": true,
	"1979-12-31": true, "1981-06-30": true, "1982-06-30": true, "1983-06-30": true,
	"1985-06-30": true, "1987-12-31": true, "1989-12-31": true, "1990-12-31": true,
	"1992-06-30": true, "1993-06-30": true, "1994-06-30": true, "1995-12-31": true,
	"1997-06-30": true, "1998-12-31": true, "2005-12-31": true, "2008-12-31": true,
	"2012-06-30": true, "2015-06-30": true, "2016-12-31": true,
}

var dateTimeRE = regexp.MustCompile(`^(\d{4})-(\d{2})-(\d{2})[Tt](\d{2}):(\d{2}):(\d{2})(\.\d+)?([Zz]|[+-]\d{2}:\d{2})$`)

// parseDateTime parses an RFC 3339 §5.6 date-time strictly: fixed field
// widths, a period before fractions, offsets up to 23:59, and :60 only at a
// published leap second.
func parseDateTime(v string) (instant, bool) {
	m := dateTimeRE.FindStringSubmatch(v)
	if m == nil {
		return instant{}, false
	}
	n := func(s string) int { i, _ := strconv.Atoi(s); return i }
	year, month, day := n(m[1]), n(m[2]), n(m[3])
	hour, minute, second := n(m[4]), n(m[5]), n(m[6])
	if month < 1 || month > 12 || day < 1 || day > daysIn(year, month) ||
		hour > 23 || minute > 59 || second > 60 {
		return instant{}, false
	}
	offset := 0
	if z := m[8]; z != "Z" && z != "z" {
		oh, om := n(z[1:3]), n(z[4:6])
		if oh > 23 || om > 59 {
			return instant{}, false
		}
		offset = oh*3600 + om*60
		if z[0] == '-' {
			offset = -offset
		}
	}
	leap := second == 60
	if leap {
		second = 59
	}
	t := time.Date(year, time.Month(month), day, hour, minute, second, 0, time.FixedZone("", offset))
	if u := t.UTC(); leap && (u.Hour() != 23 || u.Minute() != 59 || !leapSeconds[u.Format(time.DateOnly)]) {
		// RFC 3339 §5.7: :60 is valid only at an actual leap second.
		return instant{}, false
	}
	frac := strings.TrimRight(strings.TrimPrefix(m[7], "."), "0")
	return instant{sec: t.Unix(), leap: leap, frac: frac}, true
}

func daysIn(year, month int) int {
	return time.Date(year, time.Month(month)+1, 0, 0, 0, 0, 0, time.UTC).Day()
}
