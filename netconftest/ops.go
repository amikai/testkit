package netconftest

import (
	"encoding/xml"
	"slices"
	"strconv"
	"strings"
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
	if p.op.Space == notifNS {
		return se.createSubscriptionLocked(p.params)
	}

	switch p.op.Local {
	case "get":
		return dataReply(s.running + s.state), effectNone

	case "get-config":
		srcRef, rerr := singleRef(p.params.Source, "source")
		if rerr != nil {
			return errorReply(*rerr), effectNone
		}
		if name, _, _ := srcRef.name(); name == "url" {
			return errorReply(urlNotSupported()), effectNone
		}
		ds, rerr := s.readableLocked(srcRef, "source")
		if rerr != nil {
			return errorReply(*rerr), effectNone
		}
		return dataReply(s.configLocked(ds)), effectNone

	case "edit-config":
		// Applying an edit needs the YANG schema (list keys, operations), so
		// the built-in only checks the target. Use SetRPCHandler and
		// SetConfig to model the resulting datastore.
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
		targetRef, rerr := singleRef(p.params.Target, "target")
		if rerr != nil {
			return errorReply(*rerr), effectNone
		}
		if _, rerr := se.writableLocked(targetRef, Running, Candidate); rerr != nil {
			return errorReply(*rerr), effectNone
		}
		return okReply(), effectNone

	case "copy-config":
		srcRef, rerr := singleRef(p.params.Source, "source")
		if rerr != nil {
			return errorReply(*rerr), effectNone
		}
		targetRef, rerr := singleRef(p.params.Target, "target")
		if rerr != nil {
			return errorReply(*rerr), effectNone
		}
		src, _, srcOK := srcRef.name()
		dst, _, dstOK := targetRef.name()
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
		target, rerr := se.writableLocked(targetRef, Running, Candidate, Startup)
		if rerr != nil {
			return errorReply(*rerr), effectNone
		}
		content, rerr := s.copySourceLocked(p, srcRef)
		if rerr != nil {
			return errorReply(*rerr), effectNone
		}
		s.setConfigLocked(target, content)
		return okReply(), effectNone

	case "delete-config":
		targetRef, rerr := singleRef(p.params.Target, "target")
		if rerr != nil {
			return errorReply(*rerr), effectNone
		}
		name, _, ok := targetRef.name()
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
		target, rerr := se.writableLocked(targetRef, Startup)
		if rerr != nil {
			return errorReply(*rerr), effectNone
		}
		s.setConfigLocked(target, "")
		return okReply(), effectNone

	case "lock":
		targetRef, rerr := singleRef(p.params.Target, "target")
		if rerr != nil {
			return errorReply(*rerr), effectNone
		}
		ds, rerr := s.readableLocked(targetRef, "target")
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
		targetRef, rerr := singleRef(p.params.Target, "target")
		if rerr != nil {
			return errorReply(*rerr), effectNone
		}
		ds, rerr := s.readableLocked(targetRef, "target")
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
		srcRef, rerr := singleRef(p.params.Source, "source")
		if rerr != nil {
			return errorReply(*rerr), effectNone
		}
		switch name, _, _ := srcRef.name(); name {
		case "config":
			return okReply(), effectNone
		case "url":
			return errorReply(urlNotSupported()), effectNone
		}
		if _, rerr := s.readableLocked(srcRef, "source"); rerr != nil {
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

func (se *session) createSubscriptionLocked(params opParams) (reply, builtinEffect) {
	stream := "NETCONF"
	if params.Stream != nil {
		stream = *params.Stream
	}
	if params.StopTime != nil && params.StartTime == nil {
		return errorReply(RPCError{
			Type: ErrorTypeProtocol, Tag: ErrorTagMissingElement,
			Message: "stopTime requires startTime (RFC 5277 §2.1.1)",
			Info:    badElementInfo(xml.Name{Space: notifNS, Local: "startTime"}),
		}), effectNone
	}
	if params.StartTime != nil {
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

func (se *session) killSessionLocked(params []string) reply {
	s := se.srv
	if len(params) == 0 {
		return errorReply(RPCError{
			Type: ErrorTypeProtocol, Tag: ErrorTagMissingElement,
			Message: "kill-session needs a session-id",
			Info:    "<bad-element>session-id</bad-element>",
		})
	}
	if len(params) > 1 {
		return errorReply(RPCError{
			Type: ErrorTypeProtocol, Tag: ErrorTagUnknownElement,
			Message: "duplicate session-id element",
			Info:    "<bad-element>session-id</bad-element>",
		})
	}
	text := strings.Trim(params[0], " \t\r\n")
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

func singleRef(refs []datastoreRef, elem string) (*datastoreRef, *RPCError) {
	if len(refs) > 1 {
		return nil, &RPCError{
			Type: ErrorTypeProtocol, Tag: ErrorTagUnknownElement,
			Message: "duplicate " + elem + " element",
			Info:    "<bad-element>" + elem + "</bad-element>",
		}
	}
	if len(refs) == 0 {
		return nil, nil
	}
	return &refs[0], nil
}

// readableLocked resolves a <source> or <target> to a datastore that exists
// under the advertised capabilities.
func (s *Server) readableLocked(ref *datastoreRef, elem string) (Datastore, *RPCError) {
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

func (s *Server) copySourceLocked(p *parsedRPC, ref *datastoreRef) (string, *RPCError) {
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
