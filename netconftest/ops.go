package netconftest

import (
	"bytes"
	"encoding/xml"
	"errors"
	"io"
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
	if rerr := s.checkChildrenLocked(p); rerr != nil {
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
		if name, inner, _ := srcRef.name(); name == "url" {
			if rerr := s.checkURLInnerLocked(inner); rerr != nil {
				return errorReply(*rerr), effectNone
			}
			return errorReply(RPCError{
				Type: ErrorTypeProtocol, Tag: ErrorTagOperationNotSupported,
				Message: "get-config from url source requires SetOnRPC",
			}), effectNone
		}
		ds, rerr := s.readableLocked(srcRef, "source")
		if rerr != nil {
			return errorReply(*rerr), effectNone
		}
		return dataReply(s.configLocked(ds)), effectNone

	case "edit-config":
		return se.editConfigLocked(p), effectNone

	case "copy-config":
		srcRef, rerr := singleRef(p.params.Source, "source")
		if rerr != nil {
			return errorReply(*rerr), effectNone
		}
		targetRef, rerr := singleRef(p.params.Target, "target")
		if rerr != nil {
			return errorReply(*rerr), effectNone
		}
		src, srcInner, srcOK := srcRef.name()
		dst, dstInner, dstOK := targetRef.name()
		if src == "url" {
			if rerr := s.checkURLInnerLocked(srcInner); rerr != nil {
				return errorReply(*rerr), effectNone
			}
		}
		if dst == "url" {
			if rerr := s.checkURLInnerLocked(dstInner); rerr != nil {
				return errorReply(*rerr), effectNone
			}
		}
		if src == "url" {
			if dst != "url" {
				if _, rerr := se.writableLocked(targetRef, Running, Candidate, Startup); rerr != nil {
					return errorReply(*rerr), effectNone
				}
			}
			return errorReply(RPCError{
				Type: ErrorTypeProtocol, Tag: ErrorTagOperationNotSupported,
				Message: "copy-config from url source requires SetOnRPC",
			}), effectNone
		}
		if dst == "url" {
			if _, rerr := s.copySourceLocked(p, srcRef); rerr != nil {
				return errorReply(*rerr), effectNone
			}
			return okReply(), effectNone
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
		if target == Candidate && srcOK && src == string(Running) {
			s.clearCandidateLocked()
		} else {
			s.setConfigLocked(target, content)
		}
		return okReply(), effectNone

	case "delete-config":
		targetRef, rerr := singleRef(p.params.Target, "target")
		if rerr != nil {
			return errorReply(*rerr), effectNone
		}
		name, inner, ok := targetRef.name()
		if name == "url" {
			if rerr := s.checkURLInnerLocked(inner); rerr != nil {
				return errorReply(*rerr), effectNone
			}
			return okReply(), effectNone
		}
		if ok && name == string(Running) && isXMLSpace(inner) {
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
			rerr := lockDenied(0)
			rerr.Message = "candidate has uncommitted changes"
			return errorReply(rerr), effectNone
		}
		if cc := s.confirmed; ds == Running && cc != nil && cc.sessionID != se.id {
			// RFC 6241 §7.5: running cannot be locked while another session has
			// an ongoing confirmed commit. session-id is 0 once the session that
			// issued a persistent commit has ended.
			rerr := lockDenied(cc.sessionID)
			rerr.Message = "running has an ongoing confirmed commit"
			return errorReply(rerr), effectNone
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
		cp, rerr := s.parseCommitParamsLocked(p.params)
		if rerr != nil {
			return errorReply(*rerr), effectNone
		}
		// RFC 6241 §8.3.4.1: commit fails if either datastore is locked by
		// another session.
		if rerr := se.notLockedByOtherLocked(Running); rerr != nil {
			return errorReply(*rerr), effectNone
		}
		if rerr := se.notLockedByOtherLocked(Candidate); rerr != nil {
			return errorReply(*rerr), effectNone
		}
		return se.commitLocked(cp), effectNone

	case "cancel-commit":
		persistID, hasPersistID, rerr := parseCancelCommitParams(p.params)
		if rerr != nil {
			return errorReply(*rerr), effectNone
		}
		if rerr := se.notLockedByOtherLocked(Running); rerr != nil {
			return errorReply(*rerr), effectNone
		}
		if rerr := se.notLockedByOtherLocked(Candidate); rerr != nil {
			return errorReply(*rerr), effectNone
		}
		return se.cancelCommitLocked(persistID, hasPersistID), effectNone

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
		switch name, inner, _ := srcRef.name(); name {
		case "config":
			return okReply(), effectNone
		case "url":
			if rerr := s.checkURLInnerLocked(inner); rerr != nil {
				return errorReply(*rerr), effectNone
			}
			return okReply(), effectNone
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

func (se *session) editConfigLocked(p *parsedRPC) reply {
	s := se.srv
	defaultOp := "merge"
	if p.params.DefaultOperation != nil {
		switch *p.params.DefaultOperation {
		case "merge", "replace", "none":
			defaultOp = *p.params.DefaultOperation
		default:
			return errorReply(RPCError{
				Type: ErrorTypeProtocol, Tag: ErrorTagInvalidValue,
				Message: "invalid default-operation " + strconv.Quote(*p.params.DefaultOperation),
				Info:    "<bad-element>default-operation</bad-element>",
			})
		}
	}

	var testOp string
	if p.params.TestOption != nil {
		if !hasCap(s.caps, CapValidate) && !hasCap(s.caps, capValidate10) {
			return errorReply(*s.needCapLocked(CapValidate, "test-option"))
		}
		switch *p.params.TestOption {
		case "test-then-set", "set":
			testOp = *p.params.TestOption
		case "test-only":
			if rerr := s.needCapLocked(CapValidate, "test-only"); rerr != nil {
				return errorReply(*rerr)
			}
			testOp = *p.params.TestOption
		default:
			return errorReply(RPCError{
				Type: ErrorTypeProtocol, Tag: ErrorTagInvalidValue,
				Message: "invalid test-option " + strconv.Quote(*p.params.TestOption),
				Info:    "<bad-element>test-option</bad-element>",
			})
		}
	}

	if p.params.ErrorOption != nil {
		switch *p.params.ErrorOption {
		case "stop-on-error", "continue-on-error":
		case "rollback-on-error":
			if rerr := s.needCapLocked(CapRollbackOnError, "rollback-on-error"); rerr != nil {
				return errorReply(*rerr)
			}
		default:
			return errorReply(RPCError{
				Type: ErrorTypeProtocol, Tag: ErrorTagInvalidValue,
				Message: "invalid error-option " + strconv.Quote(*p.params.ErrorOption),
				Info:    "<bad-element>error-option</bad-element>",
			})
		}
	}

	if p.params.Config == nil && p.params.URL == nil {
		return errorReply(RPCError{
			Type: ErrorTypeProtocol, Tag: ErrorTagMissingElement,
			Message: "edit-config needs config or url",
			Info:    "<bad-element>config</bad-element>",
		})
	}
	if p.params.URL != nil {
		if rerr := s.checkURLInnerLocked(p.params.URL.Inner); rerr != nil {
			return errorReply(*rerr)
		}
		if p.params.Config != nil {
			return errorReply(RPCError{
				Type: ErrorTypeProtocol, Tag: ErrorTagInvalidValue,
				Message: "edit-config cannot specify both config and url",
				Info:    "<bad-element>url</bad-element>",
			})
		}
	}

	targetRef, rerr := singleRef(p.params.Target, "target")
	if rerr != nil {
		return errorReply(*rerr)
	}
	target, rerr := se.writableLocked(targetRef, Running, Candidate)
	if rerr != nil {
		return errorReply(*rerr)
	}
	if p.params.Config != nil && defaultOp == "replace" && testOp != "test-only" {
		scope := namespaceScope(p.raw,
			xml.Name{Space: baseNS, Local: "rpc"}, p.op,
			xml.Name{Space: baseNS, Local: "config"})
		s.setConfigLocked(target, string(withNamespaces(p.params.Config.Inner, scope)))
	}
	return okReply()
}

type commitParams struct {
	confirmed    bool
	timeout      time.Duration
	hasPersist   bool
	persist      string
	hasPersistID bool
	persistID    string
}

func (s *Server) parseCommitParamsLocked(params opParams) (commitParams, *RPCError) {
	if len(params.Confirmed) > 1 {
		return commitParams{}, duplicateElemError("confirmed")
	}
	if len(params.ConfirmTimeout) > 1 {
		return commitParams{}, duplicateElemError("confirm-timeout")
	}
	if len(params.Persist) > 1 {
		return commitParams{}, duplicateElemError("persist")
	}
	if len(params.PersistID) > 1 {
		return commitParams{}, duplicateElemError("persist-id")
	}

	if len(params.Persist) > 0 || len(params.PersistID) > 0 {
		if rerr := s.needCapLocked(CapConfirmedCommit, "commit"); rerr != nil {
			return commitParams{}, rerr
		}
	}
	if len(params.Confirmed) > 0 || len(params.ConfirmTimeout) > 0 {
		if !hasCap(s.caps, CapConfirmedCommit) && !hasCap(s.caps, CapConfirmedCommit10) {
			return commitParams{}, &RPCError{
				Type: ErrorTypeProtocol, Tag: ErrorTagOperationNotSupported,
				Message: "confirmed commit needs " + CapConfirmedCommit,
			}
		}
	}

	cp := commitParams{timeout: defaultConfirmTimeout}
	if len(params.Confirmed) == 1 {
		if !isXMLSpace(params.Confirmed[0].Inner) {
			return commitParams{}, &RPCError{
				Type: ErrorTypeProtocol, Tag: ErrorTagInvalidValue,
				Message: "confirmed must be an empty element",
				Info:    "<bad-element>confirmed</bad-element>",
			}
		}
		cp.confirmed = true
	}

	if len(params.ConfirmTimeout) == 1 {
		if !cp.confirmed {
			return commitParams{}, &RPCError{
				Type: ErrorTypeProtocol, Tag: ErrorTagInvalidValue,
				Message: "confirm-timeout requires confirmed",
				Info:    "<bad-element>confirm-timeout</bad-element>",
			}
		}
		text := strings.Trim(params.ConfirmTimeout[0], " \t\r\n")
		secs, err := strconv.ParseUint(strings.TrimPrefix(text, "+"), 10, 32)
		if err != nil || secs == 0 || text == "" || text == "+" {
			return commitParams{}, &RPCError{
				Type: ErrorTypeProtocol, Tag: ErrorTagInvalidValue,
				Message: "confirm-timeout must be a positive 32-bit integer",
				Info:    "<bad-element>confirm-timeout</bad-element>",
			}
		}
		cp.timeout = time.Duration(secs) * time.Second
	}

	if len(params.Persist) == 1 {
		if !cp.confirmed {
			return commitParams{}, &RPCError{
				Type: ErrorTypeProtocol, Tag: ErrorTagInvalidValue,
				Message: "persist requires confirmed",
				Info:    "<bad-element>persist</bad-element>",
			}
		}
		if strings.Trim(params.Persist[0], " \t\r\n") == "" {
			return commitParams{}, &RPCError{
				Type: ErrorTypeProtocol, Tag: ErrorTagInvalidValue,
				Message: "persist must not be empty",
				Info:    "<bad-element>persist</bad-element>",
			}
		}
		cp.hasPersist = true
		cp.persist = params.Persist[0]
	}

	if len(params.PersistID) == 1 {
		if strings.Trim(params.PersistID[0], " \t\r\n") == "" {
			return commitParams{}, &RPCError{
				Type: ErrorTypeProtocol, Tag: ErrorTagInvalidValue,
				Message: "persist-id must not be empty",
				Info:    "<bad-element>persist-id</bad-element>",
			}
		}
		cp.hasPersistID = true
		cp.persistID = params.PersistID[0]
	}
	return cp, nil
}

func (se *session) commitLocked(cp commitParams) reply {
	s := se.srv
	cc := s.confirmed
	if cc == nil {
		if cp.hasPersistID {
			return errorReply(RPCError{
				Type: ErrorTypeProtocol, Tag: ErrorTagInvalidValue,
				Message: "no matching persistent confirmed commit is active",
			})
		}
		if !cp.confirmed {
			if s.candidate != nil {
				s.running = *s.candidate
				s.candidate = nil
			}
			return okReply()
		}
		rollback := s.running
		if s.candidate != nil {
			s.running = *s.candidate
			s.candidate = nil
		}
		s.startConfirmTimerLocked(&confirmedCommit{
			rollbackRunning: rollback,
			sessionID:       se.id,
			hasPersist:      cp.hasPersist,
			persist:         cp.persist,
		}, cp.timeout)
		return okReply()
	}

	if cc.hasPersist {
		if !cp.hasPersistID || cp.persistID != cc.persist {
			return errorReply(RPCError{
				Type: ErrorTypeProtocol, Tag: ErrorTagInvalidValue,
				Message: "persist-id does not match the ongoing confirmed commit",
			})
		}
	} else {
		if cp.hasPersistID {
			return errorReply(RPCError{
				Type: ErrorTypeProtocol, Tag: ErrorTagInvalidValue,
				Message: "ongoing confirmed commit is not persistent",
			})
		}
		if se.id != cc.sessionID {
			id := strconv.FormatUint(uint64(cc.sessionID), 10)
			return errorReply(RPCError{
				Type: ErrorTypeProtocol, Tag: ErrorTagInUse,
				Message: "a confirmed commit is active on session " + id,
				Info:    "<session-id>" + id + "</session-id>",
			})
		}
	}

	if !cp.confirmed {
		s.stopConfirmedLocked()
		if s.candidate != nil {
			s.running = *s.candidate
			s.candidate = nil
		}
		return okReply()
	}

	// Follow-up confirmed commit (RFC 6241 §8.4.1): preserve the pre-initial
	// rollback image while applying any new candidate edits and resetting the
	// confirm timer.
	rollback := cc.rollbackRunning
	nextHasPersist := cp.hasPersist || cc.hasPersist
	nextPersist := cc.persist
	if cp.hasPersist {
		nextPersist = cp.persist
	}
	s.stopConfirmedLocked()
	if s.candidate != nil {
		s.running = *s.candidate
		s.candidate = nil
	}
	s.startConfirmTimerLocked(&confirmedCommit{
		rollbackRunning: rollback,
		sessionID:       se.id,
		hasPersist:      nextHasPersist,
		persist:         nextPersist,
	}, cp.timeout)
	return okReply()
}

func parseCancelCommitParams(params opParams) (persistID string, hasPersistID bool, rerr *RPCError) {
	if len(params.PersistID) > 1 {
		return "", false, duplicateElemError("persist-id")
	}
	if len(params.PersistID) == 1 {
		if strings.Trim(params.PersistID[0], " \t\r\n") == "" {
			return "", false, &RPCError{
				Type: ErrorTypeProtocol, Tag: ErrorTagInvalidValue,
				Message: "persist-id must not be empty",
				Info:    "<bad-element>persist-id</bad-element>",
			}
		}
		return params.PersistID[0], true, nil
	}
	return "", false, nil
}

func (se *session) cancelCommitLocked(persistID string, hasPersistID bool) reply {
	s := se.srv
	cc := s.confirmed
	if cc == nil {
		if hasPersistID {
			return errorReply(RPCError{
				Type: ErrorTypeProtocol, Tag: ErrorTagInvalidValue,
				Message: "no matching persistent confirmed commit is active",
			})
		}
		return errorReply(RPCError{
			Type: ErrorTypeProtocol, Tag: ErrorTagOperationFailed,
			Message: "no confirmed commit is active",
		})
	}
	if cc.hasPersist {
		if !hasPersistID || persistID != cc.persist {
			return errorReply(RPCError{
				Type: ErrorTypeProtocol, Tag: ErrorTagInvalidValue,
				Message: "persist-id does not match the ongoing confirmed commit",
			})
		}
	} else {
		if hasPersistID {
			return errorReply(RPCError{
				Type: ErrorTypeProtocol, Tag: ErrorTagInvalidValue,
				Message: "ongoing confirmed commit is not persistent",
			})
		}
		if se.id != cc.sessionID {
			id := strconv.FormatUint(uint64(cc.sessionID), 10)
			return errorReply(RPCError{
				Type: ErrorTypeProtocol, Tag: ErrorTagInUse,
				Message: "a confirmed commit is active on session " + id,
				Info:    "<session-id>" + id + "</session-id>",
			})
		}
	}
	s.rollbackConfirmedLocked()
	return okReply()
}

func duplicateElemError(elem string) *RPCError {
	return &RPCError{
		Type: ErrorTypeProtocol, Tag: ErrorTagUnknownElement,
		Message: "duplicate " + elem + " element",
		Info:    "<bad-element>" + elem + "</bad-element>",
	}
}

// operationParams lists the parameters each built-in operation accepts, in
// the operation's own namespace (RFC 6241 Appendix C, RFC 5277 §4).
var operationParams = map[string][]string{
	"get":                 {"filter"},
	"get-config":          {"source", "filter"},
	"edit-config":         {"target", "default-operation", "test-option", "error-option", "config", "url"},
	"copy-config":         {"target", "source"},
	"delete-config":       {"target"},
	"lock":                {"target"},
	"unlock":              {"target"},
	"commit":              {"confirmed", "confirm-timeout", "persist", "persist-id"},
	"cancel-commit":       {"persist-id"},
	"validate":            {"source"},
	"kill-session":        {"session-id"},
	"create-subscription": {"stream", "filter", "startTime", "stopTime"},
}

// checkChildrenLocked refuses an operation with a child element the server
// does not know, so that a misspelled or wrongly qualified parameter cannot
// turn, for example, a confirmed commit into a permanent one.
func (s *Server) checkChildrenLocked(p *parsedRPC) *RPCError {
	params := operationParams[p.op.Local]
	var seen map[string]bool
	mark := func(local string) *RPCError {
		if seen[local] {
			return duplicateElemError(local)
		}
		if seen == nil {
			seen = make(map[string]bool, len(p.children))
		}
		seen[local] = true
		return nil
	}
	for _, c := range p.children {
		isParam := slices.Contains(params, c.Local)
		if c.Space == p.op.Space {
			if isParam {
				if rerr := mark(c.Local); rerr != nil {
					return rerr
				}
				continue
			}
			return &RPCError{
				Type: ErrorTypeProtocol, Tag: ErrorTagUnknownElement,
				Message: "unexpected " + c.Local + " element in " + p.op.Local,
				Info:    badElementInfo(c),
			}
		}
		// Clients such as ncclient qualify the create-subscription filter with
		// the base namespace. The server ignores the filter either way.
		if p.op.Space == notifNS && c == (xml.Name{Space: baseNS, Local: "filter"}) {
			if rerr := mark(c.Local); rerr != nil {
				return rerr
			}
			continue
		}
		if !isParam && s.extensionLocked(p.op, c) {
			continue
		}
		return &RPCError{
			Type: ErrorTypeProtocol, Tag: ErrorTagUnknownNamespace,
			Message: "unexpected namespace " + strconv.Quote(c.Space) + " on " + c.Local + " element in " + p.op.Local,
			Info:    badElementInfo(c) + "<bad-namespace>" + escapeString(c.Space) + "</bad-namespace>",
		}
	}
	return nil
}

// extensionLocked reports whether child c extends op through an advertised
// capability: with-defaults (RFC 6243 §4.5.1), or a YANG module, whose
// capability URI is its namespace plus parameters (RFC 6020 §5.6.4).
func (s *Server) extensionLocked(op, c xml.Name) bool {
	if c.Space == "" || c.Space == baseNS || c.Space == notifNS ||
		strings.HasPrefix(c.Space, "urn:ietf:params:netconf:") {
		return false
	}
	if c.Space == withDefaultsNS {
		return c.Local == "with-defaults" && hasCap(s.caps, capWithDefaults) &&
			(op.Local == "get" || op.Local == "get-config" || op.Local == "copy-config")
	}
	return hasCap(s.caps, c.Space)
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
	name, inner, ok := ref.name()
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
	case ds == Candidate && hasCap(s.caps, CapCandidate):
	case ds == Startup && hasCap(s.caps, CapStartup):
	default:
		return "", &RPCError{
			Type: ErrorTypeProtocol, Tag: ErrorTagInvalidValue,
			Message: "unsupported datastore " + strconv.Quote(name),
			Info:    "<bad-element>" + elem + "</bad-element>",
		}
	}
	if !isXMLSpace(inner) {
		return "", &RPCError{
			Type: ErrorTypeProtocol, Tag: ErrorTagInvalidValue,
			Message: name + " must be an empty element",
			Info:    "<bad-element>" + name + "</bad-element>",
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
	if !slices.Contains(allowed, ds) || (ds == Running && !hasCap(s.caps, CapWritableRunning)) {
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
	if hasCap(s.caps, capability) {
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

func (s *Server) checkURLInnerLocked(inner []byte) *RPCError {
	if !hasCap(s.caps, CapURL) {
		return &RPCError{
			Type: ErrorTypeProtocol, Tag: ErrorTagOperationNotSupported,
			Message: "the :url capability is not supported",
		}
	}
	d := xml.NewDecoder(bytes.NewReader(inner))
	var sb strings.Builder
	for {
		tok, err := d.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return &RPCError{
				Type: ErrorTypeProtocol, Tag: ErrorTagInvalidValue,
				Message: "invalid url element",
				Info:    "<bad-element>url</bad-element>",
			}
		}
		switch v := tok.(type) {
		case xml.CharData:
			sb.Write(v)
		case xml.Comment:
		default:
			return &RPCError{
				Type: ErrorTypeProtocol, Tag: ErrorTagInvalidValue,
				Message: "url must not contain child elements",
				Info:    "<bad-element>url</bad-element>",
			}
		}
	}
	if strings.Trim(sb.String(), " \t\r\n") == "" {
		return &RPCError{
			Type: ErrorTypeProtocol, Tag: ErrorTagInvalidValue,
			Message: "url must not be empty",
			Info:    "<bad-element>url</bad-element>",
		}
	}
	return nil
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
		case "cancel-commit":
			if rerr := s.needCapLocked(CapCandidate, op.Local); rerr != nil {
				return rerr
			}
			return s.needCapLocked(CapConfirmedCommit, op.Local)
		case "validate":
			if hasCap(s.caps, capValidate10) {
				return nil
			}
			return s.needCapLocked(CapValidate, op.Local)
		}
	}
	rerr := notSupported(op.Local).errors[0]
	return &rerr
}
