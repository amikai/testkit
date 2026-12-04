package smtptest

import (
	"bytes"
	"crypto/fips140"
	"crypto/hmac"
	"crypto/md5"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

// offeredMechanisms omits CRAM-MD5 when FIPS 140-3 mode is enforced, because
// HMAC-MD5 panics under GODEBUG=fips140=only.
func offeredMechanisms(fipsEnforced bool) []string {
	if fipsEnforced {
		return []string{"PLAIN", "LOGIN"}
	}
	return []string{"PLAIN", "LOGIN", "CRAM-MD5"}
}

// authFields is the one tokenization of an AUTH argument. cmdAUTH, command
// redaction, and transcript logging must agree on it, or a separator one
// accepts could carry a payload past another.
func authFields(arg string) []string { return strings.Fields(arg) }

type saslStatus uint8

const (
	saslChallenge saslStatus = iota
	saslSuccess
	saslInvalid
	saslMalformed
)

type saslResult struct {
	status    saslStatus
	challenge []byte
	user      string
}

type lookupFunc func(user string) (password string, ok bool)

type saslMechanism interface {
	start(ir []byte, hasIR bool) saslResult
	next(resp []byte) saslResult
}

func newMechanism(name, hostname string, lookup lookupFunc) saslMechanism {
	if !slices.Contains(offeredMechanisms(fips140.Enforced()), name) {
		return nil
	}
	switch name {
	case "PLAIN":
		return &plainMech{lookup: lookup}
	case "LOGIN":
		return &loginMech{lookup: lookup}
	case "CRAM-MD5":
		return &cramMD5Mech{lookup: lookup, hostname: hostname}
	}
	return nil
}

func challenge(c string) saslResult { return saslResult{status: saslChallenge, challenge: []byte(c)} }

func checkPassword(lookup lookupFunc, user, password string) saslResult {
	want, ok := lookup(user)
	if !ok || subtle.ConstantTimeCompare([]byte(want), []byte(password)) != 1 {
		return saslResult{status: saslInvalid}
	}
	return saslResult{status: saslSuccess, user: user}
}

// plainMech implements PLAIN (RFC 4616).
type plainMech struct{ lookup lookupFunc }

func (m *plainMech) start(ir []byte, hasIR bool) saslResult {
	if !hasIR {
		return challenge("")
	}
	return m.next(ir)
}

func (m *plainMech) next(resp []byte) saslResult {
	parts := bytes.Split(resp, []byte{0})
	if len(parts) != 3 {
		return saslResult{status: saslMalformed}
	}
	authzid, authcid, passwd := string(parts[0]), string(parts[1]), string(parts[2])
	if authcid == "" || passwd == "" || !utf8.Valid(resp) {
		return saslResult{status: saslMalformed}
	}
	if authzid != "" && authzid != authcid {
		return saslResult{status: saslInvalid}
	}
	return checkPassword(m.lookup, authcid, passwd)
}

// loginMech implements the obsolete LOGIN mechanism
// (draft-murchison-sasl-login).
type loginMech struct {
	lookup   lookupFunc
	user     string
	haveUser bool
}

func (m *loginMech) start(ir []byte, hasIR bool) saslResult {
	if !hasIR {
		return challenge("Username:")
	}
	return m.next(ir)
}

func (m *loginMech) next(resp []byte) saslResult {
	if !m.haveUser {
		m.user, m.haveUser = string(resp), true
		return challenge("Password:")
	}
	return checkPassword(m.lookup, m.user, string(resp))
}

// cramMD5Mech implements CRAM-MD5 (RFC 2195).
type cramMD5Mech struct {
	lookup    lookupFunc
	hostname  string
	challenge string
}

func (m *cramMD5Mech) start(_ []byte, hasIR bool) saslResult {
	if hasIR {
		return saslResult{status: saslMalformed}
	}
	m.challenge = fmt.Sprintf("<%d.%d@%s>", rand.Uint64(), time.Now().UnixNano(), m.hostname)
	return challenge(m.challenge)
}

func (m *cramMD5Mech) next(resp []byte) saslResult {
	i := bytes.LastIndexByte(resp, ' ')
	if i < 0 {
		return saslResult{status: saslMalformed}
	}
	user, digest := string(resp[:i]), resp[i+1:]
	got := make([]byte, hex.DecodedLen(len(digest)))
	if _, err := hex.Decode(got, digest); err != nil || len(got) != md5.Size {
		return saslResult{status: saslMalformed}
	}
	password, ok := m.lookup(user)
	if !ok {
		return saslResult{status: saslInvalid}
	}
	mac := hmac.New(md5.New, []byte(password))
	mac.Write([]byte(m.challenge))
	if !hmac.Equal(mac.Sum(nil), got) {
		return saslResult{status: saslInvalid}
	}
	return saslResult{status: saslSuccess, user: user}
}
