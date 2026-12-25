package ldap_test

import (
	"crypto/tls"
	"os"
	"testing"
	"testing/synctest"
	"time"

	"github.com/amikai/testkit/wiretest"
	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// RFC 4511 section 4.14.2: "If the server is unable to establish a TLS
// connection, it MUST return a StartTLS response with a resultCode other than
// success. ... In this case, the LDAP connection remains established as it was
// prior to the StartTLS request."
//
// go-ldap stops its reader goroutine when the StartTLS response arrives and
// returns without restarting it when resultCode is non-zero, so every later
// operation on the connection hangs forever.
func TestGoLDAPStartTLSRejectKillsReader(t *testing.T) {
	if os.Getenv("TESTKIT_UPSTREAM_BUGS") == "" {
		t.Skip("upstream bug in go-ldap/ldap v3.4.15, not reported yet: rejected StartTLS stops the reader goroutine, hanging all subsequent operations")
	}
	synctest.Test(t, func(t *testing.T) {
		serverConn, clientConn := wiretest.NewPipePair()
		defer serverConn.Close()

		go func() {
			// Request 1: StartTLS ExtendedRequest -> reply Unavailable (52), keep connection open.
			pkt1, err := ber.ReadPacket(serverConn)
			if err != nil {
				return
			}
			msgID1 := pkt1.Children[0].Value.(int64)
			if _, err := serverConn.Write(extendedResponse(msgID1, ldap.LDAPResultUnavailable).Bytes()); err != nil {
				return
			}
			// Request 2: WhoAmI ExtendedRequest -> reply Success (0).
			pkt2, err := ber.ReadPacket(serverConn)
			if err != nil {
				return
			}
			msgID2 := pkt2.Children[0].Value.(int64)
			_, _ = serverConn.Write(extendedResponse(msgID2, ldap.LDAPResultSuccess).Bytes())
		}()

		conn := ldap.NewConn(clientConn, false)
		conn.Start()
		defer conn.Close()

		err := conn.StartTLS(&tls.Config{InsecureSkipVerify: true})
		require.Error(t, err)
		require.False(t, conn.IsClosing(), "connection must remain open after StartTLS rejection")

		done := make(chan error, 1)
		go func() {
			_, err := conn.WhoAmI(nil)
			done <- err
		}()

		select {
		case err := <-done:
			assert.NoError(t, err)
		case <-time.After(time.Minute):
			t.Error("WhoAmI still blocked after 1m even though the server answered immediately")
		}
	})
}

// RFC 4511 section 4.1.1 defines LDAPMessage with optional controls [0] on any
// response. NTLMChallengeBind guards challenge extraction with !hasControls, so
// a valid BindResponse carrying a response control fails.
func TestGoLDAPBindResponseWithControls(t *testing.T) {
	if os.Getenv("TESTKIT_UPSTREAM_BUGS") == "" {
		t.Skip("upstream bug in go-ldap/ldap v3.4.15, not reported yet: SASL/NTLM bind rejects valid BindResponse packets that include response controls")
	}
	synctest.Test(t, func(t *testing.T) {
		serverConn, clientConn := wiretest.NewPipePair()
		defer serverConn.Close()

		go func() {
			// Step 1: NTLM negotiate BindRequest -> reply SaslBindInProgress with a challenge and an optional control.
			pkt1, err := ber.ReadPacket(serverConn)
			if err != nil {
				return
			}
			msgID1 := pkt1.Children[0].Value.(int64)
			// Minimal valid NTLMSSP Type 2 (Challenge) message (56 bytes).
			challenge := make([]byte, 56)
			copy(challenge[0:8], "NTLMSSP\x00")
			challenge[8] = 2 // NtLmChallenge
			// Flags: NegotiateUnicode | NegotiateNTLM | RequestTarget
			challenge[20] = 0x05
			challenge[21] = 0x82
			if _, err := serverConn.Write(bindResponseWithControl(msgID1, ldap.LDAPResultSaslBindInProgress, challenge).Bytes()); err != nil {
				return
			}
			// Step 2: NTLM authenticate BindRequest -> reply Success.
			pkt2, err := ber.ReadPacket(serverConn)
			if err != nil {
				return
			}
			msgID2 := pkt2.Children[0].Value.(int64)
			_, _ = serverConn.Write(bindResponseWithControl(msgID2, ldap.LDAPResultSuccess, nil).Bytes())
		}()

		conn := ldap.NewConn(clientConn, false)
		conn.Start()
		defer conn.Close()

		err := conn.NTLMBind("DOMAIN", "user", "password")
		assert.NoError(t, err)
	})
}

func extendedResponse(msgID int64, resultCode uint16) *ber.Packet {
	env := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "LDAPMessage")
	env.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, msgID, "MessageID"))
	op := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ldap.ApplicationExtendedResponse, nil, "ExtendedResponse")
	op.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, int64(resultCode), "ResultCode"))
	op.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "MatchedDN"))
	op.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "DiagnosticMessage"))
	env.AppendChild(op)
	return env
}

func bindResponseWithControl(msgID int64, resultCode uint16, serverSaslCreds []byte) *ber.Packet {
	env := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "LDAPMessage")
	env.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, msgID, "MessageID"))
	op := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ldap.ApplicationBindResponse, nil, "BindResponse")
	op.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, int64(resultCode), "ResultCode"))
	op.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "MatchedDN"))
	op.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "DiagnosticMessage"))
	if len(serverSaslCreds) > 0 {
		creds := ber.Encode(ber.ClassContext, ber.TypePrimitive, 7, nil, "ServerSaslCreds")
		creds.Data.Write(serverSaslCreds)
		op.AppendChild(creds)
	}
	env.AppendChild(op)
	controls := ber.Encode(ber.ClassContext, ber.TypeConstructed, 0, nil, "Controls")
	controls.AppendChild(ldap.NewControlManageDsaIT(false).Encode())
	env.AppendChild(controls)
	return env
}
