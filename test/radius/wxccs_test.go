package radius_test

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/wxccs/radius/client"
	radiuserrors "github.com/wxccs/radius/errors"
	"github.com/wxccs/radius/packet"
	"github.com/wxccs/radius/protocol"
	"github.com/wxccs/radius/transport"
	"github.com/wxccs/radius/types"

	"github.com/amikai/testkit/radiustest"
)

const (
	wxccsAcctStatusStart uint32 = 1
	wxccsAcctStatusStop  uint32 = 2
)

func newWxccsUDPClient(t *testing.T, addr, secret string, cfg client.Config) *client.UDPClient {
	t.Helper()
	udpAddr, err := net.ResolveUDPAddr("udp", addr)
	require.NoError(t, err)
	if cfg.Network == "" {
		cfg.Network = "udp"
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = 5 * time.Second
	}
	c, err := client.NewUDPClient(udpAddr, []byte(secret), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func newWxccsTCPClient(t *testing.T, addr, secret string, cfg client.Config) *client.TCPClient {
	t.Helper()
	tcpAddr, err := net.ResolveTCPAddr("tcp", addr)
	require.NoError(t, err)
	if cfg.Network == "" {
		cfg.Network = "tcp"
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = 5 * time.Second
	}
	c, err := client.NewTCPClient(tcpAddr, []byte(secret), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func newWxccsTLSClient(t *testing.T, addr, secret string, tlsCfg *tls.Config) *protocol.Client {
	t.Helper()
	tcpAddr, err := net.ResolveTCPAddr("tcp", addr)
	require.NoError(t, err)
	tr, err := transport.DialTLS("tcp", tcpAddr, tlsCfg)
	require.NoError(t, err)
	c := protocol.NewClient(
		tr,
		[]byte(secret),
		protocol.WithRetransmitPolicy(protocol.RetransmitPolicy{MaxAttempts: 1}),
		protocol.WithDefaultTimeout(5*time.Second),
	)
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func findWxccsAttr(attrs []packet.Attribute, attrType byte) (packet.Attribute, bool) {
	for _, a := range attrs {
		if a.Type == attrType {
			return a, true
		}
	}
	return packet.Attribute{}, false
}

func findWxccsAttrs(attrs []packet.Attribute, attrType byte) [][]byte {
	var out [][]byte
	for _, a := range attrs {
		if a.Type == attrType {
			out = append(out, a.Value)
		}
	}
	return out
}

func assertWxccsStandardReplyAttrs(t *testing.T, attrs []packet.Attribute) {
	t.Helper()

	msgAttr, ok := findWxccsAttr(attrs, types.AttrReplyMessage)
	require.True(t, ok, "missing Reply-Message attribute")
	msg, err := msgAttr.String()
	require.NoError(t, err)
	assert.Equal(t, testReplyMsg, msg)

	fltAttr, ok := findWxccsAttr(attrs, types.AttrFilterID)
	require.True(t, ok, "missing Filter-ID attribute")
	flt, err := fltAttr.String()
	require.NoError(t, err)
	assert.Equal(t, testFilterID, flt)

	clsAttr, ok := findWxccsAttr(attrs, types.AttrClass)
	require.True(t, ok, "missing Class attribute")
	assert.Equal(t, []byte(testClass), clsAttr.Value)

	stAttr, ok := findWxccsAttr(attrs, types.AttrSessionTimeout)
	require.True(t, ok, "missing Session-Timeout attribute")
	st, err := stAttr.Integer()
	require.NoError(t, err)
	assert.Equal(t, testSessionTimeout, st)
}

func TestWxccsRadiusUDPInterop(t *testing.T) {
	t.Run("pap_accept_and_reject", func(t *testing.T) {
		srv := newTestServer(t)
		c := newWxccsUDPClient(t, srv.Addr, testSecret, client.Config{})

		acceptReq := protocol.NewAccessRequest().PAP(testUser, testPass).Build()
		resp, err := c.Authenticate(t.Context(), acceptReq)
		require.NoError(t, err)
		assert.Equal(t, types.AccessAccept, resp.Code)
		assertWxccsStandardReplyAttrs(t, resp.Attributes)

		rejectReq := protocol.NewAccessRequest().PAP(testUser, "wrong-pass").Build()
		rejectResp, err := c.Authenticate(t.Context(), rejectReq)
		require.NoError(t, err)
		assert.Equal(t, types.AccessReject, rejectResp.Code)
	})

	t.Run("pap_multiblock_password", func(t *testing.T) {
		const (
			pass16        = "0123456789abcdef"
			pass32        = "0123456789abcdef0123456789abcdef"
			pass37        = "0123456789abcdef0123456789abcdef12345"
			pass37WrongB3 = "0123456789abcdef0123456789abcdef1234X"
		)
		cases := []struct {
			name       string
			serverPass string
			clientPass string
			wantCode   types.Code
		}{
			{"16_byte_boundary", pass16, pass16, types.AccessAccept},
			{"32_byte_boundary", pass32, pass32, types.AccessAccept},
			{"37_byte_multiblock", pass37, pass37, types.AccessAccept},
			{"37_byte_wrong_third_block", pass37, pass37WrongB3, types.AccessReject},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				srv := newTestServer(t)
				srv.SetUser(testUser, tc.serverPass, testReplyAttrs()...)
				c := newWxccsUDPClient(t, srv.Addr, testSecret, client.Config{})

				req := protocol.NewAccessRequest().PAP(testUser, tc.clientPass).Build()
				resp, err := c.Authenticate(t.Context(), req)
				require.NoError(t, err)
				assert.Equal(t, tc.wantCode, resp.Code)
				if tc.wantCode == types.AccessAccept {
					assertWxccsStandardReplyAttrs(t, resp.Attributes)
				}
			})
		}
	})

	t.Run("chap_explicit_challenge", func(t *testing.T) {
		srv := newTestServer(t)
		c := newWxccsUDPClient(t, srv.Addr, testSecret, client.Config{})

		challenge := []byte("0123456789abcdef")
		okReq := protocol.NewAccessRequest().
			AttrString(types.AttrUserName, testUser).
			Attr(packet.NewOctets(types.AttrCHAPChallenge, challenge)).
			Attr(packet.NewOctets(types.AttrCHAPPassword, chapPassword(0x05, testPass, challenge))).
			Build()

		resp, err := c.Authenticate(t.Context(), okReq)
		require.NoError(t, err)
		assert.Equal(t, types.AccessAccept, resp.Code)
		assertWxccsStandardReplyAttrs(t, resp.Attributes)

		badReq := protocol.NewAccessRequest().
			AttrString(types.AttrUserName, testUser).
			Attr(packet.NewOctets(types.AttrCHAPChallenge, challenge)).
			Attr(packet.NewOctets(types.AttrCHAPPassword, chapPassword(0x06, "wrong-pass", challenge))).
			Build()

		badResp, err := c.Authenticate(t.Context(), badReq)
		require.NoError(t, err)
		assert.Equal(t, types.AccessReject, badResp.Code)
	})

	t.Run("access_challenge_and_proxy_state", func(t *testing.T) {
		srv := newTestServer(t)
		srv.SetOnPacket(func(ex *radiustest.Exchange) {
			ex.Challenge([]byte("otp-state-1"), radiustest.StringAttr(radiustest.AttrReplyMessage, "enter otp"))
		})
		c := newWxccsUDPClient(t, srv.Addr, testSecret, client.Config{})

		req := protocol.NewAccessRequest().
			PAP(testUser, testPass).
			Attr(packet.NewOctets(types.AttrProxyState, []byte("proxy-1"))).
			Attr(packet.NewOctets(types.AttrProxyState, []byte("proxy-2"))).
			Build()

		resp, err := c.Authenticate(t.Context(), req)
		require.NoError(t, err)
		assert.Equal(t, types.AccessChallenge, resp.Code)

		stateAttr, ok := findWxccsAttr(resp.Attributes, types.AttrState)
		require.True(t, ok, "missing State attribute")
		assert.Equal(t, []byte("otp-state-1"), stateAttr.Value)

		msgAttr, ok := findWxccsAttr(resp.Attributes, types.AttrReplyMessage)
		require.True(t, ok, "missing Reply-Message attribute")
		msg, err := msgAttr.String()
		require.NoError(t, err)
		assert.Equal(t, "enter otp", msg)

		assert.Equal(t, [][]byte{[]byte("proxy-1"), []byte("proxy-2")}, findWxccsAttrs(resp.Attributes, types.AttrProxyState))
	})

	t.Run("accounting_start_and_stop", func(t *testing.T) {
		srv := newTestServer(t)
		c := newWxccsUDPClient(t, srv.Addr, testSecret, client.Config{})

		for _, status := range []uint32{wxccsAcctStatusStart, wxccsAcctStatusStop} {
			req := protocol.NewAccountingRequest().
				AttrString(types.AttrUserName, testUser).
				AttrInteger(types.AttrAcctStatusType, status).
				AttrString(types.AttrAcctSessionID, "wxccs-sess-1").
				Build()
			resp, err := c.Account(t.Context(), req)
			require.NoError(t, err)
			assert.Equal(t, types.AccountingResponse, resp.Code)
		}
		assert.Equal(t, 2, srv.RequestCount())
		assert.Len(t, srv.Requests(), 2)
	})

	t.Run("coa_ack_and_nak", func(t *testing.T) {
		srv := newTestServer(t)
		var sawMA atomic.Bool
		srv.SetOnPacket(func(ex *radiustest.Exchange) {
			if _, ok := ex.Request.Get(radiustest.AttrMessageAuthenticator); ok {
				sawMA.Store(true)
			}
			// github.com/wxccs/radius v1.1.0 packet.VerifyMessageAuthenticator zeroes
			// bytes 4..20 on reply packets instead of substituting the Request Authenticator
			// required by RFC 5176 §3.5 / RFC 2869 §5.14. Disable reply Message-Authenticator
			// here while still verifying the client's signed CoA-Request Message-Authenticator.
			ex.SignMessageAuth = false
		})
		c := newWxccsUDPClient(t, srv.Addr, testSecret, client.Config{})

		coaReq := protocol.NewCoARequest().
			AttrString(types.AttrUserName, testUser).
			AttrInteger(types.AttrSessionTimeout, 1200).
			Attr(packet.NewOctets(types.AttrProxyState, []byte("coa-ps-1"))).
			Build()

		ackResp, err := c.SendCoA(t.Context(), coaReq)
		require.NoError(t, err)
		assert.Equal(t, types.CoAACK, ackResp.Code)
		assert.True(t, sawMA.Load(), "server did not observe verified Message-Authenticator on CoA-Request")
		assert.Equal(t, [][]byte{[]byte("coa-ps-1")}, findWxccsAttrs(ackResp.Attributes, types.AttrProxyState))

		srv.SetOnPacket(func(ex *radiustest.Exchange) {
			ex.SignMessageAuth = false
			ex.CoANAK(
				radiustest.ErrorCauseAdministrativelyProhibited,
				radiustest.StringAttr(radiustest.AttrReplyMessage, "policy denied"),
			)
		})

		nakResp, err := c.SendCoA(t.Context(), coaReq)
		require.NoError(t, err)
		assert.Equal(t, types.CoANAK, nakResp.Code)

		ecAttr, ok := findWxccsAttr(nakResp.Attributes, types.AttrErrorCause)
		require.True(t, ok, "missing Error-Cause attribute on CoA-NAK")
		ec, err := ecAttr.Integer()
		require.NoError(t, err)
		assert.Equal(t, radiustest.ErrorCauseAdministrativelyProhibited, ec)

		msgAttr, ok := findWxccsAttr(nakResp.Attributes, types.AttrReplyMessage)
		require.True(t, ok, "missing Reply-Message on CoA-NAK")
		msg, err := msgAttr.String()
		require.NoError(t, err)
		assert.Equal(t, "policy denied", msg)
	})

	t.Run("disconnect_wrong_code_rejected_by_server", func(t *testing.T) {
		// github.com/wxccs/radius v1.1.0 defines types.DisconnectRequest = 46
		// (DisconnectACK = 47, DisconnectNAK = 48) instead of RFC 5176 §2.1 codes
		// 40/41/42 (46..48 are IANA Resource-Free/Resource-Query codes), and
		// packet.Marshal rejects code 40 with ErrInvalidCode. Verify radiustest
		// cleanly discards the non-RFC code 46 without recording a verified request.
		assert.Equal(t, types.Code(46), types.DisconnectRequest)

		srv := newTestServer(t)
		c := newWxccsUDPClient(t, srv.Addr, testSecret, client.Config{
			Retransmit: protocol.RetransmitPolicy{MaxAttempts: 1},
		})

		discReq := protocol.NewDisconnectRequest().
			AttrString(types.AttrUserName, testUser).
			AttrString(types.AttrAcctSessionID, "wxccs-disc-1").
			Build()

		ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
		defer cancel()
		_, err := c.SendDisconnect(ctx, discReq)
		require.Error(t, err)
		assert.GreaterOrEqual(t, srv.RequestCount(), 1)
		assert.Empty(t, srv.Requests())
	})

	t.Run("message_authenticator_enforcement", func(t *testing.T) {
		srv := newTestServer(t)
		srv.SetRequireMessageAuthenticator(true)

		c := newWxccsUDPClient(t, srv.Addr, testSecret, client.Config{
			Retransmit: protocol.RetransmitPolicy{MaxAttempts: 1},
		})

		unsignedReq := protocol.NewAccessRequest().PAP(testUser, testPass).Build()
		dropCtx, dropCancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
		_, err := c.Authenticate(dropCtx, unsignedReq)
		dropCancel()
		require.Error(t, err)
		assert.GreaterOrEqual(t, srv.RequestCount(), 1)
		assert.Empty(t, srv.Requests())

		reqAuth, err := protocol.NewAccessRequestAuthenticator()
		require.NoError(t, err)
		signedPkt := &packet.Packet{
			Code:          types.AccessRequest,
			Identifier:    0x21,
			Authenticator: reqAuth,
			Attributes: []packet.Attribute{
				packet.NewOctets(types.AttrMessageAuthenticator, make([]byte, 16)),
				packet.NewString(types.AttrUserName, testUser),
				packet.NewString(types.AttrUserPassword, testPass),
			},
		}
		rawReq, err := signedPkt.Marshal([]byte(testSecret))
		require.NoError(t, err)

		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		rawResp, err := c.Transport().Exchange(ctx, rawReq)
		cancel()
		require.NoError(t, err)
		require.NoError(t, packet.VerifyResponseAuthenticator(rawResp, reqAuth, []byte(testSecret)))
		require.NoError(t, verifyMessageAuth(rawResp, reqAuth, []byte(testSecret)))

		var parsedResp packet.Packet
		require.NoError(t, parsedResp.Unmarshal(rawResp, []byte(testSecret)))
		assert.Equal(t, types.AccessAccept, parsedResp.Code)
		assertWxccsStandardReplyAttrs(t, parsedResp.Attributes)

		// Disable reply Message-Authenticator due to wxccs/radius v1.1.0's
		// VerifyMessageAuthenticator bug (zeroes bytes 4..20 on reply packets).
		var sawMA, sawAuth atomic.Bool
		srv.SetOnPacket(func(ex *radiustest.Exchange) {
			if _, ok := ex.Request.Get(radiustest.AttrMessageAuthenticator); ok {
				sawMA.Store(true)
			}
			if ex.Authenticated {
				sawAuth.Store(true)
			}
			ex.SignMessageAuth = false
		})

		eapSignedReq := protocol.NewAccessRequest().PAP(testUser, testPass).EAP().Build()
		authResp, err := c.Authenticate(t.Context(), eapSignedReq)
		require.NoError(t, err)
		assert.Equal(t, types.AccessAccept, authResp.Code)
		assert.True(t, sawMA.Load(), "server did not observe Message-Authenticator on AuthEAP request")
		assert.True(t, sawAuth.Load(), "server did not authenticate PAP credentials alongside Message-Authenticator")
		assertWxccsStandardReplyAttrs(t, authResp.Attributes)
	})

	t.Run("fault_drop_first_retransmit_and_secret_mismatch", func(t *testing.T) {
		srv := newTestServer(t)
		srv.SetOnPacket(func(ex *radiustest.Exchange) {
			if ex.Seq == 1 {
				ex.Drop()
			}
		})

		c := newWxccsUDPClient(t, srv.Addr, testSecret, client.Config{
			Timeout: 5 * time.Second,
			Retransmit: protocol.RetransmitPolicy{
				MaxAttempts: 3,
				Initial:     30 * time.Millisecond,
				Max:         100 * time.Millisecond,
				Jitter:      0,
			},
		})

		req := protocol.NewAccessRequest().PAP(testUser, testPass).Build()
		resp, err := c.Authenticate(t.Context(), req)
		require.NoError(t, err)
		assert.Equal(t, types.AccessAccept, resp.Code)
		assertWxccsStandardReplyAttrs(t, resp.Attributes)

		reqs := srv.Requests()
		require.Len(t, reqs, 2)
		assert.True(t, reqs[0].Dropped)
		assert.False(t, reqs[1].Dropped)
		assert.Equal(t, reqs[0].Packet.Identifier, reqs[1].Packet.Identifier, "RFC 2865 §2.5 retransmit must reuse Identifier")
		assert.Equal(t, reqs[0].Packet.Authenticator, reqs[1].Packet.Authenticator, "RFC 2865 §2.5 retransmit must reuse Request Authenticator")

		srv.SetOnPacket(func(ex *radiustest.Exchange) {
			ex.ResponseSecret = wrongSecret
		})
		oneShot := newWxccsUDPClient(t, srv.Addr, testSecret, client.Config{
			Retransmit: protocol.RetransmitPolicy{MaxAttempts: 1},
		})
		_, err = oneShot.Authenticate(t.Context(), protocol.NewAccessRequest().PAP(testUser, testPass).Build())
		require.ErrorIs(t, err, radiuserrors.ErrAuthenticatorMismatch)
	})
}

func TestWxccsRadiusTCPInterop(t *testing.T) {
	srv := radiustest.NewTCPServer(t, testSecret)
	srv.SetUser(testUser, testPass, testReplyAttrs()...)

	c := newWxccsTCPClient(t, srv.Addr, testSecret, client.Config{})

	authResp, err := c.Authenticate(t.Context(), protocol.NewAccessRequest().PAP(testUser, testPass).Build())
	require.NoError(t, err)
	assert.Equal(t, types.AccessAccept, authResp.Code)
	assertWxccsStandardReplyAttrs(t, authResp.Attributes)

	for _, status := range []uint32{wxccsAcctStatusStart, wxccsAcctStatusStop} {
		acctReq := protocol.NewAccountingRequest().
			AttrString(types.AttrUserName, testUser).
			AttrInteger(types.AttrAcctStatusType, status).
			AttrString(types.AttrAcctSessionID, "wxccs-tcp-sess-1").
			Build()
		acctResp, err := c.Account(t.Context(), acctReq)
		require.NoError(t, err)
		assert.Equal(t, types.AccountingResponse, acctResp.Code)
	}

	reqs := srv.Requests()
	require.Len(t, reqs, 3)
	for i, r := range reqs {
		assert.Equal(t, "tcp", r.Network, "request %d network", i)
		assert.Equal(t, reqs[0].RemoteAddr, r.RemoteAddr, "request %d should reuse persistent TCP connection", i)
	}
}

func TestWxccsRadSecTLSInterop(t *testing.T) {
	t.Run("persistent_tls_sequential_requests", func(t *testing.T) {
		srv := radiustest.NewTLSServer(t)
		srv.SetUser(testUser, testPass, testReplyAttrs()...)

		var sawCoAMA atomic.Bool
		srv.SetOnPacket(func(ex *radiustest.Exchange) {
			if ex.Request.Code == radiustest.CodeCoARequest {
				if _, ok := ex.Request.Get(radiustest.AttrMessageAuthenticator); ok {
					sawCoAMA.Store(true)
				}
				// See TestWxccsRadiusUDPInterop/coa_ack_and_nak for wxccs/radius v1.1.0
				// reply Message-Authenticator verification bug.
				ex.SignMessageAuth = false
			}
		})

		c := newWxccsTLSClient(t, srv.Addr, radiustest.DefaultRadSecSecret, srv.ClientTLSConfig())

		authResp, err := c.Authenticate(t.Context(), protocol.NewAccessRequest().PAP(testUser, testPass).Build())
		require.NoError(t, err)
		assert.Equal(t, types.AccessAccept, authResp.Code)
		assertWxccsStandardReplyAttrs(t, authResp.Attributes)

		acctReq := protocol.NewAccountingRequest().
			AttrString(types.AttrUserName, testUser).
			AttrInteger(types.AttrAcctStatusType, wxccsAcctStatusStart).
			AttrString(types.AttrAcctSessionID, "wxccs-radsec-sess-1").
			Build()
		acctResp, err := c.Account(t.Context(), acctReq)
		require.NoError(t, err)
		assert.Equal(t, types.AccountingResponse, acctResp.Code)

		coaReq := protocol.NewCoARequest().
			AttrString(types.AttrUserName, testUser).
			AttrInteger(types.AttrSessionTimeout, 1800).
			Build()
		coaResp, err := c.SendCoA(t.Context(), coaReq)
		require.NoError(t, err)
		assert.Equal(t, types.CoAACK, coaResp.Code)
		assert.True(t, sawCoAMA.Load(), "server did not observe verified Message-Authenticator on RadSec CoA-Request")

		reqs := srv.Requests()
		require.Len(t, reqs, 3)
		for i, r := range reqs {
			assert.Equal(t, "tls", r.Network, "request %d network", i)
			require.NotNil(t, r.TLS, "request %d TLS state", i)
			assert.Equal(t, reqs[0].RemoteAddr, r.RemoteAddr, "request %d should reuse persistent TLS stream", i)
		}
	})

	t.Run("mtls_client_cert_and_rejection", func(t *testing.T) {
		srv := radiustest.NewMTLSServer(t)
		srv.SetUser(testUser, testPass, testReplyAttrs()...)

		clientCert := srv.IssueClientCert("wxccs-radsec-client")
		tlsCfg := srv.ClientTLSConfig()
		tlsCfg.Certificates = []tls.Certificate{clientCert}

		c := newWxccsTLSClient(t, srv.Addr, radiustest.DefaultRadSecSecret, tlsCfg)
		resp, err := c.Authenticate(t.Context(), protocol.NewAccessRequest().PAP(testUser, testPass).Build())
		require.NoError(t, err)
		assert.Equal(t, types.AccessAccept, resp.Code)
		assertWxccsStandardReplyAttrs(t, resp.Attributes)

		reqs := srv.Requests()
		require.Len(t, reqs, 1)
		assert.Equal(t, "tls", reqs[0].Network)
		require.NotNil(t, reqs[0].TLS)
		require.Len(t, reqs[0].TLS.PeerCertificates, 1)
		assert.Equal(t, "wxccs-radsec-client", reqs[0].TLS.PeerCertificates[0].Subject.CommonName)

		// Under TLS 1.3 the server's certificate_required alert may arrive on
		// the first read after DialTLS returns, so handle both DialTLS and
		// first-Exchange rejection while ensuring neither fails by timeout.
		noCertCfg := srv.ClientTLSConfig()
		noCertCfg.Certificates = nil
		tcpAddr, err := net.ResolveTCPAddr("tcp", srv.Addr)
		require.NoError(t, err)

		noCertTr, dialErr := transport.DialTLS("tcp", tcpAddr, noCertCfg)
		if dialErr != nil {
			var ne net.Error
			assert.False(t, errors.As(dialErr, &ne) && ne.Timeout(), "expected TLS handshake rejection, got timeout: %v", dialErr)
		} else {
			t.Cleanup(func() { _ = noCertTr.Close() })
			noCertClient := protocol.NewClient(
				noCertTr,
				[]byte(radiustest.DefaultRadSecSecret),
				protocol.WithRetransmitPolicy(protocol.RetransmitPolicy{MaxAttempts: 1}),
			)
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			_, exchErr := noCertClient.Authenticate(ctx, protocol.NewAccessRequest().PAP(testUser, testPass).Build())
			cancel()
			require.Error(t, exchErr, "expected mTLS server to reject client without certificate")
			assert.NotErrorIs(t, exchErr, context.DeadlineExceeded)
			assert.NotErrorIs(t, exchErr, radiuserrors.ErrTimeout)
		}
		assert.Len(t, srv.Requests(), 1, "rejected mTLS client must not record a RADIUS request")
	})
}
