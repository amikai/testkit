package radius_test

import (
	"context"
	"encoding/hex"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"layeh.com/radius"
	"layeh.com/radius/rfc2865"
	"layeh.com/radius/rfc2866"
	"layeh.com/radius/rfc2869"
	"layeh.com/radius/vendors/microsoft"

	"github.com/amikai/testkit/radiustest"
)

func mustDecodeHex16(t *testing.T, s string) [16]byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	require.NoError(t, err)
	require.Len(t, b, 16)
	var out [16]byte
	copy(out[:], b)
	return out
}

func TestMSCHAPv2KnownVector(t *testing.T) {
	ex := mschapv2Exchange{
		UserName:      "User",
		Password:      "clientPass",
		Ident:         0x2a,
		AuthChallenge: mustDecodeHex16(t, "5b5d7c7d7b3f2f3e3c2c602132262628"),
		PeerChallenge: mustDecodeHex16(t, "21402324255e262a28295f2b3a337c7e"),
	}

	resp := ex.MSCHAP2ResponseAttr()
	require.Len(t, resp, 50)
	assert.Equal(t, byte(0x2a), resp[0])
	assert.Equal(t, byte(0), resp[1])
	assert.Equal(t, ex.PeerChallenge[:], resp[2:18])
	assert.Equal(t, make([]byte, 8), resp[18:26])
	assert.Equal(t, "82309ecd8d708b5ea08faa3981cd83544233114a3d85d6df", hex.EncodeToString(resp[26:50]))

	wantSuccess := append([]byte{0x2a}, "S=407A5589115FD0D6209F510FE9C04566932CDA56"...)
	require.NoError(t, ex.VerifySuccess(wantSuccess))

	badIdent := append([]byte{0x2b}, "S=407A5589115FD0D6209F510FE9C04566932CDA56"...)
	require.Error(t, ex.VerifySuccess(badIdent))

	badDigest := append([]byte{0x2a}, "S=0000000000000000000000000000000000000000"...)
	require.Error(t, ex.VerifySuccess(badDigest))
}

func newLayehClient() *radius.Client {
	return &radius.Client{
		Retry:           500 * time.Millisecond,
		MaxPacketErrors: 1,
	}
}

func assertStandardReplyAttrs(t *testing.T, resp *radius.Packet) {
	t.Helper()
	msg, err := rfc2865.ReplyMessage_LookupString(resp)
	require.NoError(t, err)
	assert.Equal(t, testReplyMsg, msg)

	flt, err := rfc2865.FilterID_LookupString(resp)
	require.NoError(t, err)
	assert.Equal(t, testFilterID, flt)

	cls, err := rfc2865.Class_Lookup(resp)
	require.NoError(t, err)
	assert.Equal(t, []byte(testClass), cls)

	st, err := rfc2865.SessionTimeout_Lookup(resp)
	require.NoError(t, err)
	assert.Equal(t, rfc2865.SessionTimeout(testSessionTimeout), st)
}

func TestLayehRadiusInterop(t *testing.T) {
	t.Run("pap_accept", func(t *testing.T) {
		srv := newTestServer(t)
		req := radius.New(radius.CodeAccessRequest, []byte(testSecret))
		require.NoError(t, rfc2865.UserName_SetString(req, testUser))
		require.NoError(t, rfc2865.UserPassword_SetString(req, testPass))

		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		resp, err := newLayehClient().Exchange(ctx, req, srv.Addr)
		require.NoError(t, err)
		assert.Equal(t, radius.CodeAccessAccept, resp.Code)
		assertStandardReplyAttrs(t, resp)
	})

	t.Run("pap_reject", func(t *testing.T) {
		srv := newTestServer(t)
		req := radius.New(radius.CodeAccessRequest, []byte(testSecret))
		require.NoError(t, rfc2865.UserName_SetString(req, testUser))
		require.NoError(t, rfc2865.UserPassword_SetString(req, "wrong-pass"))

		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		resp, err := newLayehClient().Exchange(ctx, req, srv.Addr)
		require.NoError(t, err)
		assert.Equal(t, radius.CodeAccessReject, resp.Code)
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
			wantCode   radius.Code
		}{
			{"16_byte_boundary", pass16, pass16, radius.CodeAccessAccept},
			{"32_byte_boundary", pass32, pass32, radius.CodeAccessAccept},
			{"37_byte_multiblock", pass37, pass37, radius.CodeAccessAccept},
			{"37_byte_wrong_third_block", pass37, pass37WrongB3, radius.CodeAccessReject},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				srv := newTestServer(t)
				srv.SetUser(testUser, tc.serverPass, testReplyAttrs()...)

				req := radius.New(radius.CodeAccessRequest, []byte(testSecret))
				require.NoError(t, rfc2865.UserName_SetString(req, testUser))
				require.NoError(t, rfc2865.UserPassword_SetString(req, tc.clientPass))

				ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
				defer cancel()
				resp, err := newLayehClient().Exchange(ctx, req, srv.Addr)
				require.NoError(t, err)
				assert.Equal(t, tc.wantCode, resp.Code)
				if tc.wantCode == radius.CodeAccessAccept {
					assertStandardReplyAttrs(t, resp)
				}
			})
		}
	})

	t.Run("chap_explicit_challenge", func(t *testing.T) {
		srv := newTestServer(t)
		req := radius.New(radius.CodeAccessRequest, []byte(testSecret))
		require.NoError(t, rfc2865.UserName_SetString(req, testUser))

		challenge := []byte("0123456789abcdef")
		require.NoError(t, rfc2865.CHAPChallenge_Set(req, challenge))
		require.NoError(t, rfc2865.CHAPPassword_Set(req, chapPassword(0x05, testPass, challenge)))

		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		resp, err := newLayehClient().Exchange(ctx, req, srv.Addr)
		require.NoError(t, err)
		assert.Equal(t, radius.CodeAccessAccept, resp.Code)
		assertStandardReplyAttrs(t, resp)
	})

	t.Run("chap_authenticator_fallback", func(t *testing.T) {
		srv := newTestServer(t)
		req := radius.New(radius.CodeAccessRequest, []byte(testSecret))
		require.NoError(t, rfc2865.UserName_SetString(req, testUser))

		require.NoError(t, rfc2865.CHAPPassword_Set(req, chapPassword(0x09, testPass, req.Authenticator[:])))

		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		resp, err := newLayehClient().Exchange(ctx, req, srv.Addr)
		require.NoError(t, err)
		assert.Equal(t, radius.CodeAccessAccept, resp.Code)
		assertStandardReplyAttrs(t, resp)
	})

	msCases := []struct {
		name       string
		user       string
		serverPass string
		clientPass string
		wantCode   radius.Code
	}{
		{"mschapv2_bare_user", testUser, testPass, testPass, radius.CodeAccessAccept},
		{"mschapv2_domain_prefix", `CORP\` + testUser, testPass, testPass, radius.CodeAccessAccept},
		{"mschapv2_wrong_password", testUser, testPass, "wrong-pass", radius.CodeAccessReject},
		{"mschapv2_unicode_password", testUser, unicodePass, unicodePass, radius.CodeAccessAccept},
		{"mschapv2_unicode_domain_prefix", `CORP\` + testUser, unicodePass, unicodePass, radius.CodeAccessAccept},
		{"mschapv2_unicode_wrong_password", testUser, unicodePass, "pässwörd-密碼-124", radius.CodeAccessReject},
	}
	for _, tc := range msCases {
		t.Run(tc.name, func(t *testing.T) {
			srv := newTestServer(t)
			srv.SetUser(tc.user, tc.serverPass, testReplyAttrs()...)
			ex := mschapv2Exchange{
				UserName:      tc.user,
				Password:      tc.clientPass,
				Ident:         0x11,
				AuthChallenge: mustDecodeHex16(t, "101112131415161718191a1b1c1d1e1f"),
				PeerChallenge: mustDecodeHex16(t, "202122232425262728292a2b2c2d2e2f"),
			}

			req := radius.New(radius.CodeAccessRequest, []byte(testSecret))
			require.NoError(t, rfc2865.UserName_SetString(req, tc.user))
			require.NoError(t, microsoft.MSCHAPChallenge_Set(req, ex.MSCHAPChallengeAttr()))
			require.NoError(t, microsoft.MSCHAP2Response_Set(req, ex.MSCHAP2ResponseAttr()))

			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			resp, err := newLayehClient().Exchange(ctx, req, srv.Addr)
			require.NoError(t, err)
			assert.Equal(t, tc.wantCode, resp.Code)

			if tc.wantCode == radius.CodeAccessAccept {
				successAttr, err := microsoft.MSCHAP2Success_Lookup(resp)
				require.NoError(t, err)
				require.NoError(t, ex.VerifySuccess(successAttr))
				assertStandardReplyAttrs(t, resp)
			} else {
				_, err := microsoft.MSCHAP2Success_Lookup(resp)
				require.ErrorIs(t, err, radius.ErrNoAttribute)
			}
		})
	}

	t.Run("accounting_start_and_stop", func(t *testing.T) {
		srv := newTestServer(t)
		client := newLayehClient()

		for _, status := range []rfc2866.AcctStatusType{
			rfc2866.AcctStatusType_Value_Start,
			rfc2866.AcctStatusType_Value_Stop,
		} {
			req := radius.New(radius.CodeAccountingRequest, []byte(testSecret))
			require.NoError(t, rfc2865.UserName_SetString(req, testUser))
			require.NoError(t, rfc2866.AcctStatusType_Set(req, status))
			require.NoError(t, rfc2866.AcctSessionID_SetString(req, "sess-1"))

			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			resp, err := client.Exchange(ctx, req, srv.Addr)
			cancel()
			require.NoError(t, err)
			assert.Equal(t, radius.CodeAccountingResponse, resp.Code)
		}
		assert.Equal(t, 2, srv.RequestCount())
	})

	t.Run("access_challenge_and_proxy_state_order", func(t *testing.T) {
		srv := newTestServer(t)
		srv.SetOnPacket(func(ex *radiustest.Exchange) {
			ex.Challenge([]byte("otp-state-1"), radiustest.StringAttr(radiustest.AttrReplyMessage, "enter otp"))
		})

		req := radius.New(radius.CodeAccessRequest, []byte(testSecret))
		require.NoError(t, rfc2865.UserName_SetString(req, testUser))
		require.NoError(t, rfc2865.UserPassword_SetString(req, testPass))
		require.NoError(t, rfc2865.ProxyState_Add(req, []byte("proxy-1")))
		require.NoError(t, rfc2865.ProxyState_Add(req, []byte("proxy-2")))

		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		resp, err := newLayehClient().Exchange(ctx, req, srv.Addr)
		require.NoError(t, err)
		assert.Equal(t, radius.CodeAccessChallenge, resp.Code)

		state, err := rfc2865.State_Lookup(resp)
		require.NoError(t, err)
		assert.Equal(t, []byte("otp-state-1"), state)

		msg, err := rfc2865.ReplyMessage_LookupString(resp)
		require.NoError(t, err)
		assert.Equal(t, "enter otp", msg)

		states, err := rfc2865.ProxyState_Gets(resp)
		require.NoError(t, err)
		assert.Equal(t, [][]byte{[]byte("proxy-1"), []byte("proxy-2")}, states)
	})

	t.Run("blast_radius_message_authenticator", func(t *testing.T) {
		srv := newTestServer(t)
		srv.SetRequireMessageAuthenticator(true)
		client := newLayehClient()

		unsigned := radius.New(radius.CodeAccessRequest, []byte(testSecret))
		require.NoError(t, rfc2865.UserName_SetString(unsigned, testUser))
		require.NoError(t, rfc2865.UserPassword_SetString(unsigned, testPass))

		dropCtx, dropCancel := context.WithTimeout(t.Context(), 250*time.Millisecond)
		defer dropCancel()
		_, err := client.Exchange(dropCtx, unsigned, srv.Addr)
		require.ErrorIs(t, err, context.DeadlineExceeded)
		assert.GreaterOrEqual(t, srv.RequestCount(), 1)

		signed := radius.New(radius.CodeAccessRequest, []byte(testSecret))
		require.NoError(t, rfc2865.UserName_SetString(signed, testUser))
		require.NoError(t, rfc2865.UserPassword_SetString(signed, testPass))
		require.NoError(t, signMessageAuth(signed, []byte(testSecret)))

		okCtx, okCancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer okCancel()
		resp, err := client.Exchange(okCtx, signed, srv.Addr)
		require.NoError(t, err)
		assert.Equal(t, radius.CodeAccessAccept, resp.Code)
		require.NotEmpty(t, resp.Attributes)
		assert.Equal(t, rfc2869.MessageAuthenticator_Type, resp.Attributes[0].Type)

		rawResp, err := resp.MarshalBinary()
		require.NoError(t, err)
		require.NoError(t, verifyMessageAuth(rawResp, signed.Authenticator, []byte(testSecret)))
	})

	t.Run("response_secret_mismatch", func(t *testing.T) {
		srv := newTestServer(t)
		srv.SetOnPacket(func(ex *radiustest.Exchange) {
			ex.ResponseSecret = wrongSecret
		})

		req := radius.New(radius.CodeAccessRequest, []byte(testSecret))
		require.NoError(t, rfc2865.UserName_SetString(req, testUser))
		require.NoError(t, rfc2865.UserPassword_SetString(req, testPass))

		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		_, err := newLayehClient().Exchange(ctx, req, srv.Addr)
		var nonAuth *radius.NonAuthenticResponseError
		require.ErrorAs(t, err, &nonAuth)
	})

	t.Run("accounting_message_authenticator", func(t *testing.T) {
		srv := newTestServer(t)
		req := radius.New(radius.CodeAccountingRequest, []byte(testSecret))
		require.NoError(t, rfc2865.UserName_SetString(req, testUser))
		require.NoError(t, rfc2866.AcctStatusType_Set(req, rfc2866.AcctStatusType_Value_Start))
		require.NoError(t, rfc2866.AcctSessionID_SetString(req, "sess-ma-1"))
		require.NoError(t, signMessageAuth(req, []byte(testSecret)))

		reqWire, err := req.Encode()
		require.NoError(t, err)
		var reqAuth [16]byte
		copy(reqAuth[:], reqWire[4:20])

		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		resp, err := newLayehClient().Exchange(ctx, req, srv.Addr)
		require.NoError(t, err)
		assert.Equal(t, radius.CodeAccountingResponse, resp.Code)
		require.NotEmpty(t, resp.Attributes)
		assert.Equal(t, rfc2869.MessageAuthenticator_Type, resp.Attributes[0].Type)

		rawResp, err := resp.MarshalBinary()
		require.NoError(t, err)
		require.NoError(t, verifyMessageAuth(rawResp, reqAuth, []byte(testSecret)))
	})

	t.Run("concurrent_burst", func(t *testing.T) {
		srv := newTestServer(t)
		client := newLayehClient()

		const workers = 16
		start := make(chan struct{})
		errs := make(chan error, workers)
		var wg sync.WaitGroup

		for i := range workers {
			wg.Add(1)
			go func(id int) {
				defer wg.Done()
				<-start

				ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
				defer cancel()

				reqCode := radius.CodeAccessRequest
				wantCode := radius.CodeAccessAccept
				if id%4 == 3 {
					reqCode = radius.CodeAccountingRequest
					wantCode = radius.CodeAccountingResponse
				}
				req := radius.New(reqCode, []byte(testSecret))
				if err := rfc2865.UserName_SetString(req, testUser); err != nil {
					errs <- err
					return
				}

				var verifyResp func(*radius.Packet) error
				switch id % 4 {
				case 0:
					if err := rfc2865.UserPassword_SetString(req, testPass); err != nil {
						errs <- err
						return
					}
				case 1:
					challenge := []byte("burst-chap-chall")
					if err := rfc2865.CHAPChallenge_Set(req, challenge); err != nil {
						errs <- err
						return
					}
					if err := rfc2865.CHAPPassword_Set(req, chapPassword(byte(id), testPass, challenge)); err != nil {
						errs <- err
						return
					}
				case 2:
					ex := mschapv2Exchange{
						UserName:      testUser,
						Password:      testPass,
						Ident:         byte(id),
						AuthChallenge: [16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, byte(id)},
						PeerChallenge: [16]byte{16, 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, byte(id)},
					}
					if err := microsoft.MSCHAPChallenge_Set(req, ex.MSCHAPChallengeAttr()); err != nil {
						errs <- err
						return
					}
					if err := microsoft.MSCHAP2Response_Set(req, ex.MSCHAP2ResponseAttr()); err != nil {
						errs <- err
						return
					}
					verifyResp = func(resp *radius.Packet) error {
						successAttr, err := microsoft.MSCHAP2Success_Lookup(resp)
						if err != nil {
							return fmt.Errorf("MS-CHAP2-Success missing: %w", err)
						}
						return ex.VerifySuccess(successAttr)
					}
				case 3:
					if err := rfc2866.AcctStatusType_Set(req, rfc2866.AcctStatusType_Value_InterimUpdate); err != nil {
						errs <- err
						return
					}
					if err := rfc2866.AcctSessionID_SetString(req, fmt.Sprintf("sess-%d", id)); err != nil {
						errs <- err
						return
					}
				}

				resp, err := client.Exchange(ctx, req, srv.Addr)
				if err != nil {
					errs <- fmt.Errorf("worker %d exchange: %w", id, err)
					return
				}
				if resp.Code != wantCode {
					errs <- fmt.Errorf("worker %d code = %v, want %v", id, resp.Code, wantCode)
					return
				}
				if wantCode == radius.CodeAccessAccept {
					msg, err := rfc2865.ReplyMessage_LookupString(resp)
					if err != nil || msg != testReplyMsg {
						errs <- fmt.Errorf("worker %d Reply-Message = (%q, %v)", id, msg, err)
						return
					}
				}
				if verifyResp != nil {
					if err := verifyResp(resp); err != nil {
						errs <- fmt.Errorf("worker %d verify: %w", id, err)
					}
				}
			}(i)
		}

		close(start)
		wg.Wait()
		close(errs)
		for err := range errs {
			require.NoError(t, err)
		}
		assert.Equal(t, workers, srv.RequestCount())
	})

	t.Run("delay_and_drop", func(t *testing.T) {
		srv := newTestServer(t)
		srv.SetDelay(40 * time.Millisecond)
		client := newLayehClient()

		req := radius.New(radius.CodeAccessRequest, []byte(testSecret))
		require.NoError(t, rfc2865.UserName_SetString(req, testUser))
		require.NoError(t, rfc2865.UserPassword_SetString(req, testPass))

		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		start := time.Now()
		resp, err := client.Exchange(ctx, req, srv.Addr)
		elapsed := time.Since(start)
		cancel()
		require.NoError(t, err)
		assert.Equal(t, radius.CodeAccessAccept, resp.Code)
		assert.GreaterOrEqual(t, elapsed, 35*time.Millisecond)

		srv.SetDelay(0)
		srv.SetOnPacket(func(ex *radiustest.Exchange) {
			ex.Drop()
		})
		dropCtx, dropCancel := context.WithTimeout(t.Context(), 250*time.Millisecond)
		defer dropCancel()
		_, err = client.Exchange(dropCtx, req, srv.Addr)
		require.ErrorIs(t, err, context.DeadlineExceeded)
		assert.GreaterOrEqual(t, srv.RequestCount(), 2)
	})

	t.Run("coa_disconnect_and_status_server_rfc5176", func(t *testing.T) {
		srv := newTestServer(t)
		client := newLayehClient()

		// 1. Default Disconnect-Request -> Disconnect-ACK + echoed Proxy-State.
		discReq := radius.New(radius.CodeDisconnectRequest, []byte(testSecret))
		require.NoError(t, rfc2865.UserName_SetString(discReq, testUser))
		require.NoError(t, rfc2866.AcctSessionID_SetString(discReq, "sess-disc-1"))
		require.NoError(t, rfc2865.ProxyState_Add(discReq, []byte("ps-d1")))
		require.NoError(t, signMessageAuth(discReq, []byte(testSecret)))

		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		discResp, err := client.Exchange(ctx, discReq, srv.Addr)
		cancel()
		require.NoError(t, err)
		assert.Equal(t, radius.CodeDisconnectACK, discResp.Code)
		ps, err := rfc2865.ProxyState_Gets(discResp)
		require.NoError(t, err)
		assert.Equal(t, [][]byte{[]byte("ps-d1")}, ps)

		// 2. CoA-Request -> CoA-ACK default, then CoA-NAK with Error-Cause 501.
		coaReq := radius.New(radius.CodeCoARequest, []byte(testSecret))
		require.NoError(t, rfc2865.UserName_SetString(coaReq, testUser))
		require.NoError(t, rfc2865.SessionTimeout_Set(coaReq, 1200))
		require.NoError(t, signMessageAuth(coaReq, []byte(testSecret)))

		ctx2, cancel2 := context.WithTimeout(t.Context(), 5*time.Second)
		coaResp, err := client.Exchange(ctx2, coaReq, srv.Addr)
		cancel2()
		require.NoError(t, err)
		assert.Equal(t, radius.CodeCoAACK, coaResp.Code)

		srv.SetOnPacket(func(ex *radiustest.Exchange) {
			switch ex.Request.Code {
			case radiustest.CodeCoARequest:
				ex.CoANAK(radiustest.ErrorCauseAdministrativelyProhibited,
					radiustest.StringAttr(radiustest.AttrReplyMessage, "policy denied"))
			case radiustest.CodeDisconnectRequest:
				ex.DisconnectNAK(radiustest.ErrorCauseSessionContextNotFound)
			}
		})

		ctx3, cancel3 := context.WithTimeout(t.Context(), 5*time.Second)
		coaNAK, err := client.Exchange(ctx3, coaReq, srv.Addr)
		cancel3()
		require.NoError(t, err)
		assert.Equal(t, radius.CodeCoANAK, coaNAK.Code)
		ecVal, err := radius.Integer(coaNAK.Get(radius.Type(radiustest.AttrErrorCause)))
		require.NoError(t, err)
		assert.Equal(t, radiustest.ErrorCauseAdministrativelyProhibited, ecVal)

		ctx4, cancel4 := context.WithTimeout(t.Context(), 5*time.Second)
		discNAK, err := client.Exchange(ctx4, discReq, srv.Addr)
		cancel4()
		require.NoError(t, err)
		assert.Equal(t, radius.CodeDisconnectNAK, discNAK.Code)
		ecDisc, err := radius.Integer(discNAK.Get(radius.Type(radiustest.AttrErrorCause)))
		require.NoError(t, err)
		assert.Equal(t, radiustest.ErrorCauseSessionContextNotFound, ecDisc)

		// 3. Status-Server -> Access-Accept.
		srv.SetOnPacket(nil)
		stReq := radius.New(radius.CodeStatusServer, []byte(testSecret))
		require.NoError(t, signMessageAuth(stReq, []byte(testSecret)))
		ctx5, cancel5 := context.WithTimeout(t.Context(), 5*time.Second)
		stResp, err := client.Exchange(ctx5, stReq, srv.Addr)
		cancel5()
		require.NoError(t, err)
		assert.Equal(t, radius.CodeAccessAccept, stResp.Code)
	})

	t.Run("tcp_and_radsec_tls_rfc6614_interop", func(t *testing.T) {
		// 1. Plaintext TCP via layeh.com/radius Client{Net: "tcp"}.
		tcpSrv := radiustest.NewTestTCPServer(t, testSecret)
		tcpSrv.SetUser(testUser, testPass, testReplyAttrs()...)
		tcpClient := &radius.Client{
			Net:             "tcp",
			Retry:           500 * time.Millisecond,
			MaxPacketErrors: 1,
		}

		tcpReq := radius.New(radius.CodeAccessRequest, []byte(testSecret))
		require.NoError(t, rfc2865.UserName_SetString(tcpReq, testUser))
		require.NoError(t, rfc2865.UserPassword_SetString(tcpReq, testPass))

		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		tcpResp, err := tcpClient.Exchange(ctx, tcpReq, tcpSrv.Addr)
		cancel()
		require.NoError(t, err)
		assert.Equal(t, radius.CodeAccessAccept, tcpResp.Code)
		assertStandardReplyAttrs(t, tcpResp)

		// 2. RadSec TLS (RFC 6614) with default "radsec" shared secret over persistent TLS stream.
		tlsSrv := radiustest.NewTestTLSServer(t)
		tlsSrv.SetUser(testUser, testPass, testReplyAttrs()...)

		tlsConn, err := tlsSrv.DialTLS(t.Context())
		require.NoError(t, err)
		defer tlsConn.Close()

		radsecSecret := []byte(radiustest.DefaultRadSecSecret)

		// Exchange Access-Request, CoA-Request, and Status-Server sequentially over the same TLS connection.
		accessReq := radius.New(radius.CodeAccessRequest, radsecSecret)
		require.NoError(t, rfc2865.UserName_SetString(accessReq, testUser))
		require.NoError(t, rfc2865.UserPassword_SetString(accessReq, testPass))
		require.NoError(t, signMessageAuth(accessReq, radsecSecret))

		coaReq := radius.New(radius.CodeCoARequest, radsecSecret)
		require.NoError(t, rfc2865.UserName_SetString(coaReq, testUser))
		require.NoError(t, rfc2865.SessionTimeout_Set(coaReq, 1800))
		require.NoError(t, signMessageAuth(coaReq, radsecSecret))

		statusReq := radius.New(radius.CodeStatusServer, radsecSecret)
		require.NoError(t, signMessageAuth(statusReq, radsecSecret))

		for _, tc := range []struct {
			pkt      *radius.Packet
			wantCode radius.Code
		}{
			{accessReq, radius.CodeAccessAccept},
			{coaReq, radius.CodeCoAACK},
			{statusReq, radius.CodeAccessAccept},
		} {
			reqWire, err := tc.pkt.Encode()
			require.NoError(t, err)
			_, err = tlsConn.Write(reqWire)
			require.NoError(t, err)

			respWire, err := radiustest.ReadPacketStream(tlsConn)
			require.NoError(t, err)
			require.True(t, radius.IsAuthenticResponse(respWire, reqWire, radsecSecret))

			parsed, err := radius.Parse(respWire, radsecSecret)
			require.NoError(t, err)
			assert.Equal(t, tc.wantCode, parsed.Code)
		}
	})
}
