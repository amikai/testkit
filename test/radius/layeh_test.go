package radius_test

import (
	"context"
	"crypto/md5"
	"encoding/hex"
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

	t.Run("chap_explicit_challenge", func(t *testing.T) {
		srv := newTestServer(t)
		req := radius.New(radius.CodeAccessRequest, []byte(testSecret))
		require.NoError(t, rfc2865.UserName_SetString(req, testUser))

		challenge := []byte("0123456789abcdef")
		const ident byte = 0x05
		h := md5.New()
		h.Write([]byte{ident})
		h.Write([]byte(testPass))
		h.Write(challenge)
		chapPW := append([]byte{ident}, h.Sum(nil)...)

		require.NoError(t, rfc2865.CHAPChallenge_Set(req, challenge))
		require.NoError(t, rfc2865.CHAPPassword_Set(req, chapPW))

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

		const ident byte = 0x09
		h := md5.New()
		h.Write([]byte{ident})
		h.Write([]byte(testPass))
		h.Write(req.Authenticator[:])
		chapPW := append([]byte{ident}, h.Sum(nil)...)

		require.NoError(t, rfc2865.CHAPPassword_Set(req, chapPW))

		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		resp, err := newLayehClient().Exchange(ctx, req, srv.Addr)
		require.NoError(t, err)
		assert.Equal(t, radius.CodeAccessAccept, resp.Code)
		assertStandardReplyAttrs(t, resp)
	})

	msCases := []struct {
		name     string
		user     string
		pass     string
		wantCode radius.Code
	}{
		{"mschapv2_bare_user", testUser, testPass, radius.CodeAccessAccept},
		{"mschapv2_domain_prefix", `CORP\` + testUser, testPass, radius.CodeAccessAccept},
		{"mschapv2_wrong_password", testUser, "wrong-pass", radius.CodeAccessReject},
	}
	for _, tc := range msCases {
		t.Run(tc.name, func(t *testing.T) {
			srv := newTestServer(t)
			ex := mschapv2Exchange{
				UserName:      tc.user,
				Password:      tc.pass,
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
}
