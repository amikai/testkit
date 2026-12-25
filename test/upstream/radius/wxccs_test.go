package radius_test

import (
	"net"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/wxccs/radius/client"
	"github.com/wxccs/radius/protocol"
	"github.com/wxccs/radius/types"

	"github.com/amikai/testkit/radiustest"
)

func newWxccsUDPClient(t *testing.T, addr, secret string, cfg client.Config) *client.UDPClient {
	t.Helper()
	udpAddr, err := net.ResolveUDPAddr("udp", addr)
	require.NoError(t, err)
	if cfg.Network == "" {
		cfg.Network = "udp"
	}
	c, err := client.NewUDPClient(udpAddr, []byte(secret), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func TestWxccsDisconnectUsesRFC5176Codes(t *testing.T) {
	if os.Getenv("TESTKIT_UPSTREAM_BUGS") == "" {
		t.Skip("upstream bug in github.com/wxccs/radius v1.1.0, not reported yet: Disconnect codes are 46/47/48 instead of RFC 5176 §2.1 codes 40/41/42")
	}

	srv := radiustest.NewServer(t, "testing123")
	c := newWxccsUDPClient(t, srv.Addr, "testing123", client.Config{
		Timeout:    300 * time.Millisecond,
		Retransmit: protocol.RetransmitPolicy{MaxAttempts: 1},
	})

	req := protocol.NewDisconnectRequest().
		AttrString(types.AttrUserName, "alice").
		AttrString(types.AttrAcctSessionID, "sess-1").
		Build()

	resp, err := c.SendDisconnect(t.Context(), req)
	require.NoError(t, err, "Disconnect-Request should use RFC 5176 code 40 and receive Disconnect-ACK (41)")
	assert.Equal(t, types.DisconnectACK, resp.Code)

	reqs := srv.Requests()
	require.Len(t, reqs, 1)
	assert.Equal(t, radiustest.CodeDisconnectRequest, reqs[0].Packet.Code)
}

func TestWxccsReplyMessageAuthenticatorVerification(t *testing.T) {
	if os.Getenv("TESTKIT_UPSTREAM_BUGS") == "" {
		t.Skip("upstream bug in github.com/wxccs/radius v1.1.0, not reported yet: packet.VerifyMessageAuthenticator zeroes bytes 4..20 on reply packets instead of substituting Request Authenticator")
	}

	t.Run("auth_eap_access_request", func(t *testing.T) {
		srv := radiustest.NewServer(t, "testing123")
		srv.SetUser("alice", "s3cret")
		c := newWxccsUDPClient(t, srv.Addr, "testing123", client.Config{
			Timeout:    time.Second,
			Retransmit: protocol.RetransmitPolicy{MaxAttempts: 1},
		})

		req := protocol.NewAccessRequest().PAP("alice", "s3cret").EAP().Build()
		resp, err := c.Authenticate(t.Context(), req)
		require.NoError(t, err, "Access-Accept signed with RFC 2869 §5.14 Message-Authenticator should verify")
		assert.Equal(t, types.AccessAccept, resp.Code)
	})

	t.Run("coa_request", func(t *testing.T) {
		srv := radiustest.NewServer(t, "testing123")
		c := newWxccsUDPClient(t, srv.Addr, "testing123", client.Config{
			Timeout:    time.Second,
			Retransmit: protocol.RetransmitPolicy{MaxAttempts: 1},
		})

		req := protocol.NewCoARequest().
			AttrString(types.AttrUserName, "alice").
			AttrInteger(types.AttrSessionTimeout, 600).
			Build()
		resp, err := c.SendCoA(t.Context(), req)
		require.NoError(t, err, "CoA-ACK signed with RFC 5176 §3.5 Message-Authenticator should verify")
		assert.Equal(t, types.CoAACK, resp.Code)
	})
}
