//go:build !windows

package radius_test

import (
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/amikai/testkit/radiustest"
	"github.com/amikai/testkit/test/internal/clitest"
)

func dropLocale(key string) bool {
	return key == "LANG" || key == "LANGUAGE" || strings.HasPrefix(key, "LC_")
}

func isIPv6Addr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.Is6()
}

type radClient struct {
	bin string
}

func (c radClient) run(t *testing.T, addr, mode, attrs string, extraFlags ...string) clitest.ExecResult {
	t.Helper()
	secretFile := clitest.WriteFile(t, "secret", []byte(testSecret))
	// radclient counts its timeout in whole clock seconds, so -t 1 can expire
	// right after sending. -t 2 waits for at least one second.
	args := []string{"-x", "-r", "1", "-t", "2", "-S", secretFile}
	if isIPv6Addr(addr) {
		args = append(args, "-6")
	}
	args = append(args, extraFlags...)
	args = append(args, addr, mode)
	cmd := clitest.Cmd{
		Timeout: 10 * time.Second,
		Env:     clitest.Env(dropLocale, "LC_ALL=C"),
		Stdin:   strings.NewReader(attrs),
	}
	return cmd.Exec(t, c.bin, args...)
}

func TestRadclientInterop(t *testing.T) {
	rc := radClient{bin: clitest.LookPath(t, "radclient")}

	papAttrs := fmt.Sprintf("User-Name = %q\nUser-Password = %q\n", testUser, testPass)

	t.Run("pap_accept", func(t *testing.T) {
		srv := newTestServer(t)
		res := rc.run(t, srv.Addr, "auth", papAttrs)
		assert.Equal(t, 0, res.ExitCode, res.Output)
		assert.Contains(t, res.Output, "Received Access-Accept")
		assert.Contains(t, res.Output, testReplyMsg)
		assert.Contains(t, res.Output, testFilterID)
	})

	t.Run("pap_reject", func(t *testing.T) {
		t.Parallel()
		srv := newTestServer(t)
		attrs := fmt.Sprintf("User-Name = %q\nUser-Password = %q\n", testUser, "wrong-pass")
		res := rc.run(t, srv.Addr, "auth", attrs)
		// radclient auth expects Access-Accept and exits 1 on Access-Reject or Access-Challenge.
		assert.Equal(t, 1, res.ExitCode, res.Output)
		assert.Contains(t, res.Output, "Received Access-Reject")
	})

	t.Run("pap_long_password_multiblock", func(t *testing.T) {
		const (
			pass37        = "0123456789abcdef0123456789abcdef12345"
			pass37WrongB3 = "0123456789abcdef0123456789abcdef1234X"
		)
		srv := newTestServer(t)
		srv.SetUser(testUser, pass37, testReplyAttrs()...)

		okAttrs := fmt.Sprintf("User-Name = %q\nUser-Password = %q\n", testUser, pass37)
		res := rc.run(t, srv.Addr, "auth", okAttrs)
		assert.Equal(t, 0, res.ExitCode, res.Output)
		assert.Contains(t, res.Output, "Received Access-Accept")
		assert.Contains(t, res.Output, testReplyMsg)

		badAttrs := fmt.Sprintf("User-Name = %q\nUser-Password = %q\n", testUser, pass37WrongB3)
		res = rc.run(t, srv.Addr, "auth", badAttrs)
		assert.Equal(t, 1, res.ExitCode, res.Output)
		assert.Contains(t, res.Output, "Received Access-Reject")
	})

	t.Run("chap_accept", func(t *testing.T) {
		srv := newTestServer(t)
		attrs := fmt.Sprintf("User-Name = %q\nCHAP-Password = %q\n", testUser, testPass)
		res := rc.run(t, srv.Addr, "auth", attrs)
		assert.Equal(t, 0, res.ExitCode, res.Output)
		assert.Contains(t, res.Output, "Received Access-Accept")
	})

	t.Run("mschapv2_accept", func(t *testing.T) {
		srv := newTestServer(t)
		ex := mschapv2Exchange{
			UserName:      testUser,
			Password:      testPass,
			Ident:         0x07,
			AuthChallenge: mustDecodeHex16(t, "101112131415161718191a1b1c1d1e1f"),
			PeerChallenge: mustDecodeHex16(t, "202122232425262728292a2b2c2d2e2f"),
		}
		attrs := fmt.Sprintf("User-Name = %q\nMS-CHAP-Challenge = 0x%s\nMS-CHAP2-Response = 0x%s\n",
			testUser,
			hex.EncodeToString(ex.MSCHAPChallengeAttr()),
			hex.EncodeToString(ex.MSCHAP2ResponseAttr()),
		)
		res := rc.run(t, srv.Addr, "auth", attrs)
		assert.Equal(t, 0, res.ExitCode, res.Output)
		assert.Contains(t, res.Output, "Received Access-Accept")
		assert.True(t, strings.Contains(res.Output, "MS-CHAP2-Success") || strings.Contains(res.Output, "S="),
			"expected MS-CHAP2-Success or S= in:\n%s", res.Output)
	})

	t.Run("mschapv2_unicode_password", func(t *testing.T) {
		srv := newTestServer(t)
		srv.SetUser(testUser, unicodePass, testReplyAttrs()...)
		ex := mschapv2Exchange{
			UserName:      testUser,
			Password:      unicodePass,
			Ident:         0x08,
			AuthChallenge: mustDecodeHex16(t, "101112131415161718191a1b1c1d1e1f"),
			PeerChallenge: mustDecodeHex16(t, "202122232425262728292a2b2c2d2e2f"),
		}
		attrs := fmt.Sprintf("User-Name = %q\nMS-CHAP-Challenge = 0x%s\nMS-CHAP2-Response = 0x%s\n",
			testUser,
			hex.EncodeToString(ex.MSCHAPChallengeAttr()),
			hex.EncodeToString(ex.MSCHAP2ResponseAttr()),
		)
		res := rc.run(t, srv.Addr, "auth", attrs)
		assert.Equal(t, 0, res.ExitCode, res.Output)
		assert.Contains(t, res.Output, "Received Access-Accept")
		assert.True(t, strings.Contains(res.Output, "MS-CHAP2-Success") || strings.Contains(res.Output, "S="),
			"expected MS-CHAP2-Success or S= in:\n%s", res.Output)
	})

	t.Run("accounting_start", func(t *testing.T) {
		srv := newTestServer(t)
		attrs := fmt.Sprintf("User-Name = %q\nAcct-Status-Type = Start\nAcct-Session-Id = \"sess-1\"\n", testUser)
		res := rc.run(t, srv.Addr, "acct", attrs)
		assert.Equal(t, 0, res.ExitCode, res.Output)
		assert.Contains(t, res.Output, "Received Accounting-Response")
	})

	t.Run("access_challenge", func(t *testing.T) {
		srv := newTestServer(t)
		srv.SetOnPacket(func(ex *radiustest.Exchange) {
			ex.Challenge([]byte("otp-1"), radiustest.StringAttr(radiustest.AttrReplyMessage, "enter otp"))
		})
		res := rc.run(t, srv.Addr, "auth", papAttrs)
		assert.Equal(t, 1, res.ExitCode, res.Output)
		assert.Contains(t, res.Output, "Received Access-Challenge")
		assert.Contains(t, res.Output, "State")
	})

	t.Run("proxy_state_order", func(t *testing.T) {
		srv := newTestServer(t)
		attrs := papAttrs + "Proxy-State = 0x7031\nProxy-State = 0x7032\n"
		res := rc.run(t, srv.Addr, "auth", attrs)
		assert.Equal(t, 0, res.ExitCode, res.Output)
		_, respPart, ok := strings.Cut(res.Output, "Received Access-Accept")
		require.True(t, ok, "missing Access-Accept in:\n%s", res.Output)
		i1 := strings.Index(respPart, "0x7031")
		i2 := strings.Index(respPart, "0x7032")
		require.NotEqual(t, -1, i1, "missing first Proxy-State in:\n%s", respPart)
		require.NotEqual(t, -1, i2, "missing second Proxy-State in:\n%s", respPart)
		assert.Less(t, i1, i2, "Proxy-State order inverted in:\n%s", respPart)
	})

	t.Run("blast_radius_signed", func(t *testing.T) {
		srv := newTestServer(t)
		srv.SetRequireMessageAuthenticator(true)
		attrs := papAttrs + "Message-Authenticator = 0x00\n"
		res := rc.run(t, srv.Addr, "auth", attrs, "-b")
		assert.Equal(t, 0, res.ExitCode, res.Output)
		assert.Contains(t, res.Output, "Received Access-Accept")
	})

	t.Run("accounting_with_message_authenticator_blast_radius", func(t *testing.T) {
		srv := newTestServer(t)
		var sawMA atomic.Bool
		srv.SetOnPacket(func(ex *radiustest.Exchange) {
			if _, ok := ex.Request.Get(radiustest.AttrMessageAuthenticator); ok && ex.Request.Code == radiustest.CodeAccountingRequest {
				sawMA.Store(true)
			}
			// FreeRADIUS 3.2.5 rad_verify() hashes Accounting-Response Message-Authenticator
			// over 16 zero bytes instead of Request Authenticator (fixed upstream in v3.2.x 837d4d6d).
			ex.SignMessageAuth = false
		})
		attrs := fmt.Sprintf("User-Name = %q\nAcct-Status-Type = Start\nAcct-Session-Id = \"sess-ma-1\"\nMessage-Authenticator = 0x00\n", testUser)
		res := rc.run(t, srv.Addr, "acct", attrs, "-b")
		assert.Equal(t, 0, res.ExitCode, res.Output)
		assert.Contains(t, res.Output, "Received Accounting-Response")
		assert.True(t, sawMA.Load(), "server did not observe verified Accounting-Request Message-Authenticator")
	})

	t.Run("concurrent_batch_requests", func(t *testing.T) {
		srv := newTestServer(t)
		ex := mschapv2Exchange{
			UserName:      testUser,
			Password:      testPass,
			Ident:         0x09,
			AuthChallenge: mustDecodeHex16(t, "101112131415161718191a1b1c1d1e1f"),
			PeerChallenge: mustDecodeHex16(t, "202122232425262728292a2b2c2d2e2f"),
		}
		batch := strings.Join([]string{
			fmt.Sprintf("User-Name = %q\nUser-Password = %q\nNAS-Port = 1\n", testUser, testPass),
			fmt.Sprintf("User-Name = %q\nUser-Password = %q\nNAS-Port = 2\n", `CORP\`+testUser, testPass),
			fmt.Sprintf("User-Name = %q\nCHAP-Password = %q\nNAS-Port = 3\n", testUser, testPass),
			fmt.Sprintf("User-Name = %q\nMS-CHAP-Challenge = 0x%s\nMS-CHAP2-Response = 0x%s\nNAS-Port = 4\n",
				testUser,
				hex.EncodeToString(ex.MSCHAPChallengeAttr()),
				hex.EncodeToString(ex.MSCHAP2ResponseAttr()),
			),
		}, "\n")
		res := rc.run(t, srv.Addr, "auth", batch, "-p", "8", "-c", "2")
		assert.Equal(t, 0, res.ExitCode, res.Output)
		assert.Equal(t, 8, srv.RequestCount(), res.Output)
		assert.Equal(t, 8, strings.Count(res.Output, "Received Access-Accept"), res.Output)
	})

	t.Run("blast_radius_rejects_unsigned_reply", func(t *testing.T) {
		t.Parallel()
		srv := newTestServer(t)
		srv.SetOnPacket(func(ex *radiustest.Exchange) {
			ex.SignMessageAuth = false
		})
		attrs := papAttrs + "Message-Authenticator = 0x00\n"
		res := rc.run(t, srv.Addr, "auth", attrs, "-b")
		// radclient 3.2.5 intermittently exits 0 when discarding a reply before the retry timer elapses.
		assert.Contains(t, res.Output, "discarding packet due to Blast RADIUS checks", res.Output)
		assert.NotContains(t, res.Output, "Received Access-Accept", res.Output)
	})

	t.Run("response_secret_mismatch", func(t *testing.T) {
		t.Parallel()
		srv := newTestServer(t)
		srv.SetOnPacket(func(ex *radiustest.Exchange) {
			ex.ResponseSecret = wrongSecret
		})
		res := rc.run(t, srv.Addr, "auth", papAttrs)
		assert.NotEqual(t, 0, res.ExitCode, res.Output)
	})

	t.Run("drop_timeout", func(t *testing.T) {
		t.Parallel()
		srv := newTestServer(t)
		srv.SetOnPacket(func(ex *radiustest.Exchange) {
			ex.Drop()
		})
		res := rc.run(t, srv.Addr, "auth", papAttrs)
		assert.NotEqual(t, 0, res.ExitCode, res.Output)
		assert.GreaterOrEqual(t, res.Elapsed, 900*time.Millisecond)
		assert.GreaterOrEqual(t, srv.RequestCount(), 1)
	})

	t.Run("coa_ack_and_nak", func(t *testing.T) {
		srv := newTestServer(t)
		attrs := fmt.Sprintf("User-Name = %q\nAcct-Session-Id = \"coa-sess-1\"\nSession-Timeout = 1800\n", testUser)
		res := rc.run(t, srv.Addr, "coa", attrs)
		assert.Equal(t, 0, res.ExitCode, res.Output)
		assert.Contains(t, res.Output, "Received CoA-ACK")

		srv.SetOnPacket(func(ex *radiustest.Exchange) {
			ex.CoANAK(radiustest.ErrorCauseAdministrativelyProhibited)
		})
		resNAK := rc.run(t, srv.Addr, "coa", attrs)
		assert.Equal(t, 1, resNAK.ExitCode, resNAK.Output)
		assert.Contains(t, resNAK.Output, "Received CoA-NAK")
		assert.Contains(t, resNAK.Output, "Error-Cause")
	})

	t.Run("disconnect_ack_and_nak", func(t *testing.T) {
		srv := newTestServer(t)
		attrs := fmt.Sprintf("User-Name = %q\nAcct-Session-Id = \"disc-sess-1\"\n", testUser)
		res := rc.run(t, srv.Addr, "disconnect", attrs)
		assert.Equal(t, 0, res.ExitCode, res.Output)
		assert.Contains(t, res.Output, "Received Disconnect-ACK")

		srv.SetOnPacket(func(ex *radiustest.Exchange) {
			ex.DisconnectNAK(radiustest.ErrorCauseSessionContextNotFound)
		})
		resNAK := rc.run(t, srv.Addr, "disconnect", attrs)
		assert.Equal(t, 1, resNAK.ExitCode, resNAK.Output)
		assert.Contains(t, resNAK.Output, "Received Disconnect-NAK")
		assert.Contains(t, resNAK.Output, "Error-Cause")
	})

	t.Run("status_server", func(t *testing.T) {
		srv := newTestServer(t)
		res := rc.run(t, srv.Addr, "status", "Message-Authenticator = 0x00\n")
		assert.Equal(t, 0, res.ExitCode, res.Output)
		assert.Contains(t, res.Output, "Received Access-Accept")
	})

	t.Run("tcp_transport_if_supported", func(t *testing.T) {
		help := (clitest.Cmd{Timeout: 5 * time.Second}).Exec(t, rc.bin, "-h")
		if !strings.Contains(help.Output, "-P") {
			t.Skip("radclient build does not advertise -P tcp flag")
		}
		srv := radiustest.NewTCPServer(t, testSecret)
		srv.SetUser(testUser, testPass, testReplyAttrs()...)
		res := rc.run(t, srv.Addr, "auth", papAttrs, "-P", "tcp")
		assert.Equal(t, 0, res.ExitCode, res.Output)
		assert.Contains(t, res.Output, "Received Access-Accept")
	})
}

func TestRadtestInterop(t *testing.T) {
	bin := clitest.LookPath(t, "radtest")
	cmd := clitest.Cmd{
		Timeout: 10 * time.Second,
		Env:     clitest.Env(dropLocale, "LC_ALL=C"),
	}

	runRadtest := func(t *testing.T, authType, pass, addr string) clitest.ExecResult {
		t.Helper()
		var args []string
		if isIPv6Addr(addr) {
			args = append(args, "-6")
		}
		args = append(args, "-t", authType, testUser, pass, addr, "0", testSecret)
		return cmd.Exec(t, bin, args...)
	}

	t.Run("pap_accept", func(t *testing.T) {
		srv := newTestServer(t)
		res := runRadtest(t, "pap", testPass, srv.Addr)
		assert.Equal(t, 0, res.ExitCode, res.Output)
		assert.Contains(t, res.Output, "Received Access-Accept")
	})

	t.Run("pap_reject", func(t *testing.T) {
		srv := newTestServer(t)
		res := runRadtest(t, "pap", "wrong-pass", srv.Addr)
		assert.Equal(t, 1, res.ExitCode, res.Output)
		assert.Contains(t, res.Output, "Received Access-Reject")
	})

	t.Run("chap_accept", func(t *testing.T) {
		srv := newTestServer(t)
		res := runRadtest(t, "chap", testPass, srv.Addr)
		assert.Equal(t, 0, res.ExitCode, res.Output)
		assert.Contains(t, res.Output, "Received Access-Accept")
	})
}
