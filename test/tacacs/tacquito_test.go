package tacacs_test

import (
	"crypto/tls"
	"net"
	"os"
	"testing"
	"time"

	"github.com/facebookincubator/tacquito"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/amikai/testkit/tacacstest"
	"github.com/amikai/testkit/wiretest"
)

func TestTacquitoClientInterop(t *testing.T) {
	t.Run("tcp_segmented_pap_ascii_chap_author_acct", func(t *testing.T) {
		const secret = "tacquito-s3cret"

		rawLn, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		segLn := wiretest.WrapListener(rawLn, wiretest.StreamFault{
			MaxSegment: 3,
			Delay:      time.Millisecond,
		})

		srv := tacacstest.NewUnstartedServer()
		srv.Listener = segLn
		srv.Secret = secret
		srv.SetUser("alice", "s3cr3t",
			tacacstest.WithAuthorArgs("service=shell", "cmd=show"),
			tacacstest.WithPrivLevel(15),
		)
		srv.Start()
		t.Cleanup(srv.Close)

		newCli := func(t *testing.T) *tacquito.Client {
			t.Helper()
			c, dialErr := tacquito.NewClient(tacquito.SetClientDialer("tcp", srv.Addr, []byte(secret)))
			require.NoError(t, dialErr)
			t.Cleanup(func() { _ = c.Close() })
			return c
		}

		// 1. PAP login.
		papCli := newCli(t)
		papPkt := tacquito.NewPacket(
			tacquito.SetPacketHeader(tacquito.NewHeader(
				tacquito.SetHeaderVersion(tacquito.Version{
					MajorVersion: tacquito.MajorVersion,
					MinorVersion: tacquito.MinorVersionOne,
				}),
				tacquito.SetHeaderType(tacquito.Authenticate),
				tacquito.SetHeaderRandomSessionID(),
			)),
			tacquito.SetPacketBodyUnsafe(tacquito.NewAuthenStart(
				tacquito.SetAuthenStartAction(tacquito.AuthenActionLogin),
				tacquito.SetAuthenStartType(tacquito.AuthenTypePAP),
				tacquito.SetAuthenStartService(tacquito.AuthenServiceLogin),
				tacquito.SetAuthenStartUser(tacquito.AuthenUser("alice")),
				tacquito.SetAuthenStartData(tacquito.AuthenData("s3cr3t")),
			)),
		)
		resp, err := papCli.Send(papPkt)
		require.NoError(t, err)
		var papReply tacquito.AuthenReply
		require.NoError(t, tacquito.Unmarshal(resp.Body, &papReply))
		assert.Equal(t, tacquito.AuthenStatusPass, papReply.Status)

		// 2. Multi-step ASCII login (SeqNo 1 -> 2 -> 3 -> 4 -> 5 -> 6).
		asciiCli := newCli(t)
		asciiHdr := tacquito.NewHeader(
			tacquito.SetHeaderVersion(tacquito.Version{
				MajorVersion: tacquito.MajorVersion,
				MinorVersion: tacquito.MinorVersionDefault,
			}),
			tacquito.SetHeaderType(tacquito.Authenticate),
			tacquito.SetHeaderRandomSessionID(),
		)
		sessID := asciiHdr.SessionID
		resp, err = asciiCli.Send(tacquito.NewPacket(
			tacquito.SetPacketHeader(asciiHdr),
			tacquito.SetPacketBodyUnsafe(tacquito.NewAuthenStart(
				tacquito.SetAuthenStartAction(tacquito.AuthenActionLogin),
				tacquito.SetAuthenStartType(tacquito.AuthenTypeASCII),
				tacquito.SetAuthenStartService(tacquito.AuthenServiceLogin),
			)),
		))
		require.NoError(t, err)
		var step1 tacquito.AuthenReply
		require.NoError(t, tacquito.Unmarshal(resp.Body, &step1))
		assert.Equal(t, tacquito.AuthenStatusGetUser, step1.Status)

		resp, err = asciiCli.Send(tacquito.NewPacket(
			tacquito.SetPacketHeader(tacquito.NewHeader(
				tacquito.SetHeaderVersion(tacquito.Version{MajorVersion: tacquito.MajorVersion, MinorVersion: tacquito.MinorVersionDefault}),
				tacquito.SetHeaderType(tacquito.Authenticate),
				tacquito.SetHeaderSeqNo(3),
				tacquito.SetHeaderSessionID(sessID),
			)),
			tacquito.SetPacketBodyUnsafe(tacquito.NewAuthenContinue(
				tacquito.SetAuthenContinueUserMessage(tacquito.AuthenUserMessage("alice")),
			)),
		))
		require.NoError(t, err)
		var step2 tacquito.AuthenReply
		require.NoError(t, tacquito.Unmarshal(resp.Body, &step2))
		assert.Equal(t, tacquito.AuthenStatusGetPass, step2.Status)

		resp, err = asciiCli.Send(tacquito.NewPacket(
			tacquito.SetPacketHeader(tacquito.NewHeader(
				tacquito.SetHeaderVersion(tacquito.Version{MajorVersion: tacquito.MajorVersion, MinorVersion: tacquito.MinorVersionDefault}),
				tacquito.SetHeaderType(tacquito.Authenticate),
				tacquito.SetHeaderSeqNo(5),
				tacquito.SetHeaderSessionID(sessID),
			)),
			tacquito.SetPacketBodyUnsafe(tacquito.NewAuthenContinue(
				tacquito.SetAuthenContinueUserMessage(tacquito.AuthenUserMessage("s3cr3t")),
			)),
		))
		require.NoError(t, err)
		var step3 tacquito.AuthenReply
		require.NoError(t, tacquito.Unmarshal(resp.Body, &step3))
		assert.Equal(t, tacquito.AuthenStatusPass, step3.Status)

		// 3. CHAP login (reuses chapData helper in package tacacs_test).
		chapCli := newCli(t)
		resp, err = chapCli.Send(tacquito.NewPacket(
			tacquito.SetPacketHeader(tacquito.NewHeader(
				tacquito.SetHeaderVersion(tacquito.Version{MajorVersion: tacquito.MajorVersion, MinorVersion: tacquito.MinorVersionOne}),
				tacquito.SetHeaderType(tacquito.Authenticate),
				tacquito.SetHeaderRandomSessionID(),
			)),
			tacquito.SetPacketBodyUnsafe(tacquito.NewAuthenStart(
				tacquito.SetAuthenStartAction(tacquito.AuthenActionLogin),
				tacquito.SetAuthenStartType(tacquito.AuthenTypeCHAP),
				tacquito.SetAuthenStartService(tacquito.AuthenServiceLogin),
				tacquito.SetAuthenStartUser(tacquito.AuthenUser("alice")),
				tacquito.SetAuthenStartData(tacquito.AuthenData(chapData(0x05, "s3cr3t", []byte("tacquito-chal")))),
			)),
		))
		require.NoError(t, err)
		var chapReply tacquito.AuthenReply
		require.NoError(t, tacquito.Unmarshal(resp.Body, &chapReply))
		assert.Equal(t, tacquito.AuthenStatusPass, chapReply.Status)

		// 4. Authorization & Accounting.
		authorCli := newCli(t)
		resp, err = authorCli.Send(tacquito.NewPacket(
			tacquito.SetPacketHeader(tacquito.NewHeader(
				tacquito.SetHeaderVersion(tacquito.Version{MajorVersion: tacquito.MajorVersion, MinorVersion: tacquito.MinorVersionDefault}),
				tacquito.SetHeaderType(tacquito.Authorize),
				tacquito.SetHeaderRandomSessionID(),
			)),
			tacquito.SetPacketBodyUnsafe(tacquito.NewAuthorRequest(
				tacquito.SetAuthorRequestMethod(tacquito.AuthenMethodTacacsPlus),
				tacquito.SetAuthorRequestType(tacquito.AuthenTypeASCII),
				tacquito.SetAuthorRequestService(tacquito.AuthenServiceLogin),
				tacquito.SetAuthorRequestUser(tacquito.AuthenUser("alice")),
				tacquito.SetAuthorRequestArgs(tacquito.Args{"service=shell"}),
			)),
		))
		require.NoError(t, err)
		authorReply, err := tacquito.NewAuthorReplyFromBytes(resp.Body)
		require.NoError(t, err)
		assert.Equal(t, tacquito.AuthorStatusPassAdd, authorReply.Status)

		acctCli := newCli(t)
		resp, err = acctCli.Send(tacquito.NewPacket(
			tacquito.SetPacketHeader(tacquito.NewHeader(
				tacquito.SetHeaderVersion(tacquito.Version{MajorVersion: tacquito.MajorVersion, MinorVersion: tacquito.MinorVersionDefault}),
				tacquito.SetHeaderType(tacquito.Accounting),
				tacquito.SetHeaderRandomSessionID(),
			)),
			tacquito.SetPacketBodyUnsafe(tacquito.NewAcctRequest(
				tacquito.SetAcctRequestFlag(tacquito.AcctFlagStart),
				tacquito.SetAcctRequestMethod(tacquito.AuthenMethodTacacsPlus),
				tacquito.SetAcctRequestType(tacquito.AuthenTypeASCII),
				tacquito.SetAcctRequestService(tacquito.AuthenServiceLogin),
				tacquito.SetAcctRequestUser(tacquito.AuthenUser("alice")),
				tacquito.SetAcctRequestArgs(tacquito.Args{"task_id=101", "service=shell"}),
			)),
		))
		require.NoError(t, err)
		acctReply, err := tacquito.NewAccountingReplyFromBytes(resp.Body)
		require.NoError(t, err)
		assert.Equal(t, tacquito.AcctReplyStatusSuccess, acctReply.Status)
	})

	t.Run("rfc9887_tls13_and_mtls", func(t *testing.T) {
		srv := tacacstest.NewTestMTLSServer(t)
		srv.SetUser("bob", "tls-pw")

		tlsCfg := srv.ClientTLSConfig()
		tlsCfg.Certificates = []tls.Certificate{srv.IssueClientCert("tacquito-mtls-client")}

		cli, err := tacquito.NewClient(tacquito.SetClientTLSDialer("tcp", srv.Addr, tlsCfg))
		require.NoError(t, err)
		t.Cleanup(func() { _ = cli.Close() })

		resp, err := cli.Send(tacquito.NewPacket(
			tacquito.SetPacketHeader(tacquito.NewHeader(
				tacquito.SetHeaderVersion(tacquito.Version{
					MajorVersion: tacquito.MajorVersion,
					MinorVersion: tacquito.MinorVersionOne,
				}),
				tacquito.SetHeaderType(tacquito.Authenticate),
				tacquito.SetHeaderFlag(tacquito.UnencryptedFlag),
				tacquito.SetHeaderRandomSessionID(),
			)),
			tacquito.SetPacketBodyUnsafe(tacquito.NewAuthenStart(
				tacquito.SetAuthenStartAction(tacquito.AuthenActionLogin),
				tacquito.SetAuthenStartType(tacquito.AuthenTypePAP),
				tacquito.SetAuthenStartService(tacquito.AuthenServiceLogin),
				tacquito.SetAuthenStartUser(tacquito.AuthenUser("bob")),
				tacquito.SetAuthenStartData(tacquito.AuthenData("tls-pw")),
			)),
		))
		require.NoError(t, err)
		var reply tacquito.AuthenReply
		require.NoError(t, tacquito.Unmarshal(resp.Body, &reply))
		assert.Equal(t, tacquito.AuthenStatusPass, reply.Status)

		recs := srv.Records()
		require.Len(t, recs, 1)
		require.NotNil(t, recs[0].TLS)
		require.NotEmpty(t, recs[0].TLS.PeerCertificates)
		assert.Equal(t, "tacquito-mtls-client", recs[0].TLS.PeerCertificates[0].Subject.CommonName)
	})
}

func TestTacquitoSetClientDialerWithLocalAddrRejectsInvalidAddr(t *testing.T) {
	if os.Getenv("TESTKIT_UPSTREAM_BUGS") == "" {
		t.Skip("upstream bug: https://github.com/facebookincubator/tacquito/issues/26")
	}
	srv := tacacstest.NewTestServer(t, "testing123")
	cli, err := tacquito.NewClient(
		tacquito.SetClientDialerWithLocalAddr("tcp", srv.Addr, "invalid-local-addr-without-port", []byte("testing123")),
	)
	if cli != nil {
		_ = cli.Close()
	}
	require.Error(t, err, "SetClientDialerWithLocalAddr should return an error when non-empty laddr fails net.ResolveTCPAddr")
}

func TestTacquitoPacketUnmarshalBinaryTruncatedBody(t *testing.T) {
	if os.Getenv("TESTKIT_UPSTREAM_BUGS") == "" {
		t.Skip("upstream bug: https://github.com/facebookincubator/tacquito/issues/27")
	}
	hdr := tacquito.NewHeader(
		tacquito.SetHeaderVersion(tacquito.Version{
			MajorVersion: tacquito.MajorVersion,
			MinorVersion: tacquito.MinorVersionDefault,
		}),
		tacquito.SetHeaderType(tacquito.Authenticate),
		tacquito.SetHeaderRandomSessionID(),
	)
	hdr.Length = 10
	hdrBytes, err := hdr.MarshalBinary()
	require.NoError(t, err)

	truncated := append(hdrBytes, 0xaa, 0xbb)
	var pkt tacquito.Packet
	require.NotPanics(t, func() {
		err = pkt.UnmarshalBinary(truncated)
	})
	require.Error(t, err)
}
