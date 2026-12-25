package tacacs_test

import (
	"os"
	"testing"

	"github.com/facebookincubator/tacquito"
	"github.com/stretchr/testify/require"

	"github.com/amikai/testkit/tacacstest"
)

func TestTacquitoSetClientDialerWithLocalAddrRejectsInvalidAddr(t *testing.T) {
	if os.Getenv("TESTKIT_UPSTREAM_BUGS") == "" {
		t.Skip("upstream bug: https://github.com/facebookincubator/tacquito/issues/26")
	}
	srv := tacacstest.NewServer(t, "testing123")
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
