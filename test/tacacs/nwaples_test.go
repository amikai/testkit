package tacacs_test

import (
	"context"
	"crypto/md5"
	"crypto/tls"
	"net"
	"testing"
	"time"

	"github.com/nwaples/tacplus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/amikai/testkit/tacacstest"
)

func chapData(pppID byte, password string, challenge []byte) []byte {
	h := md5.New()
	_, _ = h.Write([]byte{pppID})
	_, _ = h.Write([]byte(password))
	_, _ = h.Write(challenge)
	digest := h.Sum(nil)

	out := make([]byte, 1+len(challenge)+len(digest))
	out[0] = pppID
	copy(out[1:], challenge)
	copy(out[1+len(challenge):], digest)
	return out
}

func TestNwaplesClientInteropMuxAndSingleConn(t *testing.T) {
	t.Parallel()

	const secret = "testing123"
	srv := tacacstest.NewTestServer(t, secret)
	srv.SetUser("alice", "s3cr3t",
		tacacstest.WithAuthorArgs("service=shell", "cmd=show"),
		tacacstest.WithPrivLevel(15),
	)
	srv.SetEnablePassword("enablepw")

	for _, tc := range []struct {
		name string
		mux  bool
	}{
		{name: "single_connect_mux", mux: true},
		{name: "non_mux", mux: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := &tacplus.Client{
				Addr: srv.Addr,
				ConnConfig: tacplus.ConnConfig{
					Secret: []byte(secret),
					Mux:    tc.mux,
				},
			}
			t.Cleanup(client.Close)

			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()

			// 1. ASCII login with empty user (GETUSER -> GETPASS -> PASS).
			rep, sess, err := client.SendAuthenStart(ctx, &tacplus.AuthenStart{
				Action:        tacplus.AuthenActionLogin,
				AuthenType:    tacplus.AuthenTypeASCII,
				AuthenService: tacplus.AuthenServiceLogin,
				Port:          "tty0",
				RemAddr:       "192.0.2.10",
			})
			require.NoError(t, err)
			require.NotNil(t, sess)
			assert.Equal(t, uint8(tacplus.AuthenStatusGetUser), rep.Status)

			rep, err = sess.Continue(ctx, "alice")
			require.NoError(t, err)
			assert.Equal(t, uint8(tacplus.AuthenStatusGetPass), rep.Status)
			assert.True(t, rep.NoEcho)

			rep, err = sess.Continue(ctx, "s3cr3t")
			require.NoError(t, err)
			assert.Equal(t, uint8(tacplus.AuthenStatusPass), rep.Status)
			sess.Close()

			// 2. ASCII login with prefilled user and wrong password -> FAIL.
			rep, sess, err = client.SendAuthenStart(ctx, &tacplus.AuthenStart{
				Action:        tacplus.AuthenActionLogin,
				AuthenType:    tacplus.AuthenTypeASCII,
				AuthenService: tacplus.AuthenServiceLogin,
				User:          "alice",
			})
			require.NoError(t, err)
			require.NotNil(t, sess)
			assert.Equal(t, uint8(tacplus.AuthenStatusGetPass), rep.Status)

			rep, err = sess.Continue(ctx, "wrong")
			require.NoError(t, err)
			assert.Equal(t, uint8(tacplus.AuthenStatusFail), rep.Status)
			sess.Close()

			// 3. ASCII login aborted by client.
			rep, sess, err = client.SendAuthenStart(ctx, &tacplus.AuthenStart{
				Action:        tacplus.AuthenActionLogin,
				AuthenType:    tacplus.AuthenTypeASCII,
				AuthenService: tacplus.AuthenServiceLogin,
			})
			require.NoError(t, err)
			require.NotNil(t, sess)
			assert.Equal(t, uint8(tacplus.AuthenStatusGetUser), rep.Status)
			require.NoError(t, sess.Abort(ctx, "user canceled"))
			sess.Close()

			// 4. ASCII enable authentication.
			rep, sess, err = client.SendAuthenStart(ctx, &tacplus.AuthenStart{
				Action:        tacplus.AuthenActionLogin,
				AuthenType:    tacplus.AuthenTypeASCII,
				AuthenService: tacplus.AuthenServiceEnable,
				User:          "alice",
				PrivLvl:       15,
			})
			require.NoError(t, err)
			require.NotNil(t, sess)
			assert.Equal(t, uint8(tacplus.AuthenStatusGetPass), rep.Status)

			rep, err = sess.Continue(ctx, "enablepw")
			require.NoError(t, err)
			assert.Equal(t, uint8(tacplus.AuthenStatusPass), rep.Status)
			sess.Close()

			// 5. PAP authentication (valid & invalid).
			rep, _, err = client.SendAuthenStart(ctx, &tacplus.AuthenStart{
				Action:        tacplus.AuthenActionLogin,
				AuthenType:    tacplus.AuthenTypePAP,
				AuthenService: tacplus.AuthenServiceLogin,
				User:          "alice",
				Data:          []byte("s3cr3t"),
			})
			require.NoError(t, err)
			assert.Equal(t, uint8(tacplus.AuthenStatusPass), rep.Status)

			rep, _, err = client.SendAuthenStart(ctx, &tacplus.AuthenStart{
				Action:        tacplus.AuthenActionLogin,
				AuthenType:    tacplus.AuthenTypePAP,
				AuthenService: tacplus.AuthenServiceLogin,
				User:          "alice",
				Data:          []byte("bad"),
			})
			require.NoError(t, err)
			assert.Equal(t, uint8(tacplus.AuthenStatusFail), rep.Status)

			// 6. CHAP authentication (valid & invalid).
			rep, _, err = client.SendAuthenStart(ctx, &tacplus.AuthenStart{
				Action:        tacplus.AuthenActionLogin,
				AuthenType:    tacplus.AuthenTypeCHAP,
				AuthenService: tacplus.AuthenServiceLogin,
				User:          "alice",
				Data:          chapData(0x07, "s3cr3t", []byte("challenge-bytes")),
			})
			require.NoError(t, err)
			assert.Equal(t, uint8(tacplus.AuthenStatusPass), rep.Status)

			rep, _, err = client.SendAuthenStart(ctx, &tacplus.AuthenStart{
				Action:        tacplus.AuthenActionLogin,
				AuthenType:    tacplus.AuthenTypeCHAP,
				AuthenService: tacplus.AuthenServiceLogin,
				User:          "alice",
				Data:          chapData(0x07, "wrong", []byte("challenge-bytes")),
			})
			require.NoError(t, err)
			assert.Equal(t, uint8(tacplus.AuthenStatusFail), rep.Status)

			// 7. Authorization (known user -> PASS_ADD, unknown -> FAIL).
			authResp, err := client.SendAuthorRequest(ctx, &tacplus.AuthorRequest{
				AuthenMethod:  tacplus.AuthenMethodTACACSPlus,
				AuthenType:    tacplus.AuthenTypeASCII,
				AuthenService: tacplus.AuthenServiceLogin,
				User:          "alice",
				Arg:           []string{"service=shell"},
			})
			require.NoError(t, err)
			assert.Equal(t, uint8(tacplus.AuthorStatusPassAdd), authResp.Status)
			assert.Equal(t, []string{"service=shell", "cmd=show", "priv-lvl=15"}, authResp.Arg)

			authResp, err = client.SendAuthorRequest(ctx, &tacplus.AuthorRequest{
				AuthenMethod:  tacplus.AuthenMethodTACACSPlus,
				AuthenType:    tacplus.AuthenTypeASCII,
				AuthenService: tacplus.AuthenServiceLogin,
				User:          "nobody",
				Arg:           []string{"service=shell"},
			})
			require.NoError(t, err)
			assert.Equal(t, uint8(tacplus.AuthorStatusFail), authResp.Status)

			// 8. Accounting Start & Stop.
			acctRep, err := client.SendAcctRequest(ctx, &tacplus.AcctRequest{
				Flags:         tacplus.AcctFlagStart,
				AuthenMethod:  tacplus.AuthenMethodTACACSPlus,
				AuthenType:    tacplus.AuthenTypeASCII,
				AuthenService: tacplus.AuthenServiceLogin,
				User:          "alice",
				Arg:           []string{"task_id=42", "service=shell"},
			})
			require.NoError(t, err)
			assert.Equal(t, uint8(tacplus.AcctStatusSuccess), acctRep.Status)

			acctRep, err = client.SendAcctRequest(ctx, &tacplus.AcctRequest{
				Flags:         tacplus.AcctFlagStop,
				AuthenMethod:  tacplus.AuthenMethodTACACSPlus,
				AuthenType:    tacplus.AuthenTypeASCII,
				AuthenService: tacplus.AuthenServiceLogin,
				User:          "alice",
				Arg:           []string{"task_id=42", "elapsed_time=5"},
			})
			require.NoError(t, err)
			assert.Equal(t, uint8(tacplus.AcctStatusSuccess), acctRep.Status)
		})
	}
}

func TestNwaplesClientRejectedOverTLS13WithoutUnencryptedFlag(t *testing.T) {
	t.Parallel()

	srv := tacacstest.NewTestTLSServer(t)
	srv.SetUser("bob", "pw", tacacstest.WithAuthorArgs("service=shell"))

	dialer := &tls.Dialer{
		Config: &tls.Config{
			RootCAs:    srv.CertPool(),
			MinVersion: tls.VersionTLS13,
		},
	}
	client := &tacplus.Client{
		Addr: srv.Addr,
		ConnConfig: tacplus.ConnConfig{
			Mux: true,
		},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, addr)
		},
	}
	t.Cleanup(client.Close)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// nwaples/tacplus is an RFC 8907 client that always omits FlagUnencrypted;
	// per RFC 9887 §4, a TLS 1.3 TACACS+ server must reject it with an
	// unencrypted ERROR reply and close the connection.
	_, _, err := client.SendAuthenStart(ctx, &tacplus.AuthenStart{
		Action:        tacplus.AuthenActionLogin,
		AuthenType:    tacplus.AuthenTypePAP,
		AuthenService: tacplus.AuthenServiceLogin,
		User:          "bob",
		Data:          []byte("pw"),
	})
	require.EqualError(t, err, "bad secret or packet")

	rec, waitErr := srv.WaitFor(ctx, func(r tacacstest.Record) bool {
		return r.Header.Type == tacacstest.TypeAuthentication
	})
	require.NoError(t, waitErr)
	assert.Equal(t, uint8(tacacstest.AuthenStatusError), rec.Status)
}
