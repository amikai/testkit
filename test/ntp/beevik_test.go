package ntp_test

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/beevik/ntp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/amikai/testkit/ntptest"
)

const ntpExtUniqueID uint16 = 0x0104

func ntpExtensionField(fieldType uint16, totalLen int, value string) []byte {
	buf := make([]byte, totalLen)
	binary.BigEndian.PutUint16(buf[0:2], fieldType)
	binary.BigEndian.PutUint16(buf[2:4], uint16(totalLen))
	copy(buf[4:], value)
	return buf
}

type rawNTPExtension struct {
	payload []byte
	respRaw []byte
}

func (e *rawNTPExtension) ProcessQuery(buf *bytes.Buffer) error {
	_, err := buf.Write(e.payload)
	return err
}

func (e *rawNTPExtension) ProcessResponse(buf []byte) error {
	e.respRaw = bytes.Clone(buf)
	return nil
}

func TestBeevikNTPInterop(t *testing.T) {
	t.Parallel()

	for _, ver := range []int{3, 4} {
		t.Run(fmt.Sprintf("version_%d", ver), func(t *testing.T) {
			t.Parallel()
			srv := ntptest.NewTestServer(t)

			resp, err := ntp.QueryWithOptions(srv.Addr, ntp.QueryOptions{
				Version: ver,
				Timeout: 2 * time.Second,
			})
			require.NoError(t, err)
			require.NoError(t, resp.Validate())
			assert.Equal(t, ver, resp.Version)
			assert.Equal(t, uint8(1), resp.Stratum)
			assert.Equal(t, ntp.LeapNoWarning, resp.Leap)
		})
	}

	t.Run("version_2_rejected_by_client", func(t *testing.T) {
		t.Parallel()
		srv := ntptest.NewTestServer(t)

		// beevik/ntp restricts QueryOptions.Version to 3..5.
		_, err := ntp.QueryWithOptions(srv.Addr, ntp.QueryOptions{
			Version: 2,
			Timeout: 2 * time.Second,
		})
		assert.ErrorIs(t, err, ntp.ErrInvalidProtocolVersion)
	})

	offsetCases := []struct {
		name   string
		offset time.Duration
	}{
		{"offset_+5s", 5 * time.Second},
		{"offset_-5s", -5 * time.Second},
	}
	for _, tc := range offsetCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			srv := ntptest.NewTestServer(t)
			srv.SetOffset(tc.offset)

			resp, err := ntp.QueryWithOptions(srv.Addr, ntp.QueryOptions{Timeout: 2 * time.Second})
			require.NoError(t, err)
			require.NoError(t, resp.Validate())
			assert.InDelta(t, tc.offset.Seconds(), resp.ClockOffset.Seconds(), 0.5)
		})
	}

	t.Run("era_2036_rollover", func(t *testing.T) {
		t.Parallel()
		srv := ntptest.NewTestServer(t)
		target := time.Date(2036, 2, 8, 12, 0, 0, 0, time.UTC)
		srv.SetTime(target)

		resp, err := ntp.QueryWithOptions(srv.Addr, ntp.QueryOptions{Timeout: 2 * time.Second})
		require.NoError(t, err)
		require.NoError(t, resp.Validate())
		assert.Equal(t, uint8(1), resp.Era)
		assert.WithinDuration(t, target, resp.Time, 2*time.Second)
		assert.WithinDuration(t, target, time.Now().Add(resp.ClockOffset), 2*time.Second)
	})

	t.Run("network_delay_and_processing", func(t *testing.T) {
		t.Parallel()
		srv := ntptest.NewTestServer(t)
		srv.SetNetworkDelay(30*time.Millisecond, 40*time.Millisecond)
		srv.SetOnPacket(func(ex *ntptest.Exchange) {
			ex.ProcessingDelay = 25 * time.Millisecond
		})

		start := time.Now()
		resp, err := ntp.QueryWithOptions(srv.Addr, ntp.QueryOptions{Timeout: 2 * time.Second})
		elapsed := time.Since(start)
		require.NoError(t, err)
		require.NoError(t, resp.Validate())

		procDelay := resp.Timestamps.ServerXmit.Sub(resp.Timestamps.ServerRecv)
		assert.InDelta(t, 0.025, procDelay.Seconds(), 0.005)
		assert.GreaterOrEqual(t, resp.RTT, 50*time.Millisecond)
		assert.GreaterOrEqual(t, elapsed, 80*time.Millisecond)
		// RTT excludes server processing delay while wall-clock elapsed includes it.
		assert.Less(t, resp.RTT, elapsed-15*time.Millisecond)
	})

	rejectCases := []struct {
		name            string
		hook            func(*ntptest.Exchange)
		wantQueryErr    error
		wantValidateErr error
		checkResp       func(*testing.T, *ntp.Response)
	}{
		{
			name:            "kod_RATE",
			hook:            func(ex *ntptest.Exchange) { ex.Kiss("RATE") },
			wantValidateErr: ntp.ErrKissOfDeath,
			checkResp: func(t *testing.T, resp *ntp.Response) {
				t.Helper()
				assert.True(t, resp.IsKissOfDeath())
				assert.Equal(t, "RATE", resp.KissCode)
			},
		},
		{
			name:            "leap_alarm",
			hook:            func(ex *ntptest.Exchange) { ex.Response.Leap = ntptest.LeapAlarm },
			wantValidateErr: ntp.ErrInvalidLeapSecond,
		},
		{
			name:            "stratum_16",
			hook:            func(ex *ntptest.Exchange) { ex.Response.Stratum = 16 },
			wantValidateErr: ntp.ErrInvalidStratum,
		},
		{
			name:         "spoofed_origin",
			hook:         func(ex *ntptest.Exchange) { ex.Response.OriginTime ^= 1 },
			wantQueryErr: ntp.ErrServerResponseMismatch,
		},
	}
	for _, tc := range rejectCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			srv := ntptest.NewTestServer(t)
			srv.SetOnPacket(tc.hook)

			resp, err := ntp.QueryWithOptions(srv.Addr, ntp.QueryOptions{Timeout: 2 * time.Second})
			if tc.wantQueryErr != nil {
				assert.ErrorIs(t, err, tc.wantQueryErr)
				return
			}
			require.NoError(t, err)
			if tc.checkResp != nil {
				tc.checkResp(t, resp)
			}
			assert.ErrorIs(t, resp.Validate(), tc.wantValidateErr)
		})
	}

	t.Run("drop_timeout", func(t *testing.T) {
		t.Parallel()
		srv := ntptest.NewTestServer(t)
		srv.SetOnPacket(func(ex *ntptest.Exchange) {
			ex.Drop()
		})

		start := time.Now()
		_, err := ntp.QueryWithOptions(srv.Addr, ntp.QueryOptions{Timeout: 250 * time.Millisecond})
		elapsed := time.Since(start)

		require.Error(t, err)
		var netErr net.Error
		require.ErrorAs(t, err, &netErr)
		assert.True(t, netErr.Timeout())
		assert.GreaterOrEqual(t, elapsed, 200*time.Millisecond)
		assert.Less(t, elapsed, 2*time.Second)
	})

	t.Run("rfc7822_extension_non_reflection", func(t *testing.T) {
		t.Parallel()
		srv := ntptest.NewTestServer(t)
		reqCh := make(chan []byte, 1)
		srv.SetOnPacket(func(ex *ntptest.Exchange) {
			select {
			case reqCh <- bytes.Clone(ex.RequestRaw):
			default:
			}
		})

		extPayload := ntpExtensionField(ntpExtUniqueID, 28, "ntptest-rfc7822-ext")
		ext := &rawNTPExtension{payload: extPayload}

		resp, err := ntp.QueryWithOptions(srv.Addr, ntp.QueryOptions{
			Version:    4,
			Timeout:    2 * time.Second,
			Extensions: []ntp.Extension{ext},
		})
		require.NoError(t, err)
		require.NoError(t, resp.Validate())

		reqRaw := <-reqCh
		assert.Greater(t, len(reqRaw), ntptest.HeaderSize)
		assert.Equal(t, ntptest.HeaderSize+len(extPayload), len(reqRaw))
		assert.Equal(t, extPayload, reqRaw[ntptest.HeaderSize:])

		assert.Len(t, ext.respRaw, ntptest.HeaderSize)
		assert.Equal(t, ntptest.ModeServer, ntptest.Mode(ext.respRaw[0]&0x07))
	})

	t.Run("era_2036_exact_boundary", func(t *testing.T) {
		t.Parallel()
		srv := ntptest.NewTestServer(t)
		rollover := time.Date(2036, 2, 7, 6, 28, 16, 0, time.UTC)
		srv.SetTime(rollover)

		xmitCh := make(chan ntptest.Timestamp, 1)
		srv.SetOnPacket(func(ex *ntptest.Exchange) {
			select {
			case xmitCh <- ex.Response.TransmitTime:
			default:
			}
		})

		resp, err := ntp.QueryWithOptions(srv.Addr, ntp.QueryOptions{Timeout: 2 * time.Second})
		require.NoError(t, err)
		require.NoError(t, resp.Validate())

		xmit := <-xmitCh
		assert.NotZero(t, xmit)
		assert.Zero(t, uint32(xmit>>32))
		assert.Equal(t, uint8(1), resp.Era)
		assert.WithinDuration(t, rollover, resp.Time, 2*time.Second)
		assert.WithinDuration(t, rollover, time.Now().Add(resp.ClockOffset), 2*time.Second)
	})

	t.Run("ipv6_loopback", func(t *testing.T) {
		t.Parallel()
		conn, err := net.ListenPacket("udp6", "[::1]:0")
		if err != nil {
			t.Skipf("IPv6 loopback unavailable: %v", err)
		}
		srv := ntptest.NewUnstartedServer()
		srv.Conn = conn
		srv.Start()
		t.Cleanup(srv.Close)
		srv.SetOffset(5 * time.Second)

		host, _, err := net.SplitHostPort(srv.Addr)
		require.NoError(t, err)
		assert.Equal(t, "::1", host)

		resp, err := ntp.QueryWithOptions(srv.Addr, ntp.QueryOptions{Timeout: 2 * time.Second})
		require.NoError(t, err)
		require.NoError(t, resp.Validate())
		assert.InDelta(t, 5.0, resp.ClockOffset.Seconds(), 0.5)
	})

	t.Run("concurrent_queries", func(t *testing.T) {
		t.Parallel()
		const workers = 16
		srv := ntptest.NewTestServer(t)
		srv.SetOffset(3 * time.Second)

		type result struct {
			resp *ntp.Response
			err  error
		}
		results := make([]result, workers)
		start := make(chan struct{})
		var wg sync.WaitGroup
		wg.Add(workers)
		for i := range workers {
			go func(idx int) {
				defer wg.Done()
				<-start
				resp, err := ntp.QueryWithOptions(srv.Addr, ntp.QueryOptions{Timeout: 2 * time.Second})
				results[idx] = result{resp: resp, err: err}
			}(i)
		}
		close(start)
		wg.Wait()

		for i, r := range results {
			require.NoErrorf(t, r.err, "worker %d query failed", i)
			require.NoErrorf(t, r.resp.Validate(), "worker %d validate failed", i)
			assert.InDelta(t, 3.0, r.resp.ClockOffset.Seconds(), 0.5, "worker %d offset", i)
		}
		assert.Equal(t, workers, srv.RequestCount())
	})

	t.Run("sendraw_malformed_truncated", func(t *testing.T) {
		t.Parallel()
		srv := ntptest.NewTestServer(t)
		srv.SetOnPacket(func(ex *ntptest.Exchange) {
			ex.SendRaw([]byte{0x24, 0x01})
		})

		resp, err := ntp.QueryWithOptions(srv.Addr, ntp.QueryOptions{Timeout: 2 * time.Second})
		require.Error(t, err)
		assert.ErrorIs(t, err, ntp.ErrInvalidTime)
		assert.Nil(t, resp)
		assert.Equal(t, 1, srv.RequestCount())
	})

	t.Run("symmetric_key_authentication_all_algorithms_and_faults", func(t *testing.T) {
		t.Parallel()

		const (
			hexAES128 = "68663033736f77706568707164304049"
			hexAES256 = "47cb76a9a507cf26dc00eb0935f082f390f10308c3e0d58716273a63259a758a"
		)
		rawAES128 := []byte("hf03sowpehpqd0@I")
		rawAES256 := []byte{
			0x47, 0xcb, 0x76, 0xa9, 0xa5, 0x07, 0xcf, 0x26,
			0xdc, 0x00, 0xeb, 0x09, 0x35, 0xf0, 0x82, 0xf3,
			0x90, 0xf1, 0x03, 0x08, 0xc3, 0xe0, 0xd5, 0x87,
			0x16, 0x27, 0x3a, 0x63, 0x25, 0x9a, 0x75, 0x8a,
		}

		srv := ntptest.NewTestServer(t)
		srv.SetOffset(3 * time.Second)
		srv.SetRequireAuth(true)
		srv.SetKey(1, ntptest.AuthMD5, []byte("cvuZyN4C8HX8hNcAWDWp"))
		srv.SetKey(2, ntptest.AuthSHA1, []byte("i1VKJZPEvlU5k0elvf1l"))
		srv.SetKey(3, ntptest.AuthSHA256, []byte("sha256-shared-secret-key"))
		srv.SetKey(4, ntptest.AuthSHA512, []byte("sha512-shared-secret-key"))
		srv.SetKey(5, ntptest.AuthAES128, rawAES128)
		srv.SetKey(6, ntptest.AuthAES256, rawAES256)

		authCases := []struct {
			name string
			ver  int
			ext  bool
			auth ntp.AuthOptions
		}{
			{"v4_md5", 4, false, ntp.AuthOptions{Type: ntp.AuthMD5, KeyID: 1, Key: "ASCII:cvuZyN4C8HX8hNcAWDWp"}},
			{"v4_sha1_with_rfc7822_ext", 4, true, ntp.AuthOptions{Type: ntp.AuthSHA1, KeyID: 2, Key: "ASCII:i1VKJZPEvlU5k0elvf1l"}},
			{"v4_sha256_truncated", 4, false, ntp.AuthOptions{Type: ntp.AuthSHA256, KeyID: 3, Key: "ASCII:sha256-shared-secret-key"}},
			{"v3_sha256_full", 3, false, ntp.AuthOptions{Type: ntp.AuthSHA256, KeyID: 3, Key: "ASCII:sha256-shared-secret-key"}},
			{"v4_sha512_truncated", 4, false, ntp.AuthOptions{Type: ntp.AuthSHA512, KeyID: 4, Key: "ASCII:sha512-shared-secret-key"}},
			{"v3_sha512_full", 3, false, ntp.AuthOptions{Type: ntp.AuthSHA512, KeyID: 4, Key: "ASCII:sha512-shared-secret-key"}},
			{"v4_aes128_cmac", 4, false, ntp.AuthOptions{Type: ntp.AuthAES128, KeyID: 5, Key: "HEX:" + hexAES128}},
			{"v4_aes128_cmac_with_ext", 4, true, ntp.AuthOptions{Type: ntp.AuthAES128, KeyID: 5, Key: "HEX:" + hexAES128}},
			{"v4_aes256_cmac", 4, false, ntp.AuthOptions{Type: ntp.AuthAES256, KeyID: 6, Key: "HEX:" + hexAES256}},
		}

		for _, tc := range authCases {
			t.Run(tc.name, func(t *testing.T) {
				var exts []ntp.Extension
				if tc.ext {
					exts = []ntp.Extension{&rawNTPExtension{payload: ntpExtensionField(ntpExtUniqueID, 28, "auth-ext-test")}}
				}
				resp, err := ntp.QueryWithOptions(srv.Addr, ntp.QueryOptions{
					Version:    tc.ver,
					Timeout:    2 * time.Second,
					Extensions: exts,
					Auth:       tc.auth,
				})
				require.NoError(t, err)
				require.NoError(t, resp.Validate())
				assert.InDelta(t, 3.0, resp.ClockOffset.Seconds(), 0.5)
			})
		}

		// Negative 1: wrong client secret is discarded by server -> timeout.
		_, err := ntp.QueryWithOptions(srv.Addr, ntp.QueryOptions{
			Version: 4,
			Timeout: 150 * time.Millisecond,
			Auth:    ntp.AuthOptions{Type: ntp.AuthMD5, KeyID: 1, Key: "ASCII:wrong-secret-key-123"},
		})
		require.Error(t, err)

		// Negative 2: server strips MAC (ResponseKeyID = 0) -> beevik rejects with ErrAuthFailed.
		srv.SetOnPacket(func(ex *ntptest.Exchange) {
			ex.ResponseKeyID = 0
		})
		_, err = ntp.QueryWithOptions(srv.Addr, ntp.QueryOptions{
			Version: 4,
			Timeout: 2 * time.Second,
			Auth:    ntp.AuthOptions{Type: ntp.AuthAES128, KeyID: 5, Key: "HEX:" + hexAES128},
		})
		assert.ErrorIs(t, err, ntp.ErrAuthFailed)

		// Negative 3: server signs with mismatched key (ResponseKeyID = 1 instead of 5) -> ErrAuthFailed.
		srv.SetOnPacket(func(ex *ntptest.Exchange) {
			ex.ResponseKeyID = 1
		})
		_, err = ntp.QueryWithOptions(srv.Addr, ntp.QueryOptions{
			Version: 4,
			Timeout: 2 * time.Second,
			Auth:    ntp.AuthOptions{Type: ntp.AuthAES128, KeyID: 5, Key: "HEX:" + hexAES128},
		})
		assert.ErrorIs(t, err, ntp.ErrAuthFailed)

		// Negative 4: server responds with RFC 5905 Crypto-NAK -> beevik returns ErrAuthNAK!
		srv.SetOnPacket(func(ex *ntptest.Exchange) {
			ex.CryptoNAK()
		})
		_, err = ntp.QueryWithOptions(srv.Addr, ntp.QueryOptions{
			Version: 4,
			Timeout: 2 * time.Second,
			Auth:    ntp.AuthOptions{Type: ntp.AuthAES128, KeyID: 5, Key: "HEX:" + hexAES128},
		})
		assert.ErrorIs(t, err, ntp.ErrAuthNAK)
	})
}
