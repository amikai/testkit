package ntp_test

import (
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/beevik/ntp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/amikai/testkit/ntptest"
)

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
}
